"""Shared pytest configuration: the ``db`` marker and the test DB harness fixtures.

See ``db_harness.py``. ``TEST_DATABASE_URL`` unset → ``db`` tests are skipped, unless
``SECRAG_REQUIRE_DB_TESTS=1`` (gate ``--full`` / CI), which turns the skip into an error.
A ``TEST_DATABASE_URL`` that could be the development database aborts the whole run before
any test executes or any connection is made. During ``db`` tests the app's own
``DATABASE_URL`` points at the harness database (DA-B-3), as the restricted ``secrag_app``
role (T15.3.7/15-C2) — see ``db_url``'s own docstring below.
"""

from __future__ import annotations

import os
import sys
import uuid
import warnings
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine, delete, event, insert, select, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from db_harness import (
    HarnessRefusal,
    apply_roles,
    assert_harness_database,
    check_admin_url,
    check_app_url,
    create_database,
    drop_database,
    migrate,
)

REQUIRE_ENV = "SECRAG_REQUIRE_DB_TESTS"
# The SAME "ambient-skip vs --full/CI-require" discipline as REQUIRE_ENV/
# TEST_DATABASE_URL above, for the one test file that needs a real, disposable Dex OIDC
# test IdP reachable (SSO_DEX_TEST_URL) -- only scripts/gate.sh's `sso-dex` step sets both.
REQUIRE_DEX_ENV = "SECRAG_REQUIRE_DEX_TESTS"
DEX_URL_ENV = "SSO_DEX_TEST_URL"

# T15-tiny (test-port-fix): `Settings.metrics_port` defaults to the REAL, fixed port 9100
# (`rag_app.config`) -- any test that builds a `Settings()`/`_valid(Settings)` without an
# explicit `metrics_port` kwarg and then enters a real API lifespan (`with
# TestClient(create_app())`) calls `rag_app.metrics.start_metrics_server(9100)`, which BINDS
# that real port process-wide (first caller wins). Several pytest/gate runs on the same
# machine collide on it (`OSError: [Errno 98] Address already in use`,
# test_env_guard.py::test_api_lifespan_starts_with_the_real_registry). `start_metrics_server`
# already supports `port=0` (OS-assigned, no collision) -- setting this env var here, once,
# before any test module runs, makes every `Settings` built without an explicit
# `metrics_port` pick 0 (pydantic-settings reads env vars case-insensitively by field name),
# with no change to the PRODUCTION default (docker-compose.yml/Azure never go through
# pytest's os.environ). A test that specifically asserts on the real port value (e.g.
# `test_startup.py::test_the_api_lifespan_passes_the_configured_bind_addr_to_the_metrics_server`)
# pins `metrics_port=` explicitly to override this.
os.environ["METRICS_PORT"] = "0"

# Module-level caches in app code that hold an engine/session factory built from settings.
# Reset around every DB test so nothing built from another DATABASE_URL survives.
APP_ENGINE_CACHES = (
    ("rag_app.api.deps", "_session_factory"),
    ("rag_app.api.conversations", "_stream_sessions"),
    # DEBT-104: the block-ip enforcement cache holds hmacs read through whichever
    # DATABASE_URL was active when it last refreshed -- reset alongside `_session_factory`
    # so one db test's cached block list never leaks into a later test's different database.
    ("rag_app.api.deps", "_block_ip_cache"),
)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "db: needs the test DB harness (TEST_DATABASE_URL); skipped in --fast"
    )
    # T12.1.0: backend/tests/security/ is also marked `db` (every test there needs the
    # harness) -- `security` is the extra marker gate.sh/CI use to run it as its OWN step
    # (`security-suite`), excluded from the plain `db-tests` step/job so nothing runs twice.
    config.addinivalue_line(
        "markers", "security: backend/tests/security/ — the security-suite gate step"
    )
    # DA-B-3 exemption (15-C2): a RARE, explicitly-marked non-db test whose own design
    # already tolerates a live database being reachable or not (e.g.
    # test_features.py::test_every_health_probe_answers_within_budget's probes, read-only,
    # "ok"/"degraded"/"down" all pass) -- never for a test that could WRITE. See
    # `_non_db_tests_never_reach_a_live_database`'s own docstring.
    config.addinivalue_line(
        "markers",
        "live_db_optional: DA-B-3 exemption -- this non-db test's own probes are read-only"
        " and already pass whether a live database happens to be reachable or not",
    )
    config.addinivalue_line(
        "markers",
        "dex: needs a real, disposable Dex OIDC test IdP (SSO_DEX_TEST_URL) -- the"
        " `sso-dex` gate step only",
    )
    raw = os.environ.get("TEST_DATABASE_URL", "")
    if raw:
        try:
            check_admin_url(raw)
        except HarnessRefusal as exc:
            pytest.exit(f"test DB harness: {exc}", returncode=4)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    _apply_dex_skip(items)
    if os.environ.get("TEST_DATABASE_URL"):
        return
    db_items = [item for item in items if item.get_closest_marker("db")]
    if not db_items:
        return
    if os.environ.get(REQUIRE_ENV) == "1":
        raise pytest.UsageError(
            f"{len(db_items)} db tests would be skipped but {REQUIRE_ENV}=1:"
            " set TEST_DATABASE_URL (gate project or CI service)"
        )
    skip = pytest.mark.skip(reason="TEST_DATABASE_URL not set (db tests run in --full / CI)")
    for item in db_items:
        item.add_marker(skip)


def _apply_dex_skip(items: list[pytest.Item]) -> None:
    """Same shape as the `db` handling above, for the `dex` marker: skipped
    unless `SSO_DEX_TEST_URL` is set, an error instead of a silent skip under
    `SECRAG_REQUIRE_DEX_TESTS=1` (the `sso-dex` gate step)."""
    dex_items = [item for item in items if item.get_closest_marker("dex")]
    if not dex_items:
        return
    if os.environ.get(DEX_URL_ENV):
        return
    if os.environ.get(REQUIRE_DEX_ENV) == "1":
        raise pytest.UsageError(
            f"{len(dex_items)} dex tests would be skipped but {REQUIRE_DEX_ENV}=1:"
            f" set {DEX_URL_ENV} (scripts/gate.sh's sso-dex step)"
        )
    skip = pytest.mark.skip(
        reason=f"{DEX_URL_ENV} not set (dex tests run in --full's sso-dex step)"
    )
    for item in dex_items:
        item.add_marker(skip)


def reset_app_engine_caches() -> None:
    for module_name, attr in APP_ENGINE_CACHES:
        module = sys.modules.get(module_name)
        if module is not None:
            setattr(module, attr, None)
    # T15.11.1: rag_app.spray_guard's per-IP bucket is keyed by the client IP ALONE (by
    # design -- it must catch a spraying run across many DIFFERENT accounts from one
    # address). Under TestClient every test shares the SAME simulated connection address,
    # so without a reset here one test's login/MFA failure would silently consume budget
    # a LATER, unrelated test then finds exhausted. Reset alongside the engine caches above
    # (same "nothing from a previous test survives" contract), even though this singleton
    # is not itself an engine/session factory.
    spray_guard_module = sys.modules.get("rag_app.spray_guard")
    if spray_guard_module is not None:
        spray_guard_module._spray_limiter = None


@pytest.fixture(scope="session")
def admin_url() -> URL:
    return check_admin_url(os.environ["TEST_DATABASE_URL"])


#: T15.3.7/15-C2. Same name/convention as ``SECRAG_PURGER_PASSWORD``/``SECRAG_BACKUP_
#: PASSWORD`` (``scripts/db/apply_roles.sh``, ``db/roles.sql``'s own header comment): an
#: EXTERNALLY-supplied, STABLE password for the whole gate/CI run (gate.sh's ``stack_up``
#: exports it to every step; CI's job-level ``env:``), never generated fresh per pytest
#: session. That stability matters here specifically: ``test_db_isolation.py``'s own
#: ``test_a_dev_database_url_in_the_environment_is_overridden`` spawns a NESTED pytest
#: subprocess that creates its OWN harness database and would otherwise ALSO grant/revoke
#: secrag_app's LOGIN with its OWN random password -- since the role is cluster-wide, a
#: fresh-random-password-per-session design breaks the OUTER (still-running) session the
#: moment the inner one's teardown reverts to NOLOGIN (found running this exact nesting for
#: real: "password authentication failed for secrag_app" cascading through the rest of that
#: outer session). A single, externally-fixed password makes every ALTER ROLE statement
#: idempotent across any number of nested/sequential sessions -- never revoked at teardown
#: either (same lifecycle as secrag_purger/secrag_backup: dropped with the whole throwaway
#: cluster, never individually revoked by a test).
APP_PASSWORD_ENV = "SECRAG_APP_PASSWORD"


def _app_login_sql(password: str) -> str:
    # secrets.token_urlsafe only ever produces [A-Za-z0-9_-] -- safe to interpolate directly
    # into a SQL literal (never attacker-controlled: gate.sh/CI generate it, never a user
    # input), same precedent as security/test_db_roles.py's own earlier throwaway password.
    return f"ALTER ROLE secrag_app LOGIN PASSWORD '{password}'"


_APP_PASSWORD_FALLBACK_WARNING = (
    "SECRAG_APP_PASSWORD is not set: db tests fall back to the OWNER connection -- the"
    " least-privilege secrag_app cutover (T15.3.7) is NOT being exercised this session."
    " Set SECRAG_APP_PASSWORD (as gate.sh/CI do) to exercise it."
)


def _warn_app_password_fallback_if_needed(app_password: str | None) -> None:
    """DA-15-C2-2. Called unconditionally from ``db_url`` with whatever
    ``APP_PASSWORD_ENV`` resolved to; a no-op when a password is present. Never includes the
    password or any connection URL in the message -- only names the fact that the fallback
    happened, so this is safe to surface in a pytest warning/terminal summary line."""
    if not app_password:
        warnings.warn(_APP_PASSWORD_FALLBACK_WARNING, stacklevel=2)


@pytest.fixture(scope="session")
def db_url(admin_url: URL) -> Iterator[URL]:
    """A fresh, migrated database created by the harness for this session, as the OWNER
    (``admin_url``'s role) — THIS fixture's own return value, and what ``db_engine``/every
    direct-SQL test setup across the whole suite connects as, is unchanged: still the owner
    (T15.3.7/15-C2: "migrations, roles.sql and test setup/teardown that legitimately need
    DDL/owner rights run as the owner" — never silently widen ``secrag_app`` just because
    some test's own setup/teardown finds it convenient).

    The APP's own runtime connection is different: ``DATABASE_URL`` — what the app's
    settings, ``make_engine()`` and the API actually read for every request a ``db`` test's
    ``TestClient`` makes — points at the restricted ``secrag_app`` role (least privilege) on
    this SAME database, using ``APP_PASSWORD_ENV``'s externally-supplied, stable password
    (see its own module-level comment for why it must be stable, not random-per-session).
    When that env var is absent (a developer running plain ``pytest -m db`` against a
    harness they stood up by hand, without gate.sh/CI ever setting it), this fixture leaves
    ``DATABASE_URL`` as the owner connection instead — the exact pre-15-C2 behaviour,
    silently preserved rather than failing, so an ad-hoc local run still works; it simply
    does not exercise the least-privilege cutover in that one case.
    """
    url = create_database(admin_url)
    previous = os.environ.get("DATABASE_URL")
    app_password = os.environ.get(APP_PASSWORD_ENV)
    _warn_app_password_fallback_if_needed(app_password)
    try:
        engine = create_engine(url, future=True)
        try:
            assert_harness_database(engine)
            apply_roles(engine)  # before migrate, as everywhere else (T11.0.13)
            migrate(url)
            if app_password:
                with engine.begin() as conn:
                    conn.execute(text(_app_login_sql(app_password)))
        finally:
            engine.dispose()
        if app_password:
            app_url = url.set(username="secrag_app", password=app_password)
            os.environ["DATABASE_URL"] = app_url.render_as_string(hide_password=False)
        else:
            os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
        yield url
    finally:
        if previous is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = previous
        reset_app_engine_caches()
        drop_database(admin_url, url)


@pytest.fixture(autouse=True)
def _db_tests_use_the_harness_database(request: pytest.FixtureRequest) -> Iterator[None]:
    """Every ``db`` test: app code resolves the harness database, or the run aborts."""
    if request.node.get_closest_marker("db") is None:
        yield
        return
    request.getfixturevalue("db_url")
    from rag_app.config import get_settings

    try:
        check_app_url(get_settings().database_url)
    except HarnessRefusal as exc:
        pytest.exit(f"test DB harness: {exc}", returncode=4)
    reset_app_engine_caches()
    try:
        yield
    finally:
        reset_app_engine_caches()


@pytest.fixture(autouse=True)
def _switches_table_restored(request: pytest.FixtureRequest) -> Iterator[None]:
    """The ``switches`` table (``rag_app.db.models.Switch``) is one shared set of rows across
    every ``db`` test in this session-scoped harness database (``db_url``'s own docstring) --
    a test that sets a switch and forgets (or fails before) clearing it leaks that row into
    every later test, in ANY file, that reads the same ``switch_id`` and assumes it starts
    "off" (found exactly this way: ``test_switches_enforcement.py::
    test_account_creation_is_refused_while_frozen`` left ``accounts:freeze_creation`` "on",
    breaking ``test_switches_store.py::test_is_account_creation_frozen``'s very first
    assertion whenever the two run in the same session). Snapshots the table's exact rows
    before every ``db`` test and restores EXACTLY that snapshot afterwards, in a ``finally``
    so a test that fails or raises mid-way still restores -- and regardless of whatever was
    already there when the test started (a row left "on" by something else is put back
    exactly as found, never assumed absent, so this is correct however the table looked at
    the start). Uses its own connection, independent of ``db_engine``/the app's own session
    factory, so it also undoes writes the app's HTTP routes commit through a different
    connection (``TestClient`` calls in ``test_switches_enforcement.py``). The individual
    cleanup calls already in several of these tests stay -- harmless, now redundant -- rather
    than being ripped out test by test."""
    if request.node.get_closest_marker("db") is None:
        yield
        return
    db_url = request.getfixturevalue("db_url")
    from rag_app.db.models import Switch

    columns = tuple(Switch.__table__.columns)
    engine = create_engine(db_url, future=True)
    try:
        with engine.begin() as conn:
            snapshot = [dict(row._mapping) for row in conn.execute(select(*columns))]
        try:
            yield
        finally:
            with engine.begin() as conn:
                conn.execute(delete(Switch))
                if snapshot:
                    conn.execute(insert(Switch), snapshot)
    finally:
        engine.dispose()


# DBAPI module(s) a non-``db`` test may use freely (an in-memory/throwaway SQLite engine, a
# couple of genuinely DB-less unit tests build one — never a risk to any real data).
# Anything else reaching a real "connect" is exactly the DA-B-3 violation this guard exists
# to catch. Checked via the DBAPI connection object's own module (not
# ``connection_record.engine``, which SQLAlchemy's pool-level ``_ConnectionRecord`` does not
# expose) -- robust to which SQLAlchemy dialect/driver actually produced the connection.
_LIVE_DB_GUARD_ALLOWED_DBAPI_MODULES = frozenset({"sqlite3"})


def _non_db_tests_never_reach_a_live_database_body(
    db_marker: object | None, live_db_optional_marker: object | None
) -> Iterator[None]:
    """DA-B-3, widened beyond ``@pytest.mark.db`` (DEBT-076/F52, 15-C2). The fixture above
    routes a ``db``-marked test to the harness database; a test WITHOUT that marker must
    never reach a live database AT ALL -- found twice already
    (``test_csp_report.py``'s/``test_wake.py``'s own ``BackgroundTask`` audit writes), both
    only because an EARLIER ``--only`` step (``db-tests``, ...) had left ``DATABASE_URL``
    exported for the rest of that run and neither file carries the ``db`` marker (by design
    -- both genuinely need no harness for their OWN tests). Asking every future test file to
    remember its own ``_no_live_database``-shaped pinning fixture is exactly what already
    failed twice; this is the single, global, automated backstop instead: a SQLAlchemy
    ``connect`` event listener on every ``Engine`` fires the instant any non-``db`` test
    opens a REAL (non-SQLite) connection, and the test fails loudly in teardown instead of
    silently writing into whatever live database happens to be reachable. Deliberately an
    event on ``connect`` (fired only once a DBAPI connection actually succeeds), never a
    blanket override of ``DATABASE_URL`` itself: several non-``db`` unit tests
    (``test_startup.py``'s own config-default tests, ``test_embed_timeout.py``'s explicit
    ``monkeypatch.delenv``) legitimately assert behaviour tied to ``DATABASE_URL`` being
    genuinely ABSENT or a specific literal value, never actually connecting -- overriding
    the env var itself would have broken them for no safety gain.

    ``live_db_optional`` (rare, explicit opt-out): a test whose own probes are read-only and
    ALREADY pass whether a live database happens to be reachable or not (found running this
    guard for real against a `--only` invocation with the stack genuinely up:
    ``test_features.py``'s health-probe sweep is exactly this -- its own docstring says "no
    live stack assumed", meaning EITHER outcome is a legitimate pass, not a DA-B-3 violation
    at all).

    Factored out of the autouse fixture below (DA-15-C2-1) so a direct unit test -- no
    pytest internals, no live database -- can drive this EXACT code (not a reimplementation)
    with the two markers it actually depends on, and a fake, non-sqlite DBAPI connection
    object, and assert it fails exactly as pytest would see it; see
    ``test_db_isolation.py``'s "guard self-test" section.
    """
    if db_marker is not None:
        yield
        return
    if live_db_optional_marker is not None:
        yield
        return
    violations: list[str] = []

    def _on_connect(dbapi_connection: object, connection_record: Any) -> None:
        module = type(dbapi_connection).__module__.split(".")[0]
        if module not in _LIVE_DB_GUARD_ALLOWED_DBAPI_MODULES:
            violations.append(f"{module}.{type(dbapi_connection).__name__}")

    event.listen(Engine, "connect", _on_connect)
    try:
        yield
    finally:
        event.remove(Engine, "connect", _on_connect)
    if violations:
        pytest.fail(
            "DA-B-3 (DEBT-076): a test without @pytest.mark.db opened a real database"
            f" connection: {violations[0]}. Mark it `db` (routed to the harness database) or"
            " fix the code path that reached ambient DATABASE_URL settings instead."
        )


@pytest.fixture(autouse=True)
def _non_db_tests_never_reach_a_live_database(
    request: pytest.FixtureRequest,
) -> Iterator[None]:
    """Thin pytest wrapper around ``_non_db_tests_never_reach_a_live_database_body`` --
    see that function's docstring for the actual guard logic and rationale."""
    yield from _non_db_tests_never_reach_a_live_database_body(
        request.node.get_closest_marker("db"),
        request.node.get_closest_marker("live_db_optional"),
    )


@pytest.fixture()
def db_engine(db_url: URL) -> Iterator[Engine]:
    engine = create_engine(db_url, future=True)
    assert_harness_database(engine)
    try:
        yield engine
    finally:
        engine.dispose()


def ensure_mfa_enrolled(session: Session, user_id: uuid.UUID) -> str:
    """T15.24.1 (ASVS V6.3.3, DEC-156 Q1), test harness only: inserts an ENABLED
    ``UserMfa`` row for ``user_id`` if one is not already there -- ``get_current_user``'s
    login-MFA gate now refuses EVERY route for an account with no enabled record at all,
    regardless of anything a test does with ``mfa_verified_at`` afterwards (that column only
    decides whether THIS session has completed ITS OWN proof -- see ``rag_app.sessions.
    login_mfa_verified``/``mfa_verified_at``'s own docstrings). A throwaway secret; never
    asserted on, this helper has no opinion about TOTP.

    ``INSERT ... ON CONFLICT (user_id) DO NOTHING`` (not a ``get``-then-``add`` check) --
    several tests call this concurrently (threads racing the SAME ``user_id``, e.g.
    ``test_daily_cap.py``'s own concurrency tests), where a plain check-then-insert would
    race and raise a duplicate-key error. Returns the secret actually stored (base32,
    usable with ``pyotp.TOTP`` to complete a real ``/auth/login/mfa``/``/account/mfa/
    step-up`` call) -- if a row already existed (a race, or a caller that enrolled for
    real through the API earlier), that EXISTING secret is read back and returned instead
    of the one generated here, which Postgres discarded. Caller commits."""
    import datetime as dt

    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from rag_app.crypto import unwrap_key, wrap_key
    from rag_app.db.models import UserMfa
    from rag_app.mfa import generate_totp_secret

    secret = generate_totp_secret()
    session.execute(
        pg_insert(UserMfa)
        .values(
            user_id=user_id,
            secret_encrypted=wrap_key(secret.encode()),
            enabled=True,
            confirmed_at=dt.datetime.now(dt.UTC),
        )
        .on_conflict_do_nothing(index_elements=["user_id"])
    )
    row = session.get(UserMfa, user_id)
    assert row is not None
    return unwrap_key(row.secret_encrypted).decode()


def cookie_auth_headers(
    engine: Engine, user_id: uuid.UUID, *, mfa_satisfied: bool = True
) -> dict[str, str]:
    """T12.5.3: the legacy Bearer path is gone -- a test that needs an authenticated call
    for a user it created directly in the database (bypassing ``/auth/login``, which needs
    the real plaintext password) opens a real session row the same way
    ``rag_app.api.auth.login`` does, and returns the ``Cookie``/``X-CSRF-Token`` headers a
    cookie-only client needs. Headers are returned explicitly (never left in a TestClient's
    shared cookie jar) so concurrent requests for DIFFERENT users never race on jar state.

    T15.24.1 (ASVS V6.3.3, DEC-156 Q1): ``get_current_user`` now refuses every route outside
    a short allow-list for a session that has not cleared the login-time MFA gate -- every
    EXISTING caller of this helper wants the pre-block "fully authenticated session"
    behaviour (they are testing something else entirely), so ``mfa_satisfied=True`` is the
    default: ``ensure_mfa_enrolled`` (above) plus marking THIS session's own login-time
    proof (``session_service.set_mfa_verified``, the same writer a real ``/auth/login/mfa``
    call uses). A test that specifically needs a PENDING-MFA session (to exercise the gate
    itself) passes ``mfa_satisfied=False``."""
    from rag_app.config import get_settings
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
    from rag_app.db.models import User
    from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

    with Session(engine) as session:
        user = session.get(User, user_id)
        assert user is not None, f"no such user: {user_id}"
        if mfa_satisfied:
            ensure_mfa_enrolled(session, user_id)
        raw_session = create_session(session, user)
        if mfa_satisfied:
            set_mfa_verified(session, raw_session)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw_session)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw_session}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
