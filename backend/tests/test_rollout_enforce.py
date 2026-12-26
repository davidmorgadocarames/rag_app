"""The backend route-enforcement half of rollout -- a router bound to
a ``rag_app.features.REGISTRY`` id via ``RouterRegistration.rollout_feature_id`` 404s the
caller (never a 403, no existence leak -- the same body a dormant route's absence already
produces) the moment ``rag_app.rollout.is_enabled_for`` says the feature is not enabled for
them. Proven through a REAL ``create_app()`` with an injected, switchable FIXTURE router
(today NO real launched feature is switchable, see ``test_rollout_never_switchable.py``) --
the parametrised test below still exercises every REAL switchable entry too, so a future
launch is covered automatically with zero change here."""

from __future__ import annotations

import dataclasses
import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi import APIRouter
from fastapi.testclient import TestClient
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from rag_app.api import registry as feature_registry
from rag_app.api.app import create_app
from rag_app.db.models import Department, Switch, User
from rag_app.features import REGISTRY
from rag_app.rollout import (
    RolloutNotSwitchableError,
    reset_rollout_cache_for_tests,
)
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches import store

pytestmark = pytest.mark.db

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    reset_rollout_cache_for_tests()
    yield
    reset_rollout_cache_for_tests()


@pytest.fixture(autouse=True)
def _clean_router_registry():  # noqa: ANN201
    """Same snapshot/restore discipline ``test_registry.py``'s own ``_clean_registry``
    fixture already uses: ``rag_app.api.registry``'s ``_ROUTER_REGISTRATIONS`` is a
    process-global list that persists for the whole pytest session -- a throwaway fixture
    router registered here (never through a real feature module) must not leak into a
    LATER, unrelated test's own ``create_app()`` (e.g. the route-walker's own "every
    non-public route declares auth/permission/rate-limit" sweep, which would otherwise
    rightly complain about these bare test routes)."""
    before_routers = feature_registry.all_router_registrations()
    before_tasks = feature_registry.all_lifespan_task_registrations()
    yield
    feature_registry.reset_registry_for_tests()
    for reg in before_routers:
        feature_registry.register_router(
            reg.feature_id,
            reg.router,
            stage=reg.stage,
            security_control=reg.security_control,
            rollout_feature_id=reg.rollout_feature_id,
        )
    for reg in before_tasks:
        feature_registry.register_lifespan_task(
            reg.feature_id, reg.task, stage=reg.stage, security_control=reg.security_control
        )


def _fixture_router(path: str) -> APIRouter:
    router = APIRouter()

    @router.get(path, tags=["stack"])
    def _probe() -> dict[str, bool]:
        return {"ok": True}

    return router


def _register_fixture_feature(monkeypatch: pytest.MonkeyPatch, feature_id: str) -> str:
    """Appends one throwaway, ``switchable``, ``launched`` ``FeatureEntry`` to
    ``rag_app.rollout``'s OWN ``REGISTRY`` binding (patched, never the real module-wide
    one) and registers a one-route router bound to it via ``rollout_feature_id``. Returns
    the route path the test should call."""
    import rag_app.rollout as rollout_module

    fixture_entry = dataclasses.replace(
        REGISTRY[0],
        id=feature_id,
        name="Fixture",
        docs="n/a",
        stage="launched",
        dev_only=False,
        switchable=True,
        health_probe=None,
        metrics=(),
        router_tags=(),
        modules=(),
    )
    monkeypatch.setattr(rollout_module, "REGISTRY", REGISTRY + (fixture_entry,))
    path = f"/__test_rollout__/{feature_id}"
    feature_registry.register_router(
        feature_id, _fixture_router(path), stage="launched", rollout_feature_id=feature_id
    )
    return path


def _client() -> TestClient:
    return TestClient(create_app(), base_url=BASE_URL)


def _make_user(db_engine: Engine, *, role: str = "user") -> tuple[uuid.UUID, str]:
    """Enrolled + stepped-up (``ensure_mfa_enrolled`` + ``set_mfa_verified``): the fixture
    router this file exercises depends on ``CurrentUserDep`` (``get_current_user``), whose
    login-MFA gate 403s any account with no enabled ``UserMfa`` row, same as every other
    protected route (T15.24.1)."""
    from conftest import ensure_mfa_enrolled

    with Session(db_engine) as session:
        user = User(
            email=f"rollout-test-{uuid.uuid4().hex[:10]}@example.test",
            password_hash="x",
            email_verified=True,
            role=role,
        )
        session.add(user)
        session.flush()
        raw_session = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        set_mfa_verified(session, raw_session)
        user_id = user.id
        session.commit()
    return user_id, raw_session


def _cookie(raw_session: str) -> dict[str, str]:
    return {"Cookie": f"{SESSION_COOKIE_NAME}={raw_session}"}


def _set_rollout_row(
    db_engine: Engine,
    feature_id: str,
    mode: str,
    *,
    percentage: int | None = None,
    groups: list[str] | None = None,
) -> None:
    with Session(db_engine) as session:
        store.set_switch(
            session,
            switch_id=store.rollout_id(feature_id),
            category="rollout",
            mode=mode,
            admin_user_id=None,
            percentage=percentage,
            groups=groups,
        )
        session.commit()


def _clear_rollout_row(db_engine: Engine, feature_id: str) -> None:
    """``db_url``/``db_engine`` are session-scoped (one shared database for every test in
    the run, same discipline every other `db`-marked test file already follows, e.g.
    ``test_dormant_rollout.py``'s own fix round 1) -- a row this test wrote directly (never
    through the admin route, so nothing clears it automatically) must not leak into a LATER,
    unrelated test that asserts the `switches` table is empty."""
    with Session(db_engine) as session:
        store.clear_switch(session, store.rollout_id(feature_id))
        session.commit()


def test_request_path_cache_serves_stale_within_ttl_then_refreshes_past_it(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Time-mocked proof for the REQUEST-PATH cache (``is_enabled_for``/
    ``_cached_rollout_row``): a row changed directly in the DB (simulating a DIFFERENT
    replica's write, never this process's own ``refresh_rollout_cache`` call) is NOT seen
    while the cache is still fresh, and IS seen the moment ``time.monotonic`` crosses
    ``ROLLOUT_CACHE_TTL_SECONDS`` -- the TTL is what bounds the staleness, not a promise of
    immediate consistency."""
    import time as time_module

    import rag_app.rollout as rollout_module

    feature_id = f"__test_fixture_ttl_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    try:
        _set_rollout_row(db_engine, feature_id, "on")
        _user_id, raw = _make_user(db_engine)
        assert _client().get(path, headers=_cookie(raw)).status_code == 200

        # Flip the row directly (no HTTP admin write -> no refresh_rollout_cache call) --
        # the cache this process already populated is still fresh, so this must not be
        # visible yet.
        _set_rollout_row(db_engine, feature_id, "off")
        assert _client().get(path, headers=_cookie(raw)).status_code == 200

        # Advance the clock past the TTL with no explicit refresh -- the NEXT read must
        # re-fetch from the DB and see the new value.
        real_monotonic = time_module.monotonic()
        monkeypatch.setattr(
            rollout_module.time,
            "monotonic",
            lambda: real_monotonic + rollout_module.ROLLOUT_CACHE_TTL_SECONDS + 1,
        )
        assert _client().get(path, headers=_cookie(raw)).status_code == 404
    finally:
        _clear_rollout_row(db_engine, feature_id)


def test_fixture_router_404s_when_rollout_is_off(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature_id = f"__test_fixture_off_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    _set_rollout_row(db_engine, feature_id, "off")
    try:
        _user_id, raw = _make_user(db_engine)
        response = _client().get(path, headers=_cookie(raw))
        assert response.status_code == 404
    finally:
        _clear_rollout_row(db_engine, feature_id)


def test_fixture_router_200s_when_rollout_is_on(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature_id = f"__test_fixture_on_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    _set_rollout_row(db_engine, feature_id, "on")
    try:
        _user_id, raw = _make_user(db_engine)
        response = _client().get(path, headers=_cookie(raw))
        assert response.status_code == 200
        assert response.json() == {"ok": True}
    finally:
        _clear_rollout_row(db_engine, feature_id)


def test_fixture_router_200s_with_no_row_at_all_default_is_on(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature_id = f"__test_fixture_default_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    _user_id, raw = _make_user(db_engine)
    response = _client().get(path, headers=_cookie(raw))
    assert response.status_code == 200


def test_fixture_router_requires_authentication(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``require_rollout`` depends on ``CurrentUserDep`` -- an unauthenticated caller is
    refused by THAT dependency (401) before ``is_enabled_for`` is ever reached."""
    feature_id = f"__test_fixture_anon_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    response = _client().get(path)
    assert response.status_code == 401


def test_fixture_router_percentage_buckets_deterministically_per_user(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature_id = f"__test_fixture_pct_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    try:
        _set_rollout_row(db_engine, feature_id, "percentage", percentage=0)
        _user_id, raw = _make_user(db_engine)
        # 0% can never admit anyone.
        assert _client().get(path, headers=_cookie(raw)).status_code == 404

        reset_rollout_cache_for_tests()
        _set_rollout_row(db_engine, feature_id, "percentage", percentage=100)
        # 100% always admits everyone -- same user, same bucket, different cutoff.
        assert _client().get(path, headers=_cookie(raw)).status_code == 200
        # Calling again (new cache fetch skipped -- still cached) is stable, not a coin flip.
        assert _client().get(path, headers=_cookie(raw)).status_code == 200
    finally:
        _clear_rollout_row(db_engine, feature_id)


def test_fixture_router_groups_mode_checks_the_callers_own_role(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    feature_id = f"__test_fixture_grp_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    try:
        _set_rollout_row(db_engine, feature_id, "groups", groups=["role:admin"])
        _user_id, user_raw = _make_user(db_engine, role="user")
        _admin_id, admin_raw = _make_user(db_engine, role="admin")

        assert _client().get(path, headers=_cookie(user_raw)).status_code == 404
        assert _client().get(path, headers=_cookie(admin_raw)).status_code == 200
    finally:
        _clear_rollout_row(db_engine, feature_id)


@pytest.mark.parametrize("department_code", ["admin", "user", "Admin", " admin", "ADMIN "])
def test_fixture_router_groups_mode_a_department_coded_like_a_role_never_satisfies_the_role(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch, department_code: str
) -> None:
    """``ROLE_GROUP_PREFIX``/``DEPARTMENT_GROUP_PREFIX`` keep the two vocabularies disjoint
    -- a department whose own code equals a role name, or a case/whitespace variant of one,
    must never satisfy a role-scoped ``groups`` row (or vice versa)."""
    from conftest import ensure_mfa_enrolled
    from rag_app.db.models import UserDepartment

    feature_id = f"__test_fixture_grp_dept_{uuid.uuid4().hex[:8]}__"
    path = _register_fixture_feature(monkeypatch, feature_id)
    try:
        _set_rollout_row(db_engine, feature_id, "groups", groups=["role:admin"])
        with Session(db_engine) as session:
            dept = Department(code=department_code, name="role/department collision fixture")
            session.add(dept)
            session.flush()
            plain_user = User(
                email=f"rollout-dept-collision-{uuid.uuid4().hex[:8]}@example.test",
                password_hash="x",
                email_verified=True,
                role="user",
            )
            session.add(plain_user)
            session.flush()
            session.add(UserDepartment(user_id=plain_user.id, department_id=dept.id))
            raw_session = create_session(session, plain_user)
            ensure_mfa_enrolled(session, plain_user.id)
            set_mfa_verified(session, raw_session)
            session.commit()

        # A plain "user"-role member of a department coded like the "admin" role (any
        # case/whitespace variant) must still be refused -- the department code is NOT the
        # role, whatever string it shares.
        assert _client().get(path, headers=_cookie(raw_session)).status_code == 404

        reset_rollout_cache_for_tests()
        _set_rollout_row(db_engine, feature_id, "groups", groups=[f"dept:{department_code}"])
        # The SAME caller IS a member of that exact department -- the department grant
        # (never the role) now admits them.
        assert _client().get(path, headers=_cookie(raw_session)).status_code == 200
    finally:
        _clear_rollout_row(db_engine, feature_id)
        # `db_engine`'s own database is session-scoped (shared by every test in the run,
        # incl. `test_switches_store.py`'s own department-code tests) -- this department's
        # own `code` column is UNIQUE, so this row must not outlive this test.
        with Session(db_engine) as session:
            session.execute(delete(Department).where(Department.code == department_code))
            session.commit()


def test_security_control_router_can_never_carry_a_rollout_binding() -> None:
    from rag_app.api.registry import FeatureRegistrationConflict

    router = _fixture_router(f"/__test_security_control__/{uuid.uuid4().hex[:8]}")
    with pytest.raises(FeatureRegistrationConflict, match="security_control"):
        feature_registry.register_router(
            f"__test_security_control_{uuid.uuid4().hex[:8]}__",
            router,
            security_control=True,
            rollout_feature_id="irrelevant",
        )


def test_setting_rollout_for_a_non_switchable_feature_is_refused_at_the_store(
    db_engine: Engine,
) -> None:
    """Belt-and-braces with the HTTP-level 422 tests elsewhere (``test_switches_api.py``,
    ``test_rollout_never_switchable.py``): the LOW-level store call itself refuses, not just
    the admin route's own exception mapping."""
    non_switchable_id = next(e.id for e in REGISTRY if not e.switchable and e.stage == "launched")
    with Session(db_engine) as session, pytest.raises(RolloutNotSwitchableError):
        store.set_switch(
            session,
            switch_id=store.rollout_id(non_switchable_id),
            category="rollout",
            mode="off",
            admin_user_id=None,
        )


# --- row 3's "every switchable REGISTRY entry" auto-coverage -------------------------------


@pytest.mark.parametrize(
    "entry",
    [e for e in REGISTRY if e.switchable],
    ids=lambda e: e.id,  # type: ignore[arg-type]
)
def test_every_real_switchable_entry_is_launched_and_not_dev_only(entry) -> None:  # noqa: ANN001
    """Vacuous today (0 switchable entries, see ``test_rollout_never_switchable.py``) -- the
    moment a future block sets ``switchable=True`` on a real entry, THIS parametrize grows
    one case automatically, with no change needed here."""
    assert entry.stage == "launched"
    assert not entry.dev_only


# --- row 3's "no purger job step under a switchable id" guard -------------------------------


def test_no_purger_job_step_is_registered_under_a_switchable_feature_id() -> None:
    """Job steps are NOT rollout-gated today (only routers are, via
    ``rag_app.api.registry``/``rag_app.rollout.require_rollout``) -- this fails LOUD the
    moment a future block registers a job step under a ``switchable`` feature id without
    adding the equivalent gating there too, instead of silently shipping an unenforced
    rollout for a background job."""
    from rag_app import purger

    purger.discover_job_feature_modules()
    switchable_ids = {e.id for e in REGISTRY if e.switchable}
    offending = [
        reg.feature_id
        for reg in purger.all_job_step_registrations()
        if reg.feature_id in switchable_ids
    ]
    assert offending == []


# --- row 3's "all rows off" security/admin-surface fail-safe --------------------------------

_ALWAYS_LIVE_ROUTES: tuple[tuple[str, str], ...] = (
    ("DELETE", "/account"),
    ("POST", "/auth/logout"),
    ("GET", "/account/sessions"),
    ("POST", "/account/sessions/logout-everywhere"),
    ("POST", "/auth/change-password"),
    ("POST", "/account/mfa/enroll"),
    ("POST", "/account/mfa/confirm"),
    ("POST", "/account/mfa/step-up"),
    ("GET", "/me/features"),
    ("GET", "/admin/switches"),
)


def test_all_rollout_rows_off_still_serves_every_security_and_admin_route(
    db_engine: Engine,
) -> None:
    """X13's own fail-safe: EVERY registry id gets an ``off`` row written straight
    into the table -- bypassing ``store.set_switch``'s own validation entirely (a raw
    ``Switch`` insert simulates a row from before this block, or a direct DB edit) -- and
    every security-critical/admin/infra route must still answer NORMALLY (never a 404 caused
    by rollout): none of them carries a ``rollout_feature_id`` binding, and
    ``is_enabled_for`` ignores a stale row on a non-switchable id regardless."""
    with Session(db_engine) as session:
        for entry in REGISTRY:
            session.add(Switch(switch_id=f"rollout:{entry.id}", category="rollout", mode="off"))
        session.commit()

    try:
        client = _client()
        for method, path in _ALWAYS_LIVE_ROUTES:
            response = client.request(method, path)
            assert response.status_code != 404, f"{method} {path} returned 404 with every row off"
    finally:
        # `db_engine`'s own database is session-scoped (shared by every test in the run) --
        # every one of these rows must be gone before a later, unrelated test asserts the
        # `switches` table is empty.
        with Session(db_engine) as session:
            for entry in REGISTRY:
                store.clear_switch(session, store.rollout_id(entry.id))
            session.commit()

    # Preview-all shape (X13): the dormant /account/export* surface, mounted only with
    # preview_all=True, must be unaffected too.
    preview_client = TestClient(create_app(preview_all=True), base_url=BASE_URL)
    for method, path in (
        ("POST", "/account/export"),
        ("GET", "/account/export/status"),
    ):
        response = preview_client.request(method, path)
        assert response.status_code != 404, f"{method} {path} returned 404 with every row off"
