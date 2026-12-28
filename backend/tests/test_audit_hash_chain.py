"""The ``audit_events`` tamper-evidence hash chain (``rag_app.audit.record_event`` +
``rag_app.audit_chain_verify``): common failures (a tampered row, a deleted row, a clean
untouched log) and the unlikely-but-plausible edge cases a direct-DB-credentials attacker
or an ordinary retention sweep could otherwise be confused for one another on.

``verify_chain`` reads the WHOLE ``audit_events`` table -- a property of the table, not of
any one row -- so every test below that tampers with or deletes a row gets its OWN freshly
migrated, throwaway database (``chain_engine``/``chain_url``) rather than the shared,
session-scoped ``db_url``/``db_engine`` every other test file's ``db`` tests share;
corrupting that shared table would wrongly fail every test running after it in the same
session.
"""

from __future__ import annotations

import threading
import uuid
from collections.abc import Iterator

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from db_harness import BACKEND_DIR, apply_roles, create_database, drop_database, migrate
from rag_app import audit, erasure
from rag_app.audit_chain_verify import verify_chain

pytestmark = pytest.mark.db

# AUDIT_CHAIN_HMAC_SECRET -- what every `record_event`/`verify_chain` call below is keyed
# by. LOCKOUT_SECRET below is a DELIBERATELY DIFFERENT value: a dedicated, separate secret
# (never the same one), so a test file that mixed the two up would fail loudly rather than
# silently pass on a coincidentally-shared value.
SECRET = "h" * 40
# LOCKOUT_HMAC_SECRET -- only used by `rag_app.erasure`'s own email-keyed `target` scrub
# (`lockout_key`, below) for `login_failure`/`lockout` rows; never the chain's own secret.
LOCKOUT_SECRET = "k" * 40


@pytest.fixture(autouse=True)
def _chain_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_CHAIN_HMAC_SECRET", SECRET)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", LOCKOUT_SECRET)


def _alembic(url: URL) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.set_main_option(
        "sqlalchemy.url", url.render_as_string(hide_password=False).replace("%", "%%")
    )
    cfg.attributes["configure_logger"] = False
    return cfg


def _revision_ending_with(cfg: Config, suffix: str) -> str:
    """Resolve a migration by its descriptive slug suffix, never a hardcoded id -- the
    merge script renumbers the NN prefix of a newly landed migration (never its slug)."""
    script = ScriptDirectory.from_config(cfg)
    for rev in script.walk_revisions():
        if rev.revision.endswith(suffix):
            return rev.revision
    raise AssertionError(f"no migration ending with {suffix!r} found")


def _down_revision_of(cfg: Config, revision_id: str) -> str:
    script = ScriptDirectory.from_config(cfg)
    rev = script.get_revision(revision_id)
    assert rev is not None
    down = rev.down_revision
    assert isinstance(down, str)
    return down


@pytest.fixture()
def fresh_db(admin_url: URL) -> Iterator[URL]:
    """A new harness database with the roles applied but NOT migrated (same precedent as
    ``test_startup_db.py``'s own fixture of the same name)."""
    url = create_database(admin_url)
    engine = create_engine(url, future=True)
    try:
        apply_roles(engine)
    finally:
        engine.dispose()
    try:
        yield url
    finally:
        drop_database(admin_url, url)


@pytest.fixture()
def chain_url(admin_url: URL) -> Iterator[URL]:
    """A new, fully migrated, throwaway database -- dedicated to one test only (see the
    module docstring for why)."""
    url = create_database(admin_url)
    engine = create_engine(url, future=True)
    try:
        apply_roles(engine)
    finally:
        engine.dispose()
    migrate(url)
    try:
        yield url
    finally:
        drop_database(admin_url, url)


@pytest.fixture()
def chain_engine(chain_url: URL) -> Iterator[Engine]:
    engine = create_engine(chain_url, future=True)
    try:
        yield engine
    finally:
        engine.dispose()


# --- migration round trip (Scope 1) --------------------------------------------------------


def test_migration_adds_nullable_columns_and_rolls_back_cleanly(fresh_db: URL) -> None:
    """Applies cleanly against a table that already has rows (an honest NULL sentinel, not
    a backfilled chain) and the downgrade is always safe."""
    cfg = _alembic(fresh_db)
    my_revision = _revision_ending_with(cfg, "_audit_hash_chain")
    before = _down_revision_of(cfg, my_revision)
    command.upgrade(cfg, before)
    engine = create_engine(fresh_db, future=True)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO audit_events (event_type, result)"
                    " VALUES ('login_success', 'success')"
                )
            )
        command.upgrade(cfg, "head")
        with engine.connect() as conn:
            prev_hash, row_hash = conn.execute(
                text("SELECT prev_hash, hash FROM audit_events WHERE event_type = 'login_success'")
            ).one()
        assert prev_hash is None
        assert row_hash is None
        command.downgrade(cfg, before)
        with engine.connect() as conn:
            cols = {
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns"
                        " WHERE table_name = 'audit_events'"
                    )
                )
            }
        assert "hash" not in cols
        assert "prev_hash" not in cols
        command.upgrade(cfg, "head")  # leave the database migrated before fixture teardown
    finally:
        engine.dispose()


# --- common failures (Scope 6) -------------------------------------------------------------


def test_verify_chain_reports_clean_on_an_untouched_log(chain_engine: Engine) -> None:
    with Session(chain_engine) as session:
        for i in range(4):
            audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result=f"ok-{i}")
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert ok, message
    assert "verified clean" in message


# --- AUDIT_CHAIN_HMAC_SECRET is a DEDICATED key, never LOCKOUT_HMAC_SECRET ------------------


def test_chain_secret_is_the_dedicated_audit_chain_setting_not_lockout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-fix code, which read LOCKOUT_HMAC_SECRET for the chain: here the two
    settings hold DIFFERENT values and only AUDIT_CHAIN_HMAC_SECRET may drive the chain."""
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "totally-different-value-" + "z" * 20)
    assert audit._chain_secret() == SECRET


def test_chain_written_under_one_secret_does_not_verify_under_another(
    chain_engine: Engine,
) -> None:
    """A chain written while AUDIT_CHAIN_HMAC_SECRET=SECRET must NOT verify against a
    DIFFERENT candidate key -- the edge case a secret rotation (or an attacker guessing a
    wrong/old key) would hit. Proves ``chain_hash`` genuinely depends on the secret, not just
    on the row's own fields."""
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="ok")
        session.commit()
        ok_same, _ = verify_chain(session, SECRET)
        ok_other, message_other = verify_chain(session, "a-completely-different-key-" + "y" * 20)
    assert ok_same
    assert not ok_other
    assert "stored hash does not match" in message_other


def test_chain_verification_is_unaffected_by_rotating_lockout_hmac_secret(
    chain_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Edge case: an operator rotates LOCKOUT_HMAC_SECRET (e.g. after a suspected leak)
    without touching AUDIT_CHAIN_HMAC_SECRET at all -- the audit chain, a SEPARATE trust
    boundary, must keep verifying exactly as before. Fails if the two settings were ever
    silently merged back into one."""
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="ok")
        session.commit()
        monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "rotated-lockout-secret-" + "w" * 20)
        ok, message = verify_chain(session, audit._chain_secret())
    assert ok, message


def test_verify_chain_detects_a_hand_tampered_row(chain_engine: Engine) -> None:
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="ok")
        audit.record_event(session, audit.EVENT_LOGIN_FAILURE, result="bad")
        session.commit()
        session.execute(text("UPDATE audit_events SET result = 'tampered' WHERE result = 'bad'"))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert not ok
    assert "stored hash does not match" in message


def test_verify_chain_detects_a_deleted_middle_row(chain_engine: Engine) -> None:
    """A direct-DB-access attacker deleting a row out of the middle (bypassing the app role
    entirely) splits the chain into two disconnected fragments."""
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="a")
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="b")
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="c")
        session.commit()
        session.execute(text("DELETE FROM audit_events WHERE result = 'b'"))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert not ok
    assert "disconnected" in message


# --- unlikely-but-plausible edge cases (Scope 7, required by this project's edge-case rule) ---


def test_verify_chain_tolerates_retention_pruning_the_oldest_rows(chain_engine: Engine) -> None:
    """Deleting the OLDEST row(s) -- the legitimate, age-based retention sweep -- must never
    be confused for the middle-deletion attack above: there is still exactly one starting
    point afterwards."""
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="old")
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="mid")
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result="new")
        session.commit()
        ok_before, message_before = verify_chain(session, SECRET)
        assert ok_before, message_before
        session.execute(text("DELETE FROM audit_events WHERE result = 'old'"))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert ok, message
    assert "oldest remaining protected row" in message


def test_two_racing_writers_never_fork_the_chain(chain_url: URL) -> None:
    """Two concurrent sessions calling ``record_event`` at the same instant must never both
    chain off the same previous row (a lost-update/fork) -- the advisory lock in
    ``record_event`` serialises them."""
    engine_a = create_engine(chain_url, future=True)
    engine_b = create_engine(chain_url, future=True)
    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def _write(engine: Engine, label: str) -> None:
        try:
            with Session(engine) as session:
                barrier.wait(timeout=5)
                audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, result=label)
                session.commit()
        except BaseException as exc:  # noqa: BLE001 - surfaced via `errors`, not swallowed
            errors.append(exc)

    try:
        t1 = threading.Thread(target=_write, args=(engine_a, "race-a"))
        t2 = threading.Thread(target=_write, args=(engine_b, "race-b"))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
    finally:
        engine_a.dispose()
        engine_b.dispose()
    assert not errors, errors
    check_engine = create_engine(chain_url, future=True)
    try:
        with Session(check_engine) as session:
            ok, message = verify_chain(session, SECRET)
    finally:
        check_engine.dispose()
    assert ok, message


def test_chain_tolerates_the_erasure_pseudonymisation_write(chain_engine: Engine) -> None:
    """``rag_app.erasure``'s own ``target`` scrub (for ``login_failure``/``lockout`` rows)
    and its ``audit_events`` ``PURGE_STEPS`` entry (nulls ``user_id`` AND ``user_id_hmac``
    together, in the SAME statement -- a GDPR erasure must leave no durably reversible
    link) both run on a hash-chained row after this block -- neither must ever register as
    tampering."""
    from rag_app.lockout import lockout_key

    user_id = uuid.uuid4()
    target = lockout_key(LOCKOUT_SECRET, f"{user_id.hex}@example.test")
    with Session(chain_engine) as session:
        session.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        audit.record_event(
            session, audit.EVENT_LOGIN_FAILURE, user_id=user_id, target=target, result="invalid"
        )
        audit.record_event(
            session, audit.EVENT_LOCKOUT, user_id=user_id, target=target, result="blocked"
        )
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=user_id, result="ok")
        session.commit()
        ok_before, message_before = verify_chain(session, SECRET)
        assert ok_before, message_before

        assert erasure.request_erasure(session, user_id) is True
        step = next(s for s in erasure.PURGE_STEPS if s.name == "audit_events")
        session.execute(text(step.delete_batch), {"uid": user_id, "n": 1000})
        session.commit()

        row = session.execute(
            text("SELECT user_id, user_id_hmac, target FROM audit_events WHERE result = 'invalid'")
        ).one()
        assert row.user_id is None
        assert row.user_id_hmac is None  # the durable link is gone too, not just user_id
        assert row.target is None

        ok, message = verify_chain(session, SECRET)
    assert ok, message


def test_erasure_shares_the_target_mutable_event_types_constant_with_audit() -> None:
    """`rag_app.erasure`'s own scrub query and `rag_app.audit`'s hash-exclusion rule read
    the SAME frozenset object -- never two separately-typed copies that could silently
    drift apart."""
    assert erasure._AUDIT_EMAIL_KEYED_EVENT_TYPES is audit.TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES


# --- target is covered by the chain outside the erasure-mutable event types ---------------


@pytest.mark.parametrize(
    "event_type",
    [
        audit.EVENT_ROLE_CHANGE,
        audit.EVENT_ADMIN_ACTION,
        audit.EVENT_INVITE_CREATED,
        audit.EVENT_SESSION_REVOKED,
    ],
)
def test_verify_chain_detects_target_tampering_outside_the_erasure_mutable_types(
    chain_engine: Engine, event_type: str
) -> None:
    """`target` is hashed for every event type EXCEPT
    `TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES` (the two erasure pseudonymises) -- tampering
    with it on any OTHER type, including these four, must be detected. Fails on the
    pre-fix code, which excluded `target` for EVERY event type."""
    assert event_type not in audit.TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES
    with Session(chain_engine) as session:
        audit.record_event(session, event_type, target="original-target", result="n/a")
        session.commit()
        session.execute(text("UPDATE audit_events SET target = 'tampered-target'"))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert not ok
    assert "stored hash does not match" in message


# --- chain_hash's field framing is unambiguous (length-prefixed, never a bare separator) --


def _bare_separator_join_hash(
    secret: str,
    prev_hash: str,
    event_type: str,
    result: str | None,
    ip_hmac_value: str | None,
    target: str | None,
) -> str:
    """A standalone copy of the body ``chain_hash`` had before this fix (a bare
    ``"\\x1f".join(...)`` over the five fields, no length prefix) -- confirmed, via
    ``git show`` against this branch's history (never a stash), to be byte-for-byte what the
    function computed before. Kept here only to PROVE the collision below is real, not
    hypothetical: this helper collides on the two splits the next test constructs; the
    CURRENT ``audit.chain_hash`` must not."""
    import hashlib as _hashlib
    import hmac as _hmac

    target_component = (
        "EXCLUDED"
        if event_type in audit.TARGET_MUTABLE_ON_ERASURE_EVENT_TYPES
        else (target or "ABSENT")
    )
    payload = "\x1f".join(
        (prev_hash, event_type, result or "", ip_hmac_value or "", target_component)
    )
    return _hmac.new(secret.encode(), payload.encode(), _hashlib.sha256).hexdigest()


def test_chain_hash_rejects_a_result_target_split_that_collided_on_the_old_bare_join() -> None:
    """A direct-DB attacker who can rewrite ``result``/``target`` on an existing row, with no
    edit to ``prev_hash``/``hash`` and no knowledge of the secret, used to be able to
    re-partition content between the two fields and keep the exact same stored hash -- this
    is the CSP-report shape (an unauthenticated report can make ``target`` carry a
    ``\\x1f`` byte verbatim): splitting the same joined byte string one position later in
    ``result`` and shifting the remainder into ``target`` produced an identical bare-join
    payload either way."""
    prev = "p" * 64
    # Split A: an honest (result, target) pair, target carrying two raw 0x1f bytes (exactly
    # what an unsanitised CSP `blocked-uri` could put there before this fix's own log-hygiene
    # change).
    result_a, target_a = "reported", "script-src:\x1f\x1fX"
    # Split B: the SAME joined bytes, re-partitioned one field boundary later -- the shift a
    # raw `UPDATE result = ..., target = ...` needs, no secret required.
    result_b, target_b = "reported\x1f\x1fscript-src:", "X"

    old_a = _bare_separator_join_hash(SECRET, prev, "csp_report", result_a, None, target_a)
    old_b = _bare_separator_join_hash(SECRET, prev, "csp_report", result_b, None, target_b)
    assert old_a == old_b, "the premise of this test (a real collision on the old code) failed"

    new_a = audit.chain_hash(SECRET, prev, "csp_report", result_a, None, target_a)
    new_b = audit.chain_hash(SECRET, prev, "csp_report", result_b, None, target_b)
    assert new_a != new_b


def test_chain_hash_none_empty_string_and_a_value_are_three_distinct_inputs() -> None:
    """``result``/``ip_hmac_value``/``target`` being ``None`` vs ``""`` vs an actual value
    must never hash the same -- length-prefixing distinguishes "field absent" from "field
    present but empty" (a bare separator join could not)."""
    prev = "q" * 64
    none_result = audit.chain_hash(SECRET, prev, "login_success", None, None, None)
    empty_result = audit.chain_hash(SECRET, prev, "login_success", "", None, None)
    value_result = audit.chain_hash(SECRET, prev, "login_success", "ok", None, None)
    assert len({none_result, empty_result, value_result}) == 3

    none_target = audit.chain_hash(SECRET, prev, "role_change", "n/a", None, None)
    empty_target = audit.chain_hash(SECRET, prev, "role_change", "n/a", None, "")
    value_target = audit.chain_hash(SECRET, prev, "role_change", "n/a", None, "dept-1")
    assert len({none_target, empty_target, value_target}) == 3


def test_chain_hash_handles_unicode_fields_deterministically() -> None:
    """A unicode ``target``/``result`` (e.g. a non-ASCII department name) must hash
    deterministically (same inputs -> same hash, repeat calls) and differ from a
    byte-similar ASCII value -- UTF-8 encoding, never a lossy ``str`` byte-cast."""
    prev = "r" * 64
    unicode_target = "dépt-éè-\U0001f600"
    first = audit.chain_hash(SECRET, prev, "role_change", "ok", None, unicode_target)
    second = audit.chain_hash(SECRET, prev, "role_change", "ok", None, unicode_target)
    assert first == second
    ascii_target = "dept-ee-x"
    assert first != audit.chain_hash(SECRET, prev, "role_change", "ok", None, ascii_target)


def test_verify_chain_detects_the_result_target_repartition_on_a_real_csp_report_row(
    chain_engine: Engine,
) -> None:
    """The same attack as the pure-function regression above, end to end through
    ``record_event``/``verify_chain`` against a real database: a CSP-report-shaped row whose
    ``target`` carries raw ``\\x1f`` bytes verifies clean untouched, and a direct-DB
    ``UPDATE`` that re-partitions ``result``/``target`` (no edit to ``prev_hash``/``hash``,
    no secret needed) is now caught."""
    with Session(chain_engine) as session:
        audit.record_event(
            session,
            audit.EVENT_CSP_REPORT,
            result="reported",
            target="script-src:\x1f\x1fX",
        )
        session.commit()
        ok_before, message_before = verify_chain(session, SECRET)
        assert ok_before, message_before

        session.execute(
            text("UPDATE audit_events SET result = :r, target = :t"),
            {"r": "reported\x1f\x1fscript-src:", "t": "X"},
        )
        session.commit()
        ok_after, message_after = verify_chain(session, SECRET)
    assert not ok_after
    assert "stored hash does not match" in message_after


def test_verify_chain_accepts_a_csp_report_row_with_control_characters_in_target(
    chain_engine: Engine,
) -> None:
    """A CSP-report-shaped ``target`` containing other control bytes (not just ``\\x1f``) --
    the shape a report's ``blocked-uri`` could still reach by writing straight to the
    database, bypassing ``rag_app.csp_report.blocked_origin``'s own sanitiser entirely --
    chains and verifies exactly like any other value; the fix is in the framing, never in
    rejecting unusual bytes. (No ``\\x00``: a Postgres ``text`` column rejects a NUL byte
    outright, a separate, pre-existing DB-level constraint not exercised here.)"""
    with Session(chain_engine) as session:
        audit.record_event(
            session,
            audit.EVENT_CSP_REPORT,
            result="reported",
            target="script-src:\x01\r\n\x1b[31mX",
        )
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert ok, message


# --- user_id is hashed when non-NULL, so a reassignment is detected -----------------------


def test_verify_chain_detects_a_user_id_reassignment(chain_engine: Engine) -> None:
    """A row's `user_id` changed to a DIFFERENT live user -- never something erasure's own
    `PURGE_STEPS` step does (it only ever NULLS this column) -- must be detected. Fails on
    the pre-fix code, which excluded `user_id` entirely."""
    original = uuid.uuid4()
    other_user = uuid.uuid4()
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=original, result="ok")
        session.commit()
        session.execute(text("UPDATE audit_events SET user_id = :o"), {"o": other_user})
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert not ok
    assert "user_id does not match" in message


def test_verify_chain_tolerates_user_id_and_user_id_hmac_nulled_together(
    chain_engine: Engine,
) -> None:
    """The counterpart to the reassignment test above: nulling BOTH `user_id` AND
    `user_id_hmac` together (what erasure's own `PURGE_STEPS` step does, and the ONLY
    shape erasure ever produces) is tolerated -- `rag_app.audit.user_id_hmac_problem`'s
    documented line between the three outcomes."""
    user_id = uuid.uuid4()
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=user_id, result="ok")
        session.commit()
        session.execute(text("UPDATE audit_events SET user_id = NULL, user_id_hmac = NULL"))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert ok, message


@pytest.mark.parametrize(
    "sql",
    [
        # user_id nulled but user_id_hmac left behind -- exactly the durable, re-identifiable
        # link a legitimate erasure (which always nulls both together) must never leave.
        "UPDATE audit_events SET user_id = NULL",
        # the other direction: user_id_hmac nulled but user_id left behind.
        "UPDATE audit_events SET user_id_hmac = NULL",
    ],
)
def test_verify_chain_detects_user_id_hmac_inconsistency(chain_engine: Engine, sql: str) -> None:
    """Erasure NEVER produces a row where exactly one of `user_id`/`user_id_hmac` is NULL
    (its own `PURGE_STEPS` step nulls both in the SAME statement) -- a row in that shape is
    reported as inconsistent, not silently tolerated like a genuine erasure. Fails on a
    design that only ever checks `user_id`'s own value against a stale `user_id_hmac`."""
    user_id = uuid.uuid4()
    with Session(chain_engine) as session:
        audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=user_id, result="ok")
        session.commit()
        session.execute(text(sql))
        session.commit()
        ok, message = verify_chain(session, SECRET)
    assert not ok
    assert "inconsistency" in message


# --- rows written through a newer safe-write path chain correctly too ---------------------


def test_verify_chain_stays_clean_after_a_hidden_text_citation_audit_write(
    chain_engine: Engine,
) -> None:
    """Integration proof, not a reimplementation: calls the REAL
    ``rag_app.api.conversations._record_hidden_text_citations`` (the hidden-text detector's
    own safe-write path, landed on `next` after this block's own hash chain), against a real
    migrated database, and verifies the resulting row chains and verifies clean exactly like
    every other emitter's row does."""
    from rag_app.api.conversations import _record_hidden_text_citations
    from rag_app.generation import Answer, Citation

    user_id = uuid.uuid4()
    with Session(chain_engine) as session:
        session.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        answer = Answer(
            text="See [1].",
            citations=[
                Citation(
                    marker=1,
                    chunk_uid="doc::1",
                    heading="Vendor Access Policy",
                    version="2026",
                    effective_date=None,
                    hidden_text=True,
                    hidden_text_reasons=("low_contrast_span",),
                )
            ],
        )

        _record_hidden_text_citations(session, user_id, answer)
        session.commit()

        row = session.execute(
            text(
                "SELECT target, result FROM audit_events WHERE event_type = 'hidden_text_detected'"
            )
        ).one()
        assert row.target == "doc::1"  # the chunk_uid, never the chunk's own text
        assert row.result == "low_contrast_span"

        ok, message = verify_chain(session, SECRET)
    assert ok, message
