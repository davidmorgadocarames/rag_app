"""``rag_app.audit`` (0010, T15.3.1-5, DEBT-007): the single writer every emitter call site
uses, the event-type vocabulary, the IP digest helper and the retention sweep."""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, create_engine, event, select, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.db.models import AuditEvent
from rag_app.request_log import store as request_log_store

pytestmark = pytest.mark.db

# T13.16.1-style pin (same spirit as test_features.py's DoD-grandfathered-ids count): a
# future PR adding a new event type must touch this number deliberately, not silently widen
# the vocabulary a test never checks.
EXPECTED_EVENT_TYPE_COUNT = 27  # T15.9.1/T15.9.2: +2; T15.9.4: +3 invite_* events
# T15.11.1: +1 mfa_lockout
# T15.19.1: +2 export_requested/export_downloaded
# +3 canary_leak/jailbreak_blocked/identity_override (also written to the permanent audit
# log now, not only the 30-day security-alert e-mail table)
# +1 hidden_text_detected: a flagged citation actually shown to a user


def test_event_types_count_is_pinned() -> None:
    assert len(audit.EVENT_TYPES) == EXPECTED_EVENT_TYPE_COUNT


def test_the_three_security_alert_kinds_are_audit_event_types() -> None:
    """The e-mail alert ``kind`` strings (``record_security_event_safe(kind=...)`` at the
    ``generation.py``/``output_guard.py`` call sites) and the audit event types must be the
    SAME literal strings -- no translation layer between the two tables."""
    assert audit.EVENT_CANARY_LEAK == "canary_leak"
    assert audit.EVENT_JAILBREAK_BLOCKED == "jailbreak_blocked"
    assert audit.EVENT_IDENTITY_OVERRIDE == "identity_override"
    for event_type in (
        audit.EVENT_CANARY_LEAK,
        audit.EVENT_JAILBREAK_BLOCKED,
        audit.EVENT_IDENTITY_OVERRIDE,
    ):
        assert event_type in audit.EVENT_TYPES


def test_record_event_rejects_an_unknown_event_type(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        with pytest.raises(ValueError, match="unknown audit event type"):
            audit.record_event(session, "not_a_real_event", result="n/a")


def test_record_event_safe_swallows_an_unknown_event_type_and_leaves_the_session_usable(
    db_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """``record_event_safe`` never raises even on the same bad input that makes the plain
    ``record_event`` raise (above) -- and the caller's own session must stay usable
    afterwards (the SAVEPOINT rolled back only the failed row, never the outer
    transaction)."""
    user_id = uuid.uuid4()
    with caplog.at_level("WARNING", logger="rag_app.audit"):
        with Session(db_engine) as session:
            audit.record_event_safe(session, "not_a_real_event", result="n/a")
            # The session is still perfectly usable for the caller's own work.
            session.execute(
                text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
                {"u": user_id, "e": f"{user_id.hex}@example.test"},
            )
            audit.record_event(session, audit.EVENT_LOGIN_SUCCESS, user_id=user_id)
            session.commit()
    assert "not_a_real_event" in caplog.text
    with db_engine.connect() as conn:
        row = conn.execute(
            text("SELECT event_type FROM audit_events WHERE user_id = :u"), {"u": user_id}
        ).one()
    assert row.event_type == audit.EVENT_LOGIN_SUCCESS


def test_record_event_safe_swallows_a_flush_time_failure(
    db_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """A failure that only surfaces at flush time (not immediately on ``session.add``, e.g.
    a NOT NULL violation on ``result``) must also be caught here, never at the caller's own
    later commit -- the exact gap a bare ``session.add`` + deferred flush would leave open
    on a hot path that commits once per streamed event."""
    with caplog.at_level("WARNING", logger="rag_app.audit"):
        with Session(db_engine) as session:
            audit.record_event_safe(
                session,
                audit.EVENT_LOGIN_SUCCESS,
                result=None,  # type: ignore[arg-type] -- NOT NULL column, flush-time failure
            )
            # Still usable: an unrelated, valid write on the same session commits cleanly.
            # A different event type from the one above -- never `EVENT_LOGIN_SUCCESS`,
            # which `test_record_event_writes_the_row` queries for unscoped.
            audit.record_event(session, audit.EVENT_MFA_ENROLL, result="success")
            session.commit()
    assert "login_success" in caplog.text


def test_record_event_safe_swallows_a_begin_nested_failure(
    db_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """Even a failure to open the SAVEPOINT itself (e.g. the connection is already broken)
    must not propagate."""

    def _broken_begin_nested() -> None:
        raise RuntimeError("connection lost")

    with caplog.at_level("WARNING", logger="rag_app.audit"):
        with Session(db_engine) as session:
            session.begin_nested = _broken_begin_nested  # type: ignore[method-assign]
            audit.record_event_safe(session, audit.EVENT_LOGIN_SUCCESS)
    assert "login_success" in caplog.text


def test_record_event_writes_the_row(db_engine: Engine) -> None:
    user_id = uuid.uuid4()
    with Session(db_engine) as session:
        session.execute(
            text("INSERT INTO users (id, email, password_hash) VALUES (:u, :e, 'x')"),
            {"u": user_id, "e": f"{user_id.hex}@example.test"},
        )
        audit.record_event(
            session,
            audit.EVENT_LOGIN_SUCCESS,
            user_id=user_id,
            target="t",
            result="success",
            ip_hmac_value="deadbeef",
        )
        session.commit()
        # Scoped by `user_id` (not just `event_type`): the harness database is shared,
        # uncommitted-rollback-free across tests in this module, and other tests in this
        # file now also write `EVENT_LOGIN_SUCCESS` rows with their own `user_id` -- an
        # unscoped query would otherwise non-deterministically pick up one of those instead.
        row = session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == audit.EVENT_LOGIN_SUCCESS,
                AuditEvent.user_id == user_id,
            )
        )
        assert row is not None
        assert row.user_id == user_id
        assert row.target == "t"
        assert row.result == "success"
        assert row.ip_hmac == "deadbeef"


def test_ip_hmac_is_deterministic_and_never_the_raw_ip() -> None:
    digest = audit.ip_hmac("secret", "203.0.113.7")
    assert digest == audit.ip_hmac("secret", "203.0.113.7")
    assert "203.0.113.7" not in digest
    assert digest != audit.ip_hmac("other-secret", "203.0.113.7")


def test_retention_sweep_deletes_only_rows_older_than_the_cutoff(db_engine: Engine) -> None:
    old_id, fresh_id = uuid.uuid4(), uuid.uuid4()
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_events (id, event_type, result, created_at)"
                " VALUES (:i, 'login_success', 'success', now() - interval '100 days')"
            ),
            {"i": old_id},
        )
        conn.execute(
            text(
                "INSERT INTO audit_events (id, event_type, result, created_at)"
                " VALUES (:i, 'login_success', 'success', now())"
            ),
            {"i": fresh_id},
        )
    deleted = audit.retention_sweep(db_engine, retention_days=90, batch_size=1000)
    assert deleted >= 1
    with db_engine.connect() as conn:
        remaining = set(
            conn.execute(
                text("SELECT id FROM audit_events WHERE id = ANY(:ids)"),
                {"ids": [old_id, fresh_id]},
            ).scalars()
        )
    assert old_id not in remaining
    assert fresh_id in remaining


# --- both sweeps, run as the role they actually run as in production ----------------------


@pytest.fixture()
def retention_engine(db_url: URL) -> Iterator[Engine]:
    """Connections that run as ``secrag_retention`` (``SET ROLE`` on connect) -- same shape
    as ``test_erasure.py``'s own ``purger_engine`` fixture for ``secrag_purger``. The owner
    connection every other test in this file uses (``db_engine``) has FULL privileges, so it
    can never catch a grant the role itself is actually missing in production (compose /
    the k8s CronJob)."""
    engine = create_engine(db_url, future=True)

    @event.listens_for(engine, "connect")
    def _as_retention(dbapi_conn, _record):  # type: ignore[no-untyped-def]
        with dbapi_conn.cursor() as cur:
            cur.execute("SET ROLE secrag_retention")
        dbapi_conn.commit()

    try:
        yield engine
    finally:
        engine.dispose()


def test_retention_sweep_runs_as_secrag_retention_for_audit_events(
    db_engine: Engine, retention_engine: Engine
) -> None:
    """``secrag_retention`` only has SELECT + DELETE on ``audit_events``
    (migration 0010) -- running the sweep AS that role (not the owner ``db_engine`` every
    other test here uses) is the only way to catch a privilege the role is actually missing
    in production."""
    old_id = uuid.uuid4()
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_events (id, event_type, result, created_at)"
                " VALUES (:i, 'login_success', 'success', now() - interval '100 days')"
            ),
            {"i": old_id},
        )
    deleted = audit.retention_sweep(retention_engine, retention_days=90, batch_size=1000)
    assert deleted >= 1
    with db_engine.connect() as conn:
        remaining = conn.execute(
            text("SELECT 1 FROM audit_events WHERE id = :i"), {"i": old_id}
        ).first()
    assert remaining is None


def test_retention_sweep_runs_as_secrag_retention_for_request_log(
    db_engine: Engine, retention_engine: Engine
) -> None:
    """``request_log`` side of the same check -- same reasoning, same grant shape
    (migration 0021: SELECT + DELETE only, no UPDATE)."""
    with Session(db_engine) as session:
        old = request_log_store.record_request(session, kind="chat", result="ok")
        session.commit()
    with db_engine.begin() as conn:
        conn.execute(
            text("UPDATE request_log SET created_at = now() - interval '8 days' WHERE id = :i"),
            {"i": old.id},
        )
    deleted = request_log_store.retention_sweep(retention_engine, retention_days=7, batch_size=1000)
    assert deleted >= 1
    with db_engine.connect() as conn:
        remaining = conn.execute(
            text("SELECT 1 FROM request_log WHERE id = :i"), {"i": old.id}
        ).first()
    assert remaining is None


def test_retain_cli_end_to_end_also_purges_old_request_log_rows(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DB-backed end-to-end: runs ``python -m rag_app.audit retain`` (the exact CLI the
    compose `audit-retention` service and the k8s `audit-retention` CronJob both run)
    against a real database and proves it
    deletes an old `request_log` row too, not just `audit_events` -- `request_log`'s own
    `secrag_retention` grant (migration 0021) was already there; only the wiring was
    missing. ``make_engine`` is monkeypatched to the test's own `db_engine` so this stays a
    single-process test (no second real connection pool, no role/password needed here --
    the role itself is proven separately by `backend/tests/security/test_db_roles.py`)."""
    monkeypatch.setattr("rag_app.db.session.make_engine", lambda *a, **k: db_engine)
    with Session(db_engine) as session:
        old = request_log_store.record_request(session, kind="chat", result="ok")
        session.commit()
    with db_engine.begin() as conn:
        conn.execute(
            text("UPDATE request_log SET created_at = now() - interval '8 days' WHERE id = :i"),
            {"i": old.id},
        )

    exit_code = audit.main(["retain"])

    assert exit_code == 0
    with Session(db_engine) as session:
        assert request_log_store.get_request(session, old.id) is None


def test_retention_sweep_default_is_at_least_a_month() -> None:
    """A documentation-level floor, not a precise figure: GDPR retention periods are a
    product/legal decision (the project plan's 15.3), this only guards against an accidental
    near-zero default that would silently wipe recent, still-useful audit history."""
    assert audit.AUDIT_RETENTION_DAYS >= 30


def test_anomaly_event_types_are_a_subset_of_event_types() -> None:
    assert audit.ANOMALY_EVENT_TYPES <= audit.EVENT_TYPES


def test_csp_report_background_task_writes_an_audit_event(db_engine: Engine) -> None:
    """``rag_app.csp_report``'s ``_record_csp_report_events`` (T15.3.2): a ``BackgroundTask``
    with its own engine (``make_engine()``, which reads the SAME ``DATABASE_URL`` the ``db``
    harness already points at the test database for the duration of this test), never a
    request-scoped session (the route itself must keep working with no live DB at all --
    see that module's docstring)."""
    from rag_app.csp_report import _record_csp_report_events

    _record_csp_report_events([("style-src", "https://evil.example")])
    with db_engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT target, result FROM audit_events"
                " WHERE event_type = 'csp_report' ORDER BY created_at DESC LIMIT 1"
            )
        ).one()
    assert row == ("style-src:https://evil.example", "reported")
