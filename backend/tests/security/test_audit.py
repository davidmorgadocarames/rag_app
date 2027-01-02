"""``rag_app.audit`` (0010, T15.3.1-5, DEBT-007): the single writer every emitter call site
uses, the event-type vocabulary, the IP digest helper and the retention sweep."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.db.models import AuditEvent

pytestmark = pytest.mark.db

# T13.16.1-style pin (same spirit as test_features.py's DoD-grandfathered-ids count): a
# future PR adding a new event type must touch this number deliberately, not silently widen
# the vocabulary a test never checks.
EXPECTED_EVENT_TYPE_COUNT = 32  # T15.9.1/T15.9.2: +2; T15.9.4: +3 invite_* events
# T15.11.1: +1 mfa_lockout (block 15-H-mfa)
# T15.19.1: +2 export_requested/export_downloaded (block dsar-export, dormant/X13)
# Optional SSO (dormant/X13): +3 -- a successful login, the one-time account-creation
# event, and re-resolving the department on every login actually changing it.
# T15.24.5: +2 authz_denied/unexpected_error (block asvs-audit)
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


def test_retention_sweep_default_is_at_least_a_month() -> None:
    """A documentation-level floor, not a precise figure: GDPR retention periods are a
    product/legal decision (the project plan's 15.3), this only guards against an accidental
    near-zero default that would silently wipe recent, still-useful audit history."""
    assert audit.AUDIT_RETENTION_DAYS >= 30


def test_anomaly_event_types_are_a_subset_of_event_types() -> None:
    assert audit.ANOMALY_EVENT_TYPES <= audit.EVENT_TYPES


def test_authz_denied_and_unexpected_error_are_anomaly_event_types() -> None:
    """T15.24.5: both are attacker/incident signals, same category as
    EVENT_LOGIN_FAILURE/EVENT_RATE_LIMIT_BLOCK -- the dashboard banner must count them."""
    assert audit.EVENT_AUTHZ_DENIED in audit.ANOMALY_EVENT_TYPES
    assert audit.EVENT_UNEXPECTED_ERROR in audit.ANOMALY_EVENT_TYPES


# --- dedup (T15.24.5) -----------------------------------------------------------------------


def test_record_deduped_event_writes_one_row_for_the_first_occurrence(db_engine: Engine) -> None:
    key = f"dedup-{uuid.uuid4()}"
    target = f"admin:read-{key}"
    with Session(db_engine) as session:
        occurrence_count = audit.record_deduped_event(
            session,
            audit.EVENT_AUTHZ_DENIED,
            dedup_key=key,
            window_seconds=60,
            target=target,
            result="permission_denied",
        )
        session.commit()
        assert occurrence_count == 1
        row = session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == audit.EVENT_AUTHZ_DENIED, AuditEvent.target == target
            )
        )
        assert row is not None
        assert row.result == "permission_denied"


def test_record_deduped_event_suppresses_rapid_repeats_within_the_window(
    db_engine: Engine,
) -> None:
    """RED->GREEN (T15.24.5): N rapid denials from the SAME dedup_key produce FEWER than N
    audit_events rows -- a permission-probing scanner cannot flood the log."""
    key = f"dedup-{uuid.uuid4()}"
    target = f"admin:read-{key}"
    with Session(db_engine) as session:
        counts = [
            audit.record_deduped_event(
                session,
                audit.EVENT_AUTHZ_DENIED,
                dedup_key=key,
                window_seconds=60,
                target=target,
                result="permission_denied",
            )
            for _ in range(10)
        ]
        session.commit()
        assert counts == list(range(1, 11))
        rows = session.scalars(
            select(AuditEvent).where(
                AuditEvent.event_type == audit.EVENT_AUTHZ_DENIED, AuditEvent.target == target
            )
        ).all()
        assert len(rows) == 1, "10 rapid occurrences of the SAME key must collapse to 1 row"


def test_record_deduped_event_a_different_key_is_never_suppressed(db_engine: Engine) -> None:
    """A DIFFERENT dedup_key (a different user/permission pair) is never deduped against an
    unrelated one -- otherwise one noisy account would mask everyone else's denials."""
    with Session(db_engine) as session:
        for i in range(5):
            key = f"dedup-distinct-{uuid.uuid4()}-{i}"
            occurrence_count = audit.record_deduped_event(
                session,
                audit.EVENT_AUTHZ_DENIED,
                dedup_key=key,
                window_seconds=60,
                target=f"admin:read-{key}",
                result="permission_denied",
            )
            assert occurrence_count == 1
        session.commit()


def test_record_deduped_event_a_fresh_window_writes_again(db_engine: Engine) -> None:
    """A slow, deliberate probe (one request per window, never within the SAME window) must
    never be silently unrecorded after the first hit -- see the ADR's window-length note."""
    key = f"dedup-{uuid.uuid4()}"
    with Session(db_engine) as session:
        first = audit.record_deduped_event(
            session, audit.EVENT_AUTHZ_DENIED, dedup_key=key, window_seconds=60, result="r"
        )
        session.commit()
        assert first == 1
        # Simulate the window having already elapsed (age the row directly rather than
        # sleeping 60s in a test).
        session.execute(
            text(
                "UPDATE audit_event_dedup SET window_started_at = now() - interval '61 seconds'"
                " WHERE dedup_key = :k"
            ),
            {"k": key},
        )
        session.commit()
        second = audit.record_deduped_event(
            session, audit.EVENT_AUTHZ_DENIED, dedup_key=key, window_seconds=60, result="r"
        )
        session.commit()
        assert second == 1, "a fresh window must write a fresh row, never stay suppressed"
        rows = session.scalars(
            select(AuditEvent).where(AuditEvent.event_type == audit.EVENT_AUTHZ_DENIED)
        ).all()
        assert len([r for r in rows if r.result == "r"]) == 2


def test_sweep_event_dedup_deletes_only_stale_rows(db_engine: Engine) -> None:
    old_key, fresh_key = f"old-{uuid.uuid4()}", f"fresh-{uuid.uuid4()}"
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO audit_event_dedup (dedup_key, window_started_at, occurrence_count)"
                " VALUES (:k, now() - interval '2 days', 1)"
            ),
            {"k": old_key},
        )
        conn.execute(
            text(
                "INSERT INTO audit_event_dedup (dedup_key, window_started_at, occurrence_count)"
                " VALUES (:k, now(), 1)"
            ),
            {"k": fresh_key},
        )
    deleted = audit.sweep_event_dedup(db_engine, retention_days=1, batch_size=1000)
    assert deleted >= 1
    with db_engine.connect() as conn:
        remaining = set(
            conn.execute(
                text("SELECT dedup_key FROM audit_event_dedup WHERE dedup_key = ANY(:ks)"),
                {"ks": [old_key, fresh_key]},
            ).scalars()
        )
    assert old_key not in remaining
    assert fresh_key in remaining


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
