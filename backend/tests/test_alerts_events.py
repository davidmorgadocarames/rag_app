"""``rag_app.alerts.record_security_event`` (T15.11.2): X10 atomic upsert, same reasoning
and structural-companion shape as ``test_lockout.py``'s own tests for
``rag_app.lockout.record_failed_login``.
"""

from __future__ import annotations

import inspect
import threading
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.alerts.events import _RECORD_EVENT_SQL, record_security_event

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def _clean_security_alerts_after_every_test(db_engine: Engine) -> Iterator[None]:
    """Root cause of the real-Postgres ``db-tests`` failure found by the full gate run on
    15-H-alerts (5 mails sent instead of 1): unlike every other per-key table in this
    codebase, ``rag_app.alerts.service.process_pending_alerts`` does a GLOBAL, unbounded
    sweep over every row with ``pending_count > 0`` -- by DESIGN (a real purge run must
    never silently skip an old, never-sent alert; there is no age filter to protect it the
    way ``purge_expired_lockouts`` has one). Against the REAL harness database (``db_engine``
    is only function-scoped, no per-test transaction rollback) a row THIS file's own tests
    deliberately leave pending forever (``test_first_occurrence_creates_a_pending_row``,
    ``test_repeated_occurrences_of_the_same_key_accumulate``, the concurrency race test)
    would otherwise be swept up and e-mailed by the NEXT test anywhere in the suite that
    calls ``process_pending_alerts`` (``test_alerts_service.py``, which runs right after this
    file alphabetically). Same established fix shape as ``test_client_ip.py``'s own
    ``_clear_audit_events_after_every_test`` (15-C-fix5, the exact same class of bug for a
    different global table) -- clean the SHARED table, never touch the production SELECT
    (it is correct as written)."""
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM security_alert_daily"))


def _key() -> str:
    return "test-alert-" + uuid.uuid4().hex[:10]


def test_record_security_event_is_a_single_atomic_statement() -> None:
    source = inspect.getsource(record_security_event)
    assert source.count("session.execute(") == 1, (
        "record_security_event must issue exactly one DB statement (a single atomic"
        " upsert), not a SELECT followed by a separate UPDATE"
    )
    assert "select(" not in source and "session.query(" not in source
    assert "INSERT INTO security_alerts" in _RECORD_EVENT_SQL
    assert "ON CONFLICT" in _RECORD_EVENT_SQL and "DO UPDATE SET" in _RECORD_EVENT_SQL


def test_first_occurrence_creates_a_pending_row(db_engine: Engine) -> None:
    key = _key()
    with Session(db_engine) as session:
        record_security_event(session, kind="account_lockout", dedup_key=key, detail="d1")
        session.commit()
        row = session.execute(
            text(
                "SELECT kind, detail, occurrence_count, pending_count, sent_at"
                " FROM security_alerts WHERE dedup_key = :k"
            ),
            {"k": key},
        ).one()
    assert row.kind == "account_lockout"
    assert row.detail == "d1"
    assert row.occurrence_count == 1
    assert row.pending_count == 1
    assert row.sent_at is None


def test_repeated_occurrences_of_the_same_key_accumulate(db_engine: Engine) -> None:
    """A storm: N occurrences of the SAME dedup_key before anything is sent accumulate into
    ONE row -- the "a lockout storm sends one deduped mail" done-when's recording half."""
    key = _key()
    with Session(db_engine) as session:
        for _ in range(7):
            record_security_event(session, kind="account_lockout", dedup_key=key)
            session.commit()
        row = session.execute(
            text(
                "SELECT occurrence_count, pending_count FROM security_alerts WHERE dedup_key = :k"
            ),
            {"k": key},
        ).one()
    assert row.occurrence_count == 7
    assert row.pending_count == 7


def test_concurrent_occurrences_of_the_same_key_lose_no_updates(db_engine: Engine) -> None:
    key = _key()
    thread_count = 8
    barrier = threading.Barrier(thread_count)

    def fire() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            record_security_event(session, kind="account_lockout", dedup_key=key)
            session.commit()

    threads = [threading.Thread(target=fire) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    with Session(db_engine) as session:
        count = session.execute(
            text("SELECT occurrence_count FROM security_alerts WHERE dedup_key = :k"), {"k": key}
        ).scalar_one()
    assert count == thread_count, "lost update: the atomic upsert regressed to SELECT-then-UPDATE"


# --- sanitisation (DA-15-H-alerts-2) --------------------------------------------------------


def test_kind_and_detail_are_stripped_of_control_chars_and_capped(db_engine: Engine) -> None:
    """``EmailMessage.__setitem__`` raises an unhandled ``ValueError`` on CR/LF in a header
    -- a ``kind``/``detail`` carrying one used to escape ``rag_app.emailer._send``'s own
    ``except OSError`` and abort the whole hourly purge run (DA-15-H-alerts-2). Sanitised at
    THIS boundary, so nothing downstream can ever see a raw control character again."""
    key = _key()
    evil_kind = "account_lockout\r\nBcc: attacker@evil.test"
    evil_detail = "line one\r\nline two\x00\x07control" + ("x" * 1000)
    with Session(db_engine) as session:
        record_security_event(session, kind=evil_kind, dedup_key=key, detail=evil_detail)
        session.commit()
        row = session.execute(
            text("SELECT kind, detail FROM security_alerts WHERE dedup_key = :k"), {"k": key}
        ).one()
    assert "\r" not in row.kind and "\n" not in row.kind and "\x00" not in row.kind
    assert "\r" not in row.detail and "\n" not in row.detail and "\x00" not in row.detail
    assert len(row.kind) <= 64
    assert len(row.detail) <= 500
