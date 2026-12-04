"""``rag_app.alerts.record_security_event`` (T15.11.2): X10 atomic upsert, same reasoning
and structural-companion shape as ``test_lockout.py``'s own tests for
``rag_app.lockout.record_failed_login``.
"""

from __future__ import annotations

import inspect
import threading
import uuid

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.alerts.events import _RECORD_EVENT_SQL, record_security_event

pytestmark = pytest.mark.db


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
