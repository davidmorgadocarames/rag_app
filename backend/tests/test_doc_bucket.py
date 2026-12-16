"""T17.3b.6 (block docgen-bucket, dormant/X13): `rag_app.quota.doc_bucket` -- atomic consume
(no race under real concurrency), lazy refill from timestamps, web/mcp channel independence,
admin override persistence, and the 429 contract the future consumers (17-doc-gen,
17-mcp-docgen) will build on. Library-level only; the HTTP surface is covered by
`test_doc_bucket_api.py`."""

from __future__ import annotations

import datetime as dt
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.quota import doc_bucket

pytestmark = pytest.mark.db


@pytest.fixture(autouse=True)
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENV", "dev")


def _make_user(engine: Engine) -> uuid.UUID:
    from rag_app.db.models import User
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"docbucket-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple"),
        )
        session.add(user)
        session.commit()
        return user.id


def _row(engine: Engine, user_id: uuid.UUID, channel: str) -> Any:
    with engine.connect() as conn:
        return conn.execute(
            text(
                "SELECT capacity, refill_seconds, tokens, refill_anchor"
                " FROM doc_token_buckets WHERE user_id = :uid AND channel = :c"
            ),
            {"uid": user_id, "c": channel},
        ).first()


# --- pure, no database -----------------------------------------------------------------------


def test_available_and_next_clamps_to_capacity_and_reports_no_next_when_full() -> None:
    now = dt.datetime(2026, 12, 16, tzinfo=dt.UTC)
    available, next_at = doc_bucket._available_and_next(
        capacity=5, refill_seconds=100, tokens=5, refill_anchor=now, now=now
    )
    assert available == 5
    assert next_at is None


def test_available_and_next_computes_whole_intervals_only() -> None:
    anchor = dt.datetime(2026, 12, 16, tzinfo=dt.UTC)
    # 250s elapsed, 100s/token -> 2 whole refills, 50s already into the 3rd interval.
    now = anchor + dt.timedelta(seconds=250)
    available, next_at = doc_bucket._available_and_next(
        capacity=5, refill_seconds=100, tokens=1, refill_anchor=anchor, now=now
    )
    assert available == 3  # 1 + 2, clamped to capacity 5
    assert next_at == now + dt.timedelta(seconds=50)


# --- consume(): first use, lazy refill, admin override persistence ----------------------------


def test_consume_creates_a_full_bucket_from_account_type_defaults_then_decrements(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        result = doc_bucket.consume(session, user_id, "web", account_type="normal")
    assert result.allowed is True
    assert result.capacity == doc_bucket.DEFAULTS["normal"].capacity
    assert result.tokens_remaining == doc_bucket.DEFAULTS["normal"].capacity - 1

    row = _row(db_engine, user_id, "web")
    assert row.capacity == doc_bucket.DEFAULTS["normal"].capacity
    assert row.refill_seconds == doc_bucket.DEFAULTS["normal"].refill_seconds
    assert row.tokens == doc_bucket.DEFAULTS["normal"].capacity - 1


def test_consume_refuses_when_empty_with_a_clear_429_contract(db_engine: Engine) -> None:
    """Fails on old code (the module did not exist): proves the exact contract a future
    caller (17-doc-gen/17-mcp-docgen) builds its HTTPException(429, ..., headers={"Retry-
    After": ...}) from."""
    user_id = _make_user(db_engine)
    now = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(
            session, user_id, "web", capacity=1, refill_seconds=3600, now=now
        )
        session.commit()
        first = doc_bucket.consume(session, user_id, "web", now=now)
        second = doc_bucket.consume(session, user_id, "web", now=now)

    assert first.allowed is True
    assert second.allowed is False
    assert second.tokens_remaining == 0
    assert second.capacity == 1
    assert second.retry_after_seconds == 3600
    assert second.next_token_at == now + dt.timedelta(seconds=3600)

    # The exact shape a future route builds (module docstring's "429 contract" section).
    retry_after_header = {"Retry-After": str(second.retry_after_seconds)}
    assert retry_after_header == {"Retry-After": "3600"}


def _doc_bucket_alert_occurrences(engine: Engine) -> int:
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT occurrence_count FROM security_alerts"
                " WHERE dedup_key = 'doc_bucket_exhausted'"
            )
        ).first()
    return int(row.occurrence_count) if row is not None else 0


def test_consume_refusal_records_one_storm_wide_alert(db_engine: Engine) -> None:
    # `db_engine` is session-scoped (one harness database for the whole file) -- the
    # "doc_bucket_exhausted" dedup row is intentionally storm-wide (module docstring), so an
    # earlier test's own refusal may already have a non-zero count here; assert the DELTA
    # this test itself causes, never an absolute count.
    before = _doc_bucket_alert_occurrences(db_engine)
    user_id = _make_user(db_engine)
    now = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(
            session, user_id, "web", capacity=1, refill_seconds=3600, now=now
        )
        session.commit()
        doc_bucket.consume(session, user_id, "web", now=now)  # spends the only token
        doc_bucket.consume(session, user_id, "web", now=now)  # refused -> records the alert
        doc_bucket.consume(session, user_id, "web", now=now)  # refused again -> same dedup row

    with db_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT occurrence_count FROM security_alerts"
                " WHERE dedup_key = 'doc_bucket_exhausted'"
            )
        ).all()
    assert len(rows) == 1  # one deduped row, never one per hit
    assert rows[0].occurrence_count - before == 2


def test_consume_lazy_refill_from_timestamps_no_cron(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    t0 = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(session, user_id, "web", capacity=2, refill_seconds=100, now=t0)
        session.commit()
        doc_bucket.consume(session, user_id, "web", now=t0)  # 2 -> 1
        doc_bucket.consume(session, user_id, "web", now=t0)  # 1 -> 0
        blocked = doc_bucket.consume(session, user_id, "web", now=t0)
        assert blocked.allowed is False

        # 250s later: exactly 2 whole refills elapsed, clamped to capacity 2 -- nothing ran
        # on a timer, this is purely a function of the stored anchor and `now`.
        t1 = t0 + dt.timedelta(seconds=250)
        refilled = doc_bucket.consume(session, user_id, "web", now=t1)
    assert refilled.allowed is True
    assert refilled.tokens_remaining == 1  # was clamped to 2, minus the 1 just spent


def test_web_and_mcp_buckets_are_independent(db_engine: Engine) -> None:
    """Fails on old code (no bucket at all): an empty MCP bucket must leave web intact, and
    vice versa -- this block's own acceptance test in the block graph."""
    user_id = _make_user(db_engine)
    now = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(
            session, user_id, "mcp", capacity=1, refill_seconds=3600, now=now
        )
        session.commit()
        doc_bucket.consume(session, user_id, "mcp", now=now)  # drains the MCP bucket
        mcp_blocked = doc_bucket.consume(session, user_id, "mcp", now=now)
        web_status = doc_bucket.peek(session, user_id, "web", now=now)

    assert mcp_blocked.allowed is False
    assert web_status.exists is False  # never touched
    assert web_status.tokens_available == doc_bucket.DEFAULTS["normal"].capacity


def test_admin_override_persists_across_later_consume_calls(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    now = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(session, user_id, "web", capacity=7, refill_seconds=42, now=now)
        session.commit()
        result = doc_bucket.consume(session, user_id, "web", account_type="demo", now=now)
    # The admin's limits win over the "demo" defaults passed to consume() -- an admin edit is
    # never silently reset by a later call.
    assert result.capacity == 7
    assert result.tokens_remaining == 6


def test_admin_set_limits_validates_inputs(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        with pytest.raises(ValueError):
            doc_bucket.admin_set_limits(session, user_id, "web", capacity=-1, refill_seconds=10)
        with pytest.raises(ValueError):
            doc_bucket.admin_set_limits(session, user_id, "web", capacity=5, refill_seconds=0)
        with pytest.raises(ValueError):
            doc_bucket.admin_set_limits(
                session, user_id, "carrier-pigeon", capacity=5, refill_seconds=10
            )  # type: ignore[arg-type]


# --- atomicity under real concurrency (no race, no overdraw) -----------------------------------


def test_concurrent_consume_never_overdraws_the_bucket(db_engine: Engine) -> None:
    """Fails on a naive SELECT-then-UPDATE implementation (classic TOCTOU): N threads racing
    a bucket that can satisfy only `capacity` of them must yield EXACTLY `capacity` successes,
    never more -- proved against the real database with a real thread pool, not mocked."""
    user_id = _make_user(db_engine)
    now = dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.UTC)
    capacity = 3
    attempts = 25
    with Session(db_engine) as session:
        doc_bucket.admin_set_limits(
            session, user_id, "web", capacity=capacity, refill_seconds=10_000_000, now=now
        )
        session.commit()

    def _attempt(_: int) -> bool:
        with Session(db_engine) as session:
            return doc_bucket.consume(session, user_id, "web", now=now).allowed

    with ThreadPoolExecutor(max_workers=attempts) as pool:
        results = list(pool.map(_attempt, range(attempts)))

    assert results.count(True) == capacity
    assert results.count(False) == attempts - capacity

    row = _row(db_engine, user_id, "web")
    assert row.tokens == 0
