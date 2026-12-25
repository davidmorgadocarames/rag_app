"""Concurrent-session cap (ASVS V7.1.2, block asvs-auth-recovery): the account's OLDEST
session is evicted once ``Settings.max_sessions_per_account`` is already reached -- the NEW
session from the login that triggers it always still succeeds."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app import sessions
from rag_app.audit import EVENT_SESSION_REVOKED
from rag_app.config import get_settings
from rag_app.db.models import AuditEvent, User, UserSession
from rag_app.security import hash_password, hash_token

pytestmark = [pytest.mark.db, pytest.mark.security]


def _make_user(engine: Engine) -> uuid.UUID:
    with Session(engine) as session:
        user = User(
            email=f"cap-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple"),
        )
        session.add(user)
        session.commit()
        return user.id


def test_the_11th_login_leaves_exactly_the_cap_sessions_oldest_gone(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T15.24.4's own done-when: the 11th login (cap is 10) leaves exactly 10 sessions,
    the OLDEST gone, with an audit row and the new session flagged for the one-time
    Sessions-page notice."""
    monkeypatch.setenv("MAX_SESSIONS_PER_ACCOUNT", "10")
    user_id = _make_user(db_engine)
    raws: list[str] = []
    base = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        for i in range(10):
            raws.append(sessions.create_session(session, user, now=base + dt.timedelta(seconds=i)))
            session.commit()
        rows_before = session.scalars(
            select(UserSession).where(UserSession.user_id == user_id)
        ).all()
        assert len(rows_before) == 10

        eleventh = sessions.create_session(session, user, now=base + dt.timedelta(seconds=10))
        session.commit()

        rows_after = session.scalars(
            select(UserSession).where(UserSession.user_id == user_id)
        ).all()
        assert len(rows_after) == 10
        oldest_gone = session.scalar(
            select(UserSession).where(UserSession.id == hash_token(raws[0]))
        )
        assert oldest_gone is None
        for later_raw in raws[1:]:
            assert (
                session.scalar(select(UserSession).where(UserSession.id == hash_token(later_raw)))
                is not None
            )
        assert (
            session.scalar(select(UserSession).where(UserSession.id == hash_token(eleventh)))
            is not None
        )
        new_row = session.get(UserSession, hash_token(eleventh))
        assert new_row is not None and new_row.evicted_other_on_create is True
        events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.user_id == user_id,
                AuditEvent.event_type == EVENT_SESSION_REVOKED,
                AuditEvent.result == "session_cap_overflow",
            )
        ).all()
        assert len(events) == 1


def test_a_login_under_the_cap_never_evicts_anything(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MAX_SESSIONS_PER_ACCOUNT", "10")
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        for _ in range(9):
            sessions.create_session(session, user)
            session.commit()
        rows = session.scalars(select(UserSession).where(UserSession.user_id == user_id)).all()
        assert len(rows) == 9
        assert all(not row.evicted_other_on_create for row in rows)


def test_eviction_orders_by_created_at_not_last_seen_at(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The oldest-by-``created_at`` session is evicted, never the one with the OLDEST
    ``last_seen_at`` -- an attacker could otherwise keep their own session "freshest" to
    force a legitimate, genuinely older session out instead (brief §3)."""
    monkeypatch.setenv("MAX_SESSIONS_PER_ACCOUNT", "3")
    user_id = _make_user(db_engine)
    base = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        oldest_raw = sessions.create_session(session, user, now=base)
        session.commit()
        middle_raw = sessions.create_session(session, user, now=base + dt.timedelta(seconds=10))
        session.commit()
        newest_raw = sessions.create_session(session, user, now=base + dt.timedelta(seconds=20))
        session.commit()
        # The OLDEST session is touched most recently (highest last_seen_at) -- past the
        # 60 s throttle (rag_app.sessions.LAST_SEEN_THROTTLE_SECONDS) so last_seen_at
        # actually advances, not just idle_expires_at's own bookkeeping. If eviction
        # ordered by last_seen_at instead, `oldest` would survive (now the FRESHEST) and
        # `middle` (the lowest last_seen_at) would be evicted instead.
        authed = sessions.authenticate(session, oldest_raw, now=base + dt.timedelta(seconds=100))
        assert authed is not None
        session.commit()

        fourth_raw = sessions.create_session(session, user, now=base + dt.timedelta(seconds=200))
        session.commit()

        oldest_gone = session.scalar(
            select(UserSession).where(UserSession.id == hash_token(oldest_raw))
        )
        assert oldest_gone is None
        for still_live in (middle_raw, newest_raw, fourth_raw):
            assert (
                session.scalar(select(UserSession).where(UserSession.id == hash_token(still_live)))
                is not None
            )


def test_concurrent_double_overflow_evicts_two_different_rows(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Edge case (brief refresh §3): two logins landing "at once" (simulated serially
    here via two independent sessions, same ``with_for_update`` lock-the-whole-set
    technique already proved for the admin last-admin guard) each evict a DIFFERENT
    row -- never the same row twice, and the account never ends up above or below the
    cap."""
    monkeypatch.setenv("MAX_SESSIONS_PER_ACCOUNT", "3")
    user_id = _make_user(db_engine)
    base = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    with Session(db_engine) as setup:
        user = setup.get(User, user_id)
        assert user is not None
        for i in range(3):
            sessions.create_session(setup, user, now=base + dt.timedelta(seconds=i))
            setup.commit()

    # Two independent ORM sessions, each its own DB transaction -- the real shape of two
    # concurrent requests (unlike two calls sharing one open transaction, which Postgres
    # would simply serialise without proving anything about row SELECTION).
    with Session(db_engine) as session_a, Session(db_engine) as session_b:
        user_a = session_a.get(User, user_id)
        user_b = session_b.get(User, user_id)
        assert user_a is not None and user_b is not None
        raw_a = sessions.create_session(session_a, user_a, now=base + dt.timedelta(seconds=10))
        session_a.commit()
        raw_b = sessions.create_session(session_b, user_b, now=base + dt.timedelta(seconds=11))
        session_b.commit()

    with Session(db_engine) as session:
        rows = session.scalars(select(UserSession).where(UserSession.user_id == user_id)).all()
        assert len(rows) == 3
        ids = {row.id for row in rows}
        assert hash_token(raw_a) in ids and hash_token(raw_b) in ids


def test_the_account_gets_notice_cleared_after_being_read_once(db_engine: Engine) -> None:
    """ASVS V7.1.2: ``GET /account/sessions``'s one-time notice -- read-and-clear
    (``clear_session_cap_notice``), never shown a second time on the next page load."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.execute(
            select(UserSession).where(UserSession.id == hash_token(raw))
        )  # sanity: row exists before the manual flag below
        row = session.get(UserSession, hash_token(raw))
        assert row is not None
        row.evicted_other_on_create = True
        session.commit()

        assert sessions.clear_session_cap_notice(session, raw) is True
        session.commit()
        assert sessions.clear_session_cap_notice(session, raw) is False


def test_default_cap_is_ten_sessions() -> None:
    assert get_settings().max_sessions_per_account == 10
