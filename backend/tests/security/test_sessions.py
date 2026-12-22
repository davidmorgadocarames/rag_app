"""rag_app.sessions (T12.1.2): unknown / idle-expired / absolute-expired / revoked sessions
are rejected, rotation invalidates the old ID, and last_seen writes are throttled."""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session

from rag_app import sessions
from rag_app.db.models import User, UserSession
from rag_app.security import hash_password, hash_token

pytestmark = [pytest.mark.db, pytest.mark.security]


def _make_user(engine: Engine, *, role: str = "user") -> uuid.UUID:
    with Session(engine) as session:
        user = User(
            email=f"sess-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple"),
            role=role,
        )
        session.add(user)
        session.commit()
        return user.id


def test_unknown_session_is_rejected(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert sessions.authenticate(session, "not-a-real-session-token") is None


def test_a_fresh_session_authenticates(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        authed = sessions.authenticate(session, raw)
        assert authed is not None and authed.id == user_id


def test_idle_expired_session_is_rejected(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        # Push the idle expiry into the past directly (absolute stays far in the future):
        # isolates the idle-timeout rejection from the absolute one.
        session.execute(
            update(UserSession)
            .where(UserSession.id == hash_token(raw))
            .values(idle_expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()
        assert sessions.authenticate(session, raw) is None
        session.commit()
        # Lazily cleaned up: the row is gone, not just rejected.
        assert session.scalar(select(UserSession).where(UserSession.id == hash_token(raw))) is None


def test_absolute_expired_session_is_rejected(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        # Idle stays far in the future; only the absolute expiry is in the past.
        session.execute(
            update(UserSession)
            .where(UserSession.id == hash_token(raw))
            .values(absolute_expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()
        assert sessions.authenticate(session, raw) is None
        session.commit()


def test_revoked_session_is_rejected(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        sessions.revoke(session, raw)
        session.commit()
        assert sessions.authenticate(session, raw) is None


def test_revoke_all_removes_every_session_of_the_user(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw_a = sessions.create_session(session, user)
        raw_b = sessions.create_session(session, user)
        session.commit()
        sessions.revoke_all(session, user_id)
        session.commit()
        assert sessions.authenticate(session, raw_a) is None
        assert sessions.authenticate(session, raw_b) is None


def test_rotate_invalidates_the_old_id(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        old_raw = sessions.create_session(session, user)
        session.commit()
        new_raw = sessions.rotate(session, old_raw)
        session.commit()
        assert new_raw is not None and new_raw != old_raw
        assert sessions.authenticate(session, old_raw) is None
        authed = sessions.authenticate(session, new_raw)
        assert authed is not None and authed.id == user_id


def test_rotate_of_an_unknown_session_returns_none(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert sessions.rotate(session, "not-a-real-session-token") is None


def test_last_seen_is_throttled_then_updated(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        t0 = dt.datetime.now(dt.UTC).replace(microsecond=0)
        raw = sessions.create_session(session, user, now=t0)
        session.commit()

        just_after = t0 + dt.timedelta(seconds=30)  # under the 60 s throttle
        assert sessions.authenticate(session, raw, now=just_after) is not None
        session.commit()
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None and row.last_seen_at == t0  # unchanged: still throttled

        later = t0 + dt.timedelta(seconds=90)  # over the throttle
        assert sessions.authenticate(session, raw, now=later) is not None
        session.commit()
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None and row.last_seen_at == later


def test_admin_role_shares_the_unified_idle_timeout_but_keeps_the_shorter_absolute_one(
    db_engine: Engine,
) -> None:
    """T15.2.9/DEBT-055d (2026-11-29): idle timeouts are now the SAME for every role (15
    min) -- this test used to assert the admin idle timeout was strictly shorter; it no
    longer is, on purpose. The absolute ceiling still differs (admins keep 8 h vs 12 h)."""
    user_id = _make_user(db_engine, role="admin")
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        t0 = dt.datetime.now(dt.UTC)
        raw = sessions.create_session(session, user, now=t0)
        session.commit()
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None
        assert row.idle_expires_at == t0 + dt.timedelta(minutes=sessions.ADMIN_IDLE_TIMEOUT_MINUTES)
        assert row.absolute_expires_at == t0 + dt.timedelta(
            hours=sessions.ADMIN_ABSOLUTE_TIMEOUT_HOURS
        )
        # Idle is unified (T15.2.9); only the absolute ceiling must still differ, or this
        # test would pass for the wrong reason.
        assert sessions.ADMIN_IDLE_TIMEOUT_MINUTES == sessions.IDLE_TIMEOUT_MINUTES == 15
        assert sessions.ADMIN_ABSOLUTE_TIMEOUT_HOURS < sessions.ABSOLUTE_TIMEOUT_HOURS


# --- check_still_valid (T13.4.1): read-only twin of authenticate, never touches last_seen ---


def test_check_still_valid_accepts_a_fresh_session_without_touching_last_seen(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        t0 = dt.datetime.now(dt.UTC).replace(microsecond=0)
        raw = sessions.create_session(session, user, now=t0)
        session.commit()

        # Over the LAST_SEEN_THROTTLE_SECONDS window that authenticate() would normally
        # touch -- proves this call did NOT do that, not merely that it ran before it would.
        later = t0 + dt.timedelta(seconds=sessions.LAST_SEEN_THROTTLE_SECONDS + 30)
        checked = sessions.check_still_valid(session, raw, now=later)
        assert checked is not None and checked.id == user_id
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None
        assert row.last_seen_at == t0  # unchanged
        assert row.idle_expires_at == t0 + dt.timedelta(minutes=sessions.IDLE_TIMEOUT_MINUTES)


def test_check_still_valid_rejects_an_unknown_session(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        assert sessions.check_still_valid(session, "not-a-real-session-token") is None


def test_check_still_valid_rejects_an_idle_expired_session_without_deleting_it(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        session.execute(
            update(UserSession)
            .where(UserSession.id == hash_token(raw))
            .values(idle_expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()
        assert sessions.check_still_valid(session, raw) is None
        # Unlike authenticate(), a read-only check never does the lazy cleanup delete.
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None


def test_check_still_valid_rejects_an_absolute_expired_session(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        session.execute(
            update(UserSession)
            .where(UserSession.id == hash_token(raw))
            .values(absolute_expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()
        assert sessions.check_still_valid(session, raw) is None


def test_check_still_valid_rejects_a_revoked_session(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        sessions.revoke(session, raw)
        session.commit()
        assert sessions.check_still_valid(session, raw) is None


def test_check_still_valid_rejects_an_erased_user(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        # Simulates the user being erased after the session was created (authenticate()'s
        # own "erased since" case) -- check_still_valid must collapse this to None too.
        session.execute(
            update(User).where(User.id == user_id).values(deleted_at=dt.datetime.now(dt.UTC))
        )
        session.commit()
        assert sessions.check_still_valid(session, raw) is None


# --- create_session / rotate carry device_hint (T15.2.1) -----------------------------------
# (``device_hint_from_user_agent`` itself is pure and needs no DB -- tested separately in
# test_session_device_hint.py, which carries no `pytest.mark.db` so it runs even without
# TEST_DATABASE_URL, unlike every test in THIS file.)


def test_create_session_stores_the_device_hint(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user, device_hint="Firefox on Linux")
        session.commit()
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None and row.device_hint == "Firefox on Linux"


def test_rotate_carries_the_old_sessions_device_hint_to_the_new_one(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user, device_hint="Edge on Windows")
        session.commit()
        new_raw = sessions.rotate(session, raw)
        session.commit()
        assert new_raw is not None
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(new_raw)))
        assert row is not None and row.device_hint == "Edge on Windows"


def test_rotate_carries_the_old_sessions_prior_login_at_to_the_new_one(
    db_engine: Engine,
) -> None:
    """Same "carried across a rotation" shape as
    ``device_hint`` above, for ``prior_login_at`` -- a step-up must not reset the
    inactivity notice's reference point to the current login's own, just-stamped
    ``users.last_login_at``."""
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        t0 = dt.datetime.now(dt.UTC).replace(microsecond=0) - dt.timedelta(days=40)
        sessions.create_session(session, user, now=t0)  # first-ever login
        session.commit()

        user = session.get(User, user_id)
        assert user is not None
        t1 = t0 + dt.timedelta(days=35)
        raw = sessions.create_session(session, user, now=t1)
        session.commit()
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None and row.prior_login_at == t0

        new_raw = sessions.rotate(session, raw, now=t1 + dt.timedelta(minutes=1))
        session.commit()
        assert new_raw is not None
        new_row = session.scalar(select(UserSession).where(UserSession.id == hash_token(new_raw)))
        # Preserved from the rotated-away row, NOT recomputed from `users.last_login_at`
        # (which would now read `t1`, the same login's own stamp -- the bug).
        assert new_row is not None and new_row.prior_login_at == t0


# --- list_sessions (T15.2.1) ----------------------------------------------------------------


def test_list_sessions_returns_only_this_users_rows_most_recent_first(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    other_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        other = session.get(User, other_id)
        assert user is not None and other is not None
        t0 = dt.datetime.now(dt.UTC)
        sessions.create_session(session, user, now=t0, device_hint="A")
        sessions.create_session(session, user, now=t0 + dt.timedelta(minutes=1), device_hint="B")
        sessions.create_session(session, other, now=t0, device_hint="not-mine")
        session.commit()

        rows = sessions.list_sessions(session, user_id)
        assert [r.device_hint for r in rows] == ["B", "A"]  # most-recently-active first
        assert all(r.user_id == user_id for r in rows)


def test_list_sessions_is_empty_for_a_user_with_no_sessions(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        assert sessions.list_sessions(session, user_id) == []


# --- revoke_all_except (T15.2.3, MFA-reset trust change) ------------------------------------


def test_revoke_all_except_keeps_the_named_session_and_deletes_every_other_one(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        keep_raw = sessions.create_session(session, user)
        other_raw_1 = sessions.create_session(session, user)
        other_raw_2 = sessions.create_session(session, user)
        session.commit()

        sessions.revoke_all_except(session, user_id, keep_raw)
        session.commit()

        assert sessions.authenticate(session, keep_raw) is not None
        session.commit()
        assert sessions.authenticate(session, other_raw_1) is None
        assert sessions.authenticate(session, other_raw_2) is None


def test_revoke_all_except_is_a_noop_for_a_user_with_only_the_kept_session(
    db_engine: Engine,
) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        keep_raw = sessions.create_session(session, user)
        session.commit()
        sessions.revoke_all_except(session, user_id, keep_raw)
        session.commit()
        assert sessions.authenticate(session, keep_raw) is not None


# --- mfa_verified_at step-up TTL decay (T15.2.7/DEBT-055b) ----------------------------------


def test_mfa_verified_at_decays_to_none_after_the_ttl(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        t0 = dt.datetime.now(dt.UTC)
        sessions.set_mfa_verified(session, raw, now=t0)
        session.commit()

        just_before = t0 + dt.timedelta(minutes=sessions.MFA_STEP_UP_TTL_MINUTES, seconds=-1)
        assert sessions.mfa_verified_at(session, raw, now=just_before) == t0

        at_ttl = t0 + dt.timedelta(minutes=sessions.MFA_STEP_UP_TTL_MINUTES)
        assert sessions.mfa_verified_at(session, raw, now=at_ttl) is None

        # The decay never revokes/deletes the session row itself -- only the step-up.
        row = session.scalar(select(UserSession).where(UserSession.id == hash_token(raw)))
        assert row is not None and row.mfa_verified_at == t0


def test_mfa_verified_at_is_none_when_never_stepped_up(db_engine: Engine) -> None:
    user_id = _make_user(db_engine)
    with Session(db_engine) as session:
        user = session.get(User, user_id)
        assert user is not None
        raw = sessions.create_session(session, user)
        session.commit()
        assert sessions.mfa_verified_at(session, raw) is None
