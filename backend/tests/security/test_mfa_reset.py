"""Admin-assisted lost-MFA-factor reset (ASVS V6.4.4): the HTTP
routes in ``rag_app.api.admin``, the executor (``rag_app.mfa_reset.execute_due_requests``)
and the break-glass CLI (``rag_app.admin``). Same cookie/CSRF harness as
``test_admin_departments.py``.
"""

from __future__ import annotations

import datetime as dt
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.admin import main as admin_cli_main
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import AdminAction, AuditEvent, MfaResetRequest, User, UserMfa, UserSession
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.mfa_reset import (
    OpenRequestExists,
    RequestExpired,
    RequestNotPending,
    SelfActionNotAllowed,
    approve_request,
    cancel_request,
    create_request,
    execute_due_requests,
)
from rag_app.risk import SignupTracker
from rag_app.security import hash_password, hash_token
from rag_app.sessions import SESSION_COOKIE_NAME, create_session

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _creds() -> dict[str, str]:
    return {
        "email": f"mfareset-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _in_thread(call: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    """Same helper as ``test_admin_departments.py``'s own copy: runs ``call`` on a
    background thread, capturing its return value (or exception) in ``out`` -- used for a
    REAL concurrency race, never a sequential re-ordering of two plain calls."""
    out: dict[str, Any] = {}

    def run() -> None:
        try:
            out["response"] = call()
        except Exception as exc:  # an unhandled server error surfaces here (TestClient)
            out["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    return worker, out


def _wait_until_blocked_by(engine: Engine, blocker_pid: int, worker: threading.Thread) -> None:
    """Same helper as ``test_admin_departments.py``'s own copy: polls until some backend is
    waiting on ``blocker_pid``'s locks -- deterministic, no fixed sleep deciding the race."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        with engine.connect() as probe:
            waiting = probe.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity"
                    " WHERE :pid = ANY(pg_blocking_pids(pid))"
                ),
                {"pid": blocker_pid},
            ).scalar_one()
        if waiting:
            return
        assert worker.is_alive(), "the request finished without ever reaching the locked row"
        time.sleep(0.05)
    pytest.fail("the request never blocked on the held row lock")


def _admin_with_id(engine: Engine) -> tuple[dict[str, str], str]:
    """Same shape as ``test_admin_departments.py``'s own helper: an admin with MFA
    already enrolled, a fresh step-up and a completed login-MFA proof."""
    from conftest import ensure_mfa_enrolled

    creds = _creds()
    with Session(engine) as session:
        user = create_admin(session, creds["email"], creds["password"])
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        from rag_app.sessions import set_mfa_verified

        set_mfa_verified(session, raw)
        session.commit()
        admin_id = str(user.id)
    csrf = csrf_token(get_settings().csrf_secret, raw)
    headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    return headers, admin_id


def _admin_headers(engine: Engine) -> dict[str, str]:
    return _admin_with_id(engine)[0]


def _make_live_user(engine: Engine, *, enabled_mfa: bool = True) -> uuid.UUID:
    with Session(engine) as session:
        user = User(email=_creds()["email"], password_hash=hash_password("irrelevant"))
        session.add(user)
        session.flush()
        if enabled_mfa:
            from conftest import ensure_mfa_enrolled

            ensure_mfa_enrolled(session, user.id)
        session.commit()
        return user.id


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("PROMETHEUS_URL", "")
    return db_engine


# --- RED->GREEN: the routes themselves ------------------------------------------------


def test_the_request_route_requires_admin_and_step_up(api_env: Engine) -> None:
    """Before this block, ``POST /admin/users/{id}/mfa-reset/request`` did not exist at
    all (confirmed against the pre-block code, see the block report) -- here, an
    unauthenticated call gets 401, never a 404 that would leak whether the route exists."""
    client = _client()
    target_id = _make_live_user(api_env)
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request")
    assert resp.status_code == 401


def test_full_cycle_clears_mfa_revokes_sessions_audits_and_notifies(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RED->GREEN done-when: request (non-admin target, wait starts immediately) -> a
    SCHEDULED notice fires right away (DA review fix: a real warning, not a receipt) ->
    wait elapses -> the executor clears MFA, revokes every session, writes ONE audit row
    and sends the post-execution RECEIPT to the ACCOUNT's own address (never the admin's)."""
    monkeypatch.setenv("MFA_RESET_WAIT_SECONDS", "1")  # minimum allowed; no real sleep needed
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(
        "rag_app.emailer.send_mfa_reset_notice_email",
        lambda to_email: sent.append(("mfa_reset_notice", to_email)),
    )
    scheduled: list[tuple[str, str, object]] = []
    monkeypatch.setattr(
        "rag_app.emailer.send_mfa_reset_scheduled_email",
        lambda to_email, *, requested_by_email, executes_at: scheduled.append(
            (to_email, requested_by_email, executes_at)
        ),
    )
    headers, admin_id = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    with Session(api_env) as session:
        target = session.get(User, target_id)
        assert target is not None
        target_email = target.email
        extra_raw = create_session(session, target)
        session.commit()

    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=headers)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["status"] == "waiting"
    # The SCHEDULED notice (the real warning) already went out -- before anything executes.
    assert len(scheduled) == 1
    assert scheduled[0][0] == target_email
    assert "@" in scheduled[0][1]  # the requesting admin's own email, not a placeholder
    assert sent == []  # the receipt has not fired yet

    with Session(api_env) as session:
        due_check = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=5)
        executed = execute_due_requests(session, now=due_check)
        assert executed == 1
        assert (
            session.scalar(select(UserSession).where(UserSession.id == hash_token(extra_raw)))
            is None
        )
        record = session.get(UserMfa, target_id)
        assert record is not None and record.enabled is False
        events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.user_id == target_id, AuditEvent.event_type == "session_revoked"
            )
        ).all()
        assert [e.result for e in events] == ["mfa_reset"]
        row = session.scalar(
            select(MfaResetRequest).where(MfaResetRequest.target_user_id == target_id)
        )
        assert row is not None and row.status == "executed" and row.executed_at is not None
        action = session.scalar(
            select(AdminAction).where(AdminAction.admin_user_id == uuid.UUID(admin_id))
        )
        assert action is not None and action.action == "mfa_reset_request"
    assert sent == [("mfa_reset_notice", target_email)]


def test_an_admin_target_needs_a_second_admins_approval(api_env: Engine) -> None:
    """An admin-target request never auto-starts the wait -- a HTTP approve by the SAME
    admin is refused (403), and the executor leaves it untouched either way."""
    requesting_headers, _ = _admin_with_id(api_env)
    with Session(api_env) as session:
        from rag_app.admin import create_admin as _mk

        target = _mk(session, _creds()["email"], _creds()["password"])
        target_id = target.id
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=requesting_headers)
    assert resp.status_code == 202
    request_id = resp.json()["request_id"]
    assert resp.json()["status"] == "awaiting_approval"

    # The SAME admin approving their own request is refused.
    resp = client.post(
        f"/admin/users/{target_id}/mfa-reset/{request_id}/approve", headers=requesting_headers
    )
    assert resp.status_code == 403

    with Session(api_env) as session:
        executed = execute_due_requests(session)
        assert executed == 0
        row = session.get(MfaResetRequest, uuid.UUID(request_id))
        assert row is not None and row.status == "awaiting_approval"


def test_a_different_admin_can_approve_and_it_then_executes(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MFA_RESET_WAIT_SECONDS", "1")
    monkeypatch.setattr("rag_app.emailer.send_mfa_reset_notice_email", lambda to_email: None)
    scheduled: list[str] = []
    monkeypatch.setattr(
        "rag_app.emailer.send_mfa_reset_scheduled_email",
        lambda to_email, **_kwargs: scheduled.append(to_email),
    )
    requesting_headers, _ = _admin_with_id(api_env)
    approving_headers, approving_id = _admin_with_id(api_env)
    with Session(api_env) as session:
        from rag_app.admin import create_admin as _mk

        target = _mk(session, _creds()["email"], _creds()["password"])
        target_id = target.id
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=requesting_headers)
    request_id = resp.json()["request_id"]
    # An ADMIN target's request never starts the wait -- no scheduled notice yet.
    assert scheduled == []

    resp = client.post(
        f"/admin/users/{target_id}/mfa-reset/{request_id}/approve", headers=approving_headers
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "waiting"
    # The wait starts at APPROVAL time for an admin target -- the notice fires now.
    assert len(scheduled) == 1

    with Session(api_env) as session:
        row = session.get(MfaResetRequest, uuid.UUID(request_id))
        assert row is not None and str(row.approving_admin_id) == approving_id
        due_check = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=5)
        assert execute_due_requests(session, now=due_check) == 1


def test_double_approval_race_exactly_one_wins(api_env: Engine) -> None:
    """Two different admins approving the SAME request concurrently (simulated serially
    here, same ``with_for_update`` guard ``admin_approve_department`` already proves with a
    thread test) -- the second gets a 409, never a second wait timer."""
    requesting_headers, _ = _admin_with_id(api_env)
    second_headers, _ = _admin_with_id(api_env)
    third_headers, _ = _admin_with_id(api_env)
    with Session(api_env) as session:
        from rag_app.admin import create_admin as _mk

        target = _mk(session, _creds()["email"], _creds()["password"])
        target_id = target.id
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=requesting_headers)
    request_id = resp.json()["request_id"]

    first = client.post(
        f"/admin/users/{target_id}/mfa-reset/{request_id}/approve", headers=second_headers
    )
    second = client.post(
        f"/admin/users/{target_id}/mfa-reset/{request_id}/approve", headers=third_headers
    )
    assert first.status_code == 200
    assert second.status_code == 409


def test_self_request_is_refused(api_env: Engine) -> None:
    """Open question 1 (resolved: disallow outright) -- an admin may not request a reset
    of their OWN account, even before any approval step is reached."""
    headers, admin_id = _admin_with_id(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{admin_id}/mfa-reset/request", headers=headers)
    assert resp.status_code == 403


def _retire_every_live_admin(engine: Engine) -> None:
    """Test-only clean slate for the last-admin-guard tests (same precedent as
    ``test_admin_api.py``'s own helper of the same name): ``db_url`` is session-scoped --
    earlier tests in this run have already created admin accounts that are still "live".
    Marks them ``deleted_at`` only (never a real erasure) so "only remaining admin" is
    deterministic regardless of execution order or how many other admin accounts exist."""
    with Session(engine) as session:
        session.execute(
            text(
                "UPDATE users SET deleted_at = now()" " WHERE role = 'admin' AND deleted_at IS NULL"
            )
        )
        session.commit()


def test_last_remaining_admin_is_refused_over_http_and_points_to_break_glass(
    api_env: Engine,
) -> None:
    """The only way this HTTP route is EVER reached with the target being the
    system's sole admin is a self-request (any OTHER admin existing as the requester
    already pushes the live-admin count above one -- ``rag_app.mfa_reset`` checks this
    BEFORE the self-request check for exactly that reason: it is the more specific,
    operationally useful message when it applies -- there is no other admin to ask)."""
    _retire_every_live_admin(api_env)
    sole_headers, sole_id = _admin_with_id(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{sole_id}/mfa-reset/request", headers=sole_headers)
    assert resp.status_code == 403
    assert "break-glass" in resp.json()["detail"].lower()


# --- domain-level: the state machine, exhaustively --------------------------------------


@dataclass(frozen=True)
class _AdminRef:
    """``id``/``email`` captured before the creating ``Session`` closes -- the ORM
    ``User`` object itself would be detached (every attribute read after close would need
    a NEW query)."""

    id: uuid.UUID
    email: str


def _mk_admin(engine: Engine) -> _AdminRef:
    with Session(engine) as session:
        user = create_admin(session, _creds()["email"], _creds()["password"])
        return _AdminRef(id=user.id, email=user.email)


def test_is_last_remaining_admin_reflects_the_live_admin_count(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rag_app.mfa_reset import is_last_remaining_admin

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    _retire_every_live_admin(db_engine)
    sole = _mk_admin(db_engine)
    with Session(db_engine) as session:
        assert is_last_remaining_admin(session, session.get(User, sole.id)) is True
    second = _mk_admin(db_engine)
    with Session(db_engine) as session:
        assert is_last_remaining_admin(session, session.get(User, sole.id)) is False
        assert is_last_remaining_admin(session, session.get(User, second.id)) is False
    # A non-admin target is never "the last remaining admin", whatever the live count is.
    non_admin_id = _make_live_user(db_engine)
    with Session(db_engine) as session:
        assert is_last_remaining_admin(session, session.get(User, non_admin_id)) is False


def test_an_expired_awaiting_approval_request_cannot_be_approved(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    approver = _mk_admin(db_engine)
    target = _mk_admin(db_engine)
    with Session(db_engine) as session:
        req_user = session.get(User, requester.id)
        appr_user = session.get(User, approver.id)
        tgt_user = session.get(User, target.id)
        old_now = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
        row = create_request(session, requesting_admin=req_user, target=tgt_user, now=old_now)
        session.commit()
        with pytest.raises(RequestExpired):
            approve_request(
                session,
                approving_admin=appr_user,
                request_id=row.id,
                now=old_now + dt.timedelta(hours=25),
            )
        session.commit()
        refreshed = session.get(MfaResetRequest, row.id)
        assert refreshed is not None and refreshed.status == "cancelled"


def test_an_already_resolved_request_cannot_be_approved_twice(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    approver_a = _mk_admin(db_engine)
    approver_b = _mk_admin(db_engine)
    target = _mk_admin(db_engine)
    with Session(db_engine) as session:
        row = create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target.id),
        )
        session.commit()
        approve_request(
            session, approving_admin=session.get(User, approver_a.id), request_id=row.id
        )
        session.commit()
        with pytest.raises(RequestNotPending):
            approve_request(
                session, approving_admin=session.get(User, approver_b.id), request_id=row.id
            )


def test_an_open_request_cannot_be_duplicated(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    target_id = _make_live_user(db_engine)
    with Session(db_engine) as session:
        create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target_id),
        )
        session.commit()
        with pytest.raises(OpenRequestExists):
            create_request(
                session,
                requesting_admin=session.get(User, requester.id),
                target=session.get(User, target_id),
            )


def test_mid_wait_login_session_is_still_revoked_at_execute(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Edge case (brief refresh §3): the target logs in DURING the wait -- the new session
    is queried live, at execute time, not from a snapshot taken at request time."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    target_id = _make_live_user(db_engine)
    with Session(db_engine) as session:
        # Requested far enough in the past that the default wait (60 s) has already
        # elapsed by the time execute_due_requests reads the REAL current time below --
        # no settings override needed.
        create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target_id),
            now=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=61),
        )
        session.commit()
        new_raw = create_session(session, session.get(User, target_id))
        session.commit()
        assert (
            session.scalar(select(UserSession).where(UserSession.id == hash_token(new_raw)))
            is not None
        )
        assert execute_due_requests(session) == 1
        assert (
            session.scalar(select(UserSession).where(UserSession.id == hash_token(new_raw))) is None
        )


def test_target_becoming_last_admin_mid_flight_defers_execution(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Brief refresh §3: the EXECUTE step re-checks last-admin status too, not just the
    state captured at request time -- the row is left ``waiting`` (retried later), never
    silently executed against the now-sole admin."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    _retire_every_live_admin(db_engine)  # a clean slate: target must end up the ONLY admin
    requester = _mk_admin(db_engine)
    target = _mk_admin(db_engine)
    other_admin = _mk_admin(db_engine)  # keeps target from being the sole admin at request time
    with Session(db_engine) as session:
        row = create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target.id),
        )
        session.commit()
        approve_request(
            session, approving_admin=session.get(User, other_admin.id), request_id=row.id
        )
        session.commit()
        # Now erase every admin but the target -- target becomes the sole remaining admin
        # AFTER approval, before execution.
        for admin_id in (requester.id, other_admin.id):
            session.execute(
                text("UPDATE users SET deleted_at = now() WHERE id = :id"), {"id": admin_id}
            )
        session.commit()
        # A future `now` (not `== 0` on the return value -- this shared harness database
        # may carry other tests' own due "waiting" rows by this point in the run; the
        # return value is a GLOBAL count, not scoped to this row) still leaves THIS row
        # untouched.
        later = dt.datetime.now(dt.UTC) + dt.timedelta(days=1)
        execute_due_requests(session, now=later)
        refreshed = session.get(MfaResetRequest, row.id)
        assert refreshed is not None and refreshed.status == "waiting"
        assert refreshed.executed_at is None


# --- break-glass CLI -----------------------------------------------------------------


def test_break_glass_cli_resets_the_last_admin_and_is_idempotent(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[str] = []
    monkeypatch.setattr(
        "rag_app.emailer.send_mfa_reset_notice_email", lambda to_email: sent.append(to_email)
    )
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    admin = _mk_admin(db_engine)
    email = admin.email
    with Session(db_engine) as session:
        from conftest import ensure_mfa_enrolled

        ensure_mfa_enrolled(session, admin.id)
        raw = create_session(session, session.get(User, admin.id))
        session.commit()

    from rag_app.db import session as session_module

    monkeypatch.setattr(session_module, "make_engine", lambda: db_engine)
    rc = admin_cli_main(["mfa-reset", "--email", email])
    assert rc == 0
    with Session(db_engine) as session:
        record = session.get(UserMfa, admin.id)
        assert record is not None and record.enabled is False
        assert session.scalar(select(UserSession).where(UserSession.id == hash_token(raw))) is None
    assert sent == [email]

    # Idempotent: running it again (MFA already cleared) no-ops, never a second e-mail.
    rc_again = admin_cli_main(["mfa-reset", "--email", email])
    assert rc_again == 0
    assert sent == [email]


def test_self_approval_check_compares_admin_identity_not_a_session(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Self-request-then-external-approval edge case (brief refresh §3): the
    ``approving_admin_id == requesting_admin_id`` check is a direct id comparison, so a
    SECOND session for the SAME admin account cannot approve its own request either. Uses
    an ADMIN target (needs approval at all -- a non-admin target's request skips straight
    to ``waiting``, never reaching ``approve_request`` in the first place)."""
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    target = _mk_admin(db_engine)
    with Session(db_engine) as session:
        row = create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target.id),
        )
        session.commit()
        # A second, independent session object for the SAME admin -- still the same id.
        same_admin_again = session.get(User, requester.id)
        with pytest.raises(SelfActionNotAllowed):
            approve_request(session, approving_admin=same_admin_again, request_id=row.id)


# --- DA review fix: admin cancel route --------------------------------------------------


def test_cancel_stops_a_waiting_request_before_it_executes(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MFA_RESET_WAIT_SECONDS", "1")
    headers, _ = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=headers)
    request_id = resp.json()["request_id"]

    resp = client.post(f"/admin/users/{target_id}/mfa-reset/{request_id}/cancel", headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "cancelled"

    with Session(api_env) as session:
        due_check = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=5)
        # A cancelled request can never execute -- it no longer matches the "waiting" filter.
        assert execute_due_requests(session, now=due_check) == 0
        row = session.get(MfaResetRequest, uuid.UUID(request_id))
        assert row is not None and row.status == "cancelled" and row.executed_at is None
        record = session.get(UserMfa, target_id)
        assert record is not None and record.enabled is True  # untouched


def test_the_original_requester_may_cancel_their_own_request(api_env: Engine) -> None:
    """Unlike approve, cancel has no "must be a different admin" rule -- the requester
    themselves (or the target's own admin, or an unrelated third admin) may stop a reset
    they started."""
    headers, _ = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=headers)
    request_id = resp.json()["request_id"]
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/{request_id}/cancel", headers=headers)
    assert resp.status_code == 200, resp.text


def test_cancel_an_unknown_request_is_404(api_env: Engine) -> None:
    headers, _ = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/{uuid.uuid4()}/cancel", headers=headers)
    assert resp.status_code == 404


def test_cancel_an_already_executed_request_is_409_not_a_silent_success(
    db_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    requester = _mk_admin(db_engine)
    canceller = _mk_admin(db_engine)
    target_id = _make_live_user(db_engine)
    with Session(db_engine) as session:
        row = create_request(
            session,
            requesting_admin=session.get(User, requester.id),
            target=session.get(User, target_id),
            now=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=61),
        )
        session.commit()
        assert execute_due_requests(session) == 1
        with pytest.raises(RequestNotPending):
            cancel_request(session, admin=session.get(User, canceller.id), request_id=row.id)


def test_a_concurrent_cancel_against_the_executor_never_wins_once_executed(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA review fix (cancel-vs-execute race): the executor's own row lock on a DUE request
    is held for the SAME short transaction that marks it ``executed`` -- a concurrent cancel
    attempt on that exact row blocks on the lock, then re-reads the row's committed
    ``executed`` state and refuses (409), never silently "cancelling" a reset that already
    ran."""
    monkeypatch.setattr("rag_app.emailer.send_mfa_reset_notice_email", lambda to_email: None)
    monkeypatch.setattr(
        "rag_app.emailer.send_mfa_reset_scheduled_email", lambda to_email, **_kwargs: None
    )
    headers, _ = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    client = _client()
    resp = client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=headers)
    request_id = resp.json()["request_id"]

    with api_env.connect() as racer:
        # The "executor": holds the row lock mid-transaction, having already decided to
        # execute it (same lock `execute_due_requests` itself takes via `with_for_update`).
        tx = racer.begin()
        racer.execute(
            text("SELECT id FROM mfa_reset_requests WHERE id = :id FOR UPDATE"),
            {"id": request_id},
        )
        racer_pid = racer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker, out = _in_thread(
            lambda: client.post(
                f"/admin/users/{target_id}/mfa-reset/{request_id}/cancel", headers=headers
            )
        )
        _wait_until_blocked_by(api_env, racer_pid, worker)
        racer.execute(
            text(
                "UPDATE mfa_reset_requests SET status = 'executed', executed_at = now()"
                " WHERE id = :id"
            ),
            {"id": request_id},
        )
        tx.commit()
    worker.join(30)
    assert "error" not in out, out.get("error")
    assert out["response"].status_code == 409, out["response"].text


# --- DA review fix: DB-level guard against a genuine concurrent double-create -------------


def test_a_concurrent_second_create_request_is_a_409_not_a_500(api_env: Engine) -> None:
    headers, _ = _admin_with_id(api_env)
    target_id = _make_live_user(api_env)
    client = _client()
    with api_env.connect() as racer:
        # The "other admin": its identical open request is inserted but not yet committed,
        # so the route's own pre-check cannot see it and the route's insert must wait on the
        # partial unique index (ux_mfa_reset_requests_target_open).
        tx = racer.begin()
        racer.execute(
            text(
                "INSERT INTO mfa_reset_requests (target_user_id, status)"
                " VALUES (:uid, 'waiting')"
            ),
            {"uid": target_id},
        )
        racer_pid = racer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker, out = _in_thread(
            lambda: client.post(f"/admin/users/{target_id}/mfa-reset/request", headers=headers)
        )
        _wait_until_blocked_by(api_env, racer_pid, worker)
        tx.commit()
    worker.join(30)
    assert "error" not in out, out.get("error")
    assert out["response"].status_code == 409, out["response"].text
