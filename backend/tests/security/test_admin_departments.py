"""Phase 21 department roles (T21.1.1/T21.1.3/T21.1.4, block 21-B): mandatory department at
account creation, admin-only assignment, no self-assignment, four-eyes for a
``requires_approval`` department (``hr`` in this demo), session revocation and audit on
every change. The ``GET`` routes here (``/admin/departments``, ``/admin/users``, both
``matrix=True``) also get role coverage from ``test_client_tampering.py``'s generated role x
route matrix (T12.3.6); their MFA step-up (DA-21-B-1), audit rows naming the department
(DA-21-B-2), the last-department rule (DA-21-B-3), race handling (DA-21-B-8) and the
paginated, constant-query user list (DA-21-B-9) are asserted explicitly below.
"""

from __future__ import annotations

import datetime as dt
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, event, select, text
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import Department, User, UserDepartment
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.security import hash_password
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("PROMETHEUS_URL", "")
    return db_engine


def _creds() -> dict[str, str]:
    return {
        "email": f"dept-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _admin_headers(engine: Engine, *, stepped_up: bool = True) -> dict[str, str]:
    return _admin_with_id(engine, stepped_up=stepped_up)[0]


def _admin_with_id(
    engine: Engine, *, stepped_up: bool = True, login_mfa_done: bool = True
) -> tuple[dict[str, str], str]:
    """T15.24.1 (merge with asvs-auth-mfa): ``ensure_mfa_enrolled`` is unconditional;
    ``stepped_up=False`` decays ``mfa_verified_at`` into the past rather than never setting
    it, so the login-MFA gate still passes and only the admin step-up check is exercised.
    ``login_mfa_done=False`` leaves the session pre-MFA (password only, no ``/auth/login/mfa``
    proof) to exercise the login gate itself."""
    from conftest import ensure_mfa_enrolled

    creds = _creds()
    with Session(engine) as session:
        user = create_admin(session, creds["email"], creds["password"])
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        if login_mfa_done:
            decayed = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=20)
            set_mfa_verified(session, raw, now=None if stepped_up else decayed)
        session.commit()
        admin_id = str(user.id)
    csrf = csrf_token(get_settings().csrf_secret, raw)
    headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    return headers, admin_id


def _department_id(engine: Engine, code: str) -> str:
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _make_live_user(engine: Engine) -> str:
    # T21.1.4 invariant: every account has a department -- the demo placeholder here, like
    # the migration's backfill, so the last-department rule (DA-21-B-3) never bites a
    # test that is about something else.
    demo_id = uuid.UUID(_department_id(engine, "demo"))
    with Session(engine) as session:
        user = User(email=_creds()["email"], password_hash=hash_password("irrelevant"))
        session.add(user)
        session.flush()
        session.add(UserDepartment(user_id=user.id, department_id=demo_id))
        session.commit()
        return str(user.id)


def _admin_actions(engine: Engine, target_prefix: str) -> list[tuple[str, str]]:
    with engine.connect() as conn:
        return [
            (r.action, r.target)
            for r in conn.execute(
                text(
                    "SELECT action, target FROM admin_actions WHERE target LIKE :p"
                    " ORDER BY created_at, id"
                ),
                {"p": f"{target_prefix}%"},
            )
        ]


def _role_events(engine: Engine, user_id: str) -> list[tuple[str, str | None]]:
    with engine.connect() as conn:
        return [
            (r.result, r.target)
            for r in conn.execute(
                text(
                    "SELECT result, target FROM audit_events WHERE user_id = :uid"
                    " AND event_type = :et ORDER BY created_at, id"
                ),
                {"uid": user_id, "et": audit.EVENT_ROLE_CHANGE},
            )
        ]


def _wait_until_blocked_by(engine: Engine, blocker_pid: int, worker: threading.Thread) -> None:
    """Polls until some backend is waiting on ``blocker_pid``'s locks (the request under
    test reached the contended row) -- deterministic, no fixed sleep deciding the race."""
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


def _in_thread(call: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    out: dict[str, Any] = {}

    def run() -> None:
        try:
            out["response"] = call()
        except Exception as exc:  # an unhandled server error surfaces here (TestClient)
            out["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    return worker, out


def _session_count(engine: Engine, user_id: str) -> int:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT count(*) FROM sessions WHERE user_id = :uid"), {"uid": user_id}
        ).scalar_one()


def _create_session_for(engine: Engine, user_id: str) -> None:
    with Session(engine) as session:
        session.execute(
            text(
                "INSERT INTO sessions (id, user_id, created_at, last_seen_at, idle_expires_at,"
                " absolute_expires_at) VALUES (:id, :uid, now(), now(), now() + interval '1 hour',"
                " now() + interval '1 hour')"
            ),
            {"id": uuid.uuid4().hex, "uid": user_id},
        )
        session.commit()


# --- T21.1.1: GET /admin/departments (seed data, matrix=True) -----------------------------


def test_seed_departments_are_data_driven_not_a_fixed_code_enum(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    response = client.get("/admin/departments", headers=headers)
    assert response.status_code == 200, response.text
    by_code = {d["code"]: d for d in response.json()["departments"]}
    assert by_code["demo"]["is_demo"] is True
    assert by_code["hr"]["requires_approval"] is True
    assert by_code["engineering"]["requires_approval"] is False
    assert by_code["software"]["is_demo"] is False
    assert by_code["leadership"]["is_demo"] is False


# --- T21.1.4: mandatory department at account creation -------------------------------------


def test_admin_create_user_without_a_department_is_rejected(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    response = client.post("/admin/users", json={"email": _creds()["email"]}, headers=headers)
    assert response.status_code == 422


def test_admin_create_user_with_an_unknown_department_is_rejected(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    response = client.post(
        "/admin/users",
        json={"email": _creds()["email"], "department_id": str(uuid.uuid4())},
        headers=headers,
    )
    assert response.status_code == 400


def test_admin_create_user_cannot_grant_a_requires_approval_department_directly(
    api_env: Engine,
) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    response = client.post(
        "/admin/users",
        json={"email": _creds()["email"], "department_id": _department_id(api_env, "hr")},
        headers=headers,
    )
    assert response.status_code == 400


def test_admin_create_user_assigns_the_chosen_department(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    email = _creds()["email"]
    response = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env, "engineering")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    users = client.get("/admin/users", headers=headers).json()["users"]
    row = next(u for u in users if u["email"] == email)
    assert [d["code"] for d in row["departments"]] == ["engineering"]
    assert row["pending_grants"] == []


# --- T21.1.3: admin-only assignment, no self-assignment -------------------------------------


def test_an_admin_may_not_assign_a_department_to_themselves(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    with Session(api_env) as session:
        whoami = session.scalar(select(User).order_by(User.created_at.desc()))
        assert whoami is not None
        admin_id = str(whoami.id)
    response = client.post(
        f"/admin/users/{admin_id}/departments",
        json={"department_id": _department_id(api_env, "software")},
        headers=headers,
    )
    assert response.status_code == 403


def test_assigning_a_plain_department_is_immediate_and_revokes_sessions(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    _create_session_for(api_env, target_id)
    assert _session_count(api_env, target_id) == 1

    response = client.post(
        f"/admin/users/{target_id}/departments",
        json={"department_id": _department_id(api_env, "software")},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["active"] is True
    assert _session_count(api_env, target_id) == 0


def test_assigning_the_same_department_twice_is_a_conflict(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    dept_id = _department_id(api_env, "software")
    first = client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": dept_id}, headers=headers
    )
    assert first.status_code == 200
    second = client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": dept_id}, headers=headers
    )
    assert second.status_code == 409


# --- T21.1.3: four-eyes for a requires_approval department (hr) ----------------------------


def test_requesting_hr_creates_a_pending_grant_not_a_membership(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    response = client.post(
        f"/admin/users/{target_id}/departments",
        json={"department_id": _department_id(api_env, "hr")},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json()["active"] is False
    users = client.get("/admin/users", headers=headers).json()["users"]
    row = next(u for u in users if u["id"] == target_id)
    assert [d["code"] for d in row["departments"]] == ["demo"]
    assert [g["department_code"] for g in row["pending_grants"]] == ["hr"]


def test_the_requesting_admin_cannot_approve_their_own_request(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    hr_id = _department_id(api_env, "hr")
    client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": hr_id}, headers=headers
    )
    response = client.post(f"/admin/users/{target_id}/departments/{hr_id}/approve", headers=headers)
    assert response.status_code == 403


def test_a_second_admin_approving_hr_creates_the_membership_and_revokes_sessions(
    api_env: Engine,
) -> None:
    client = _client()
    requester = _admin_headers(api_env)
    approver = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    _create_session_for(api_env, target_id)
    hr_id = _department_id(api_env, "hr")

    client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": hr_id}, headers=requester
    )
    response = client.post(
        f"/admin/users/{target_id}/departments/{hr_id}/approve", headers=approver
    )
    assert response.status_code == 200, response.text
    assert response.json()["active"] is True
    assert _session_count(api_env, target_id) == 0
    users = client.get("/admin/users", headers=approver).json()["users"]
    row = next(u for u in users if u["id"] == target_id)
    assert [d["code"] for d in row["departments"]] == ["demo", "hr"]
    assert row["pending_grants"] == []


# --- T21.1.3: removal (active membership or a pending request) -----------------------------


def test_an_admin_may_not_remove_their_own_department(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    with Session(api_env) as session:
        whoami = session.scalar(select(User).order_by(User.created_at.desc()))
        assert whoami is not None
        admin_id = str(whoami.id)
    response = client.delete(
        f"/admin/users/{admin_id}/departments/{_department_id(api_env, 'demo')}",
        headers=headers,
    )
    assert response.status_code == 403


def test_removing_an_active_membership_revokes_sessions(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    dept_id = _department_id(api_env, "software")
    client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": dept_id}, headers=headers
    )
    _create_session_for(api_env, target_id)
    assert _session_count(api_env, target_id) == 1

    response = client.delete(f"/admin/users/{target_id}/departments/{dept_id}", headers=headers)
    assert response.status_code == 200, response.text
    assert _session_count(api_env, target_id) == 0
    users = client.get("/admin/users", headers=headers).json()["users"]
    row = next(u for u in users if u["id"] == target_id)
    assert [d["code"] for d in row["departments"]] == ["demo"]


# --- DA-21-B-1: the directory GETs need the MFA step-up --------------------------------------


@pytest.mark.parametrize("path", ["/admin/departments", "/admin/users"])
def test_an_admin_without_a_fresh_step_up_cannot_list(api_env: Engine, path: str) -> None:
    client = _client()
    headers = _admin_headers(api_env, stepped_up=False)
    response = client.get(path, headers=headers)
    assert response.status_code == 403, response.text


# --- T15.24.1 x 21-B: a pre-MFA admin session never reaches a department route --------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/admin/departments"),
        ("GET", "/admin/users"),
        ("POST", "/admin/users/{uid}/departments"),
        ("POST", "/admin/users/{uid}/departments/{did}/approve"),
        ("DELETE", "/admin/users/{uid}/departments/{did}"),
    ],
)
def test_a_pre_mfa_admin_session_is_refused_on_every_department_route(
    api_env: Engine, method: str, path: str
) -> None:
    """The login-time MFA gate (``get_current_user``) covers 21-B's routes too: an admin
    cookie issued after the password step but before ``/auth/login/mfa`` gets the gate's own
    403, never the route's own validation/404/409 answer."""
    client = _client()
    headers, _ = _admin_with_id(api_env, login_mfa_done=False)
    target = _make_live_user(api_env)
    url = path.format(uid=target, did=_department_id(api_env, "demo"))
    body = {"department_id": _department_id(api_env, "demo")} if method == "POST" else None
    response = client.request(method, url, headers=headers, json=body)
    assert response.status_code == 403, response.text
    assert response.json()["detail"] == "MFA verification required"


# --- DA-21-B-2: every department change is audited WITH the department ----------------------


def test_account_creation_audits_the_department_it_assigns(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    email = _creds()["email"]
    response = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env, "engineering")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        user_id = str(user.id)
    assert _admin_actions(api_env, f"{user_id}:") == [
        ("assign_department", f"{user_id}:engineering")
    ]
    assert _role_events(api_env, user_id) == [("department_assigned", "engineering")]


def test_request_approve_assign_remove_and_cancel_are_audited_with_the_department(
    api_env: Engine,
) -> None:
    client = _client()
    requester = _admin_headers(api_env)
    approver = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    hr_id = _department_id(api_env, "hr")
    software_id = _department_id(api_env, "software")

    calls = [
        client.post(
            f"/admin/users/{target_id}/departments",
            json={"department_id": hr_id},
            headers=requester,
        ),
        client.post(f"/admin/users/{target_id}/departments/{hr_id}/approve", headers=approver),
        client.post(
            f"/admin/users/{target_id}/departments",
            json={"department_id": software_id},
            headers=requester,
        ),
        client.delete(f"/admin/users/{target_id}/departments/{software_id}", headers=requester),
    ]
    # cancel needs a second approval-gated department (hr is now held) -- a throwaway
    # one, since departments are plain data; seed rows are never modified by tests
    extra_code = f"test-{uuid.uuid4().hex[:8]}"
    with Session(api_env) as session:
        extra = Department(code=extra_code, name="Test", is_demo=False, requires_approval=True)
        session.add(extra)
        session.commit()
        extra_id = str(extra.id)
    try:
        calls.append(
            client.post(
                f"/admin/users/{target_id}/departments",
                json={"department_id": extra_id},
                headers=requester,
            )
        )
        calls.append(
            client.delete(f"/admin/users/{target_id}/departments/{extra_id}", headers=approver)
        )
    finally:
        with Session(api_env) as session:
            session.execute(text("DELETE FROM departments WHERE id = :d"), {"d": extra_id})
            session.commit()
    assert [c.status_code for c in calls] == [200] * 6, [c.text for c in calls]

    assert _admin_actions(api_env, f"{target_id}:") == [
        ("request_department", f"{target_id}:hr"),
        ("approve_department", f"{target_id}:hr"),
        ("assign_department", f"{target_id}:software"),
        ("remove_department", f"{target_id}:software"),
        ("request_department", f"{target_id}:{extra_code}"),
        ("cancel_department_request", f"{target_id}:{extra_code}"),
    ]
    assert _role_events(api_env, target_id) == [
        ("department_requested", "hr"),
        ("department_approved", "hr"),
        ("department_assigned", "software"),
        ("department_removed", "software"),
        ("department_requested", extra_code),
        ("department_request_cancelled", extra_code),
    ]


# --- DA-21-B-3: never leave an account without a department ---------------------------------


def test_removing_the_last_department_is_refused(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)  # member of demo only
    _create_session_for(api_env, target_id)
    response = client.delete(
        f"/admin/users/{target_id}/departments/{_department_id(api_env, 'demo')}",
        headers=headers,
    )
    assert response.status_code == 409, response.text
    users = client.get("/admin/users", headers=headers).json()["users"]
    row = next(u for u in users if u["id"] == target_id)
    assert [d["code"] for d in row["departments"]] == ["demo"]
    assert _session_count(api_env, target_id) == 1  # nothing changed, nothing revoked


# --- DA-21-B-8: four-eyes from the target's side + races are 409, never 500 ----------------


def test_the_target_admin_cannot_approve_a_request_made_for_them(api_env: Engine) -> None:
    client = _client()
    target_headers, target_id = _admin_with_id(api_env)
    requester = _admin_headers(api_env)
    hr_id = _department_id(api_env, "hr")
    requested = client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": hr_id}, headers=requester
    )
    assert requested.status_code == 200, requested.text
    response = client.post(
        f"/admin/users/{target_id}/departments/{hr_id}/approve", headers=target_headers
    )
    assert response.status_code == 403
    users = client.get("/admin/users", headers=requester).json()["users"]
    row = next(u for u in users if u["id"] == target_id)
    assert [g["department_code"] for g in row["pending_grants"]] == ["hr"]


def test_a_concurrent_identical_assignment_is_a_409_not_a_500(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    dept_id = _department_id(api_env, "software")
    with api_env.connect() as racer:
        # The "other admin": its identical grant is inserted but not yet committed, so the
        # route's own pre-check cannot see it and the route's insert must wait on the key.
        tx = racer.begin()
        racer.execute(
            text("INSERT INTO user_departments (user_id, department_id) VALUES (:u, :d)"),
            {"u": target_id, "d": dept_id},
        )
        racer_pid = racer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker, out = _in_thread(
            lambda: client.post(
                f"/admin/users/{target_id}/departments",
                json={"department_id": dept_id},
                headers=headers,
            )
        )
        _wait_until_blocked_by(api_env, racer_pid, worker)
        tx.commit()
    worker.join(30)
    assert "error" not in out, out.get("error")
    assert out["response"].status_code == 409, out["response"].text


def test_a_concurrent_identical_assignment_is_still_a_409_when_the_audit_writer_flushes(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic regression for the same race as the test above, under a condition the
    CI flake traced back to: a write helper the route calls AFTER adding its own row (here,
    the audit writer) may itself flush the session for unrelated bookkeeping -- e.g. one
    maintaining a running tally that must read its own latest row first. If that flush runs
    BEFORE the route's own explicit, protected flush, it is the one that hits this table's
    unique key first, unprotected, and the race escapes as an unhandled 500 instead of a
    409. No timing/load dependency needed to see it: a fake audit writer that flushes
    reproduces it every time, which is also why this test never needs retries to be
    reliable."""
    real_record_event = audit.record_event

    def flushes_before_recording(session: Session, event_type: str, **kwargs: Any) -> None:
        session.flush()
        real_record_event(session, event_type, **kwargs)

    monkeypatch.setattr(audit, "record_event", flushes_before_recording)
    client = _client()
    headers = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    dept_id = _department_id(api_env, "software")
    with api_env.connect() as racer:
        tx = racer.begin()
        racer.execute(
            text("INSERT INTO user_departments (user_id, department_id) VALUES (:u, :d)"),
            {"u": target_id, "d": dept_id},
        )
        racer_pid = racer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker, out = _in_thread(
            lambda: client.post(
                f"/admin/users/{target_id}/departments",
                json={"department_id": dept_id},
                headers=headers,
            )
        )
        _wait_until_blocked_by(api_env, racer_pid, worker)
        tx.commit()
    worker.join(30)
    assert "error" not in out, out.get("error")
    assert out["response"].status_code == 409, out["response"].text


def test_a_concurrent_second_approval_is_a_409_not_a_500(api_env: Engine) -> None:
    client = _client()
    requester = _admin_headers(api_env)
    approver = _admin_headers(api_env)
    target_id = _make_live_user(api_env)
    hr_id = _department_id(api_env, "hr")
    requested = client.post(
        f"/admin/users/{target_id}/departments", json={"department_id": hr_id}, headers=requester
    )
    assert requested.status_code == 200
    with api_env.connect() as racer:
        # The "first approver", mid-transaction: holds the pending row and has consumed it.
        tx = racer.begin()
        racer.execute(
            text(
                "SELECT id FROM department_grants_pending WHERE user_id = :u"
                " AND department_id = :d FOR UPDATE"
            ),
            {"u": target_id, "d": hr_id},
        )
        racer.execute(
            text("DELETE FROM department_grants_pending WHERE user_id = :u AND department_id = :d"),
            {"u": target_id, "d": hr_id},
        )
        racer.execute(
            text("INSERT INTO user_departments (user_id, department_id) VALUES (:u, :d)"),
            {"u": target_id, "d": hr_id},
        )
        racer_pid = racer.execute(text("SELECT pg_backend_pid()")).scalar_one()
        worker, out = _in_thread(
            lambda: client.post(
                f"/admin/users/{target_id}/departments/{hr_id}/approve", headers=approver
            )
        )
        _wait_until_blocked_by(api_env, racer_pid, worker)
        tx.commit()
    worker.join(30)
    assert "error" not in out, out.get("error")
    assert out["response"].status_code == 409, out["response"].text


# --- DA-21-B-9: paginated, constant-query user list ----------------------------------------


@pytest.fixture()
def statements() -> Iterator[list[str]]:
    seen: list[str] = []

    def record(_conn: Any, _cursor: Any, statement: str, *_args: Any) -> None:
        seen.append(statement)

    event.listen(Engine, "before_cursor_execute", record)
    try:
        yield seen
    finally:
        event.remove(Engine, "before_cursor_execute", record)


def test_the_user_list_is_paginated_newest_first(api_env: Engine) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    older = _make_live_user(api_env)
    newer = _make_live_user(api_env)
    first = client.get("/admin/users?limit=1", headers=headers)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["limit"] == 1 and body["offset"] == 0
    assert body["total"] >= 3
    assert [u["id"] for u in body["users"]] == [newer]
    second = client.get("/admin/users?limit=1&offset=1", headers=headers).json()
    assert [u["id"] for u in second["users"]] == [older]
    assert client.get("/admin/users?limit=0", headers=headers).status_code == 422
    assert client.get("/admin/users?limit=201", headers=headers).status_code == 422


def test_the_user_list_loads_departments_without_one_query_per_user(
    api_env: Engine, statements: list[str]
) -> None:
    client = _client()
    headers = _admin_headers(api_env)
    for _ in range(3):
        _make_live_user(api_env)
    statements.clear()
    response = client.get("/admin/users?limit=5", headers=headers)
    assert response.status_code == 200, response.text
    assert len(response.json()["users"]) == 5
    membership_queries = [s for s in statements if "user_departments" in s]
    assert len(membership_queries) == 1, membership_queries
