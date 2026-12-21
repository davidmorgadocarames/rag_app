"""Phase 21 department roles (T21.1.1/T21.1.3/T21.1.4, block 21-B): mandatory department at
account creation, admin-only assignment, no self-assignment, four-eyes for a
``requires_approval`` department (``hr`` in this demo), session revocation and audit on
every change. The ``GET`` routes here (``/admin/departments``, ``/admin/users``, both
``matrix=True``) already get their 403/MFA coverage for free from
``test_client_tampering.py``'s generated role x route matrix (T12.3.6) -- this file covers
the response shape and the three mutating routes (``matrix=False``, path parameters), same
split as ``test_admin_api.py``.
"""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import Department, User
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
    creds = _creds()
    with Session(engine) as session:
        user = create_admin(session, creds["email"], creds["password"])
        raw = create_session(session, user)
        if stepped_up:
            set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def _department_id(engine: Engine, code: str) -> str:
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _make_live_user(engine: Engine) -> str:
    with Session(engine) as session:
        user = User(email=_creds()["email"], password_hash=hash_password("irrelevant"))
        session.add(user)
        session.commit()
        return str(user.id)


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
    assert row["departments"] == []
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
    assert [d["code"] for d in row["departments"]] == ["hr"]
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
    assert row["departments"] == []
