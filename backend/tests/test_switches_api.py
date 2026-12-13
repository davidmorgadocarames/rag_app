"""``/admin/switches`` (T15.14.1, block 15-switches-be): admin + step-up (MFA) gated,
audited, with optional auto-expiry -- the HTTP surface on top of ``rag_app.switches.store``
(unit-tested directly in ``test_switches_store.py``). Same test-harness conventions as
``backend/tests/security/test_admin_api.py`` (``_admin_headers``' own docstring there: a
session's ``mfa_verified_at`` is set DIRECTLY, no TOTP round trip)."""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import AdminAction
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine, *, stepped_up: bool) -> dict[str, str]:
    creds_email = f"switches-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        if stepped_up:
            set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def test_admin_switches_list_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.get("/admin/switches", headers=headers)
    assert response.status_code == 403


def test_admin_switches_list_returns_categories_and_empty_list(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.get("/admin/switches", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body["categories"]) == {
        "chat",
        "agent_tools",
        "accounts",
        "email",
        "models",
        "general",
        "rollout",
    }
    assert body["switches"] == []
    assert "stack-health-endpoint" in body["rollout_eligible_feature_ids"]
    assert "rag-answer-cache" not in body["rollout_eligible_feature_ids"]  # dormant today


def test_admin_switches_set_requires_csrf(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    no_csrf = {"Cookie": headers["Cookie"]}
    response = client.post(
        "/admin/switches",
        headers=no_csrf,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "on"},
    )
    assert response.status_code == 403


def test_admin_switches_set_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "on"},
    )
    assert response.status_code == 403


def test_admin_switches_set_then_list_round_trips_and_is_audited(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "chat:pause_all",
            "category": "chat",
            "mode": "on",
            "reason": "incident drill",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["switch"]["mode"] == "on"
    assert body["switch"]["reason"] == "incident drill"

    listed = client.get("/admin/switches", headers=headers).json()
    assert [s["switch_id"] for s in listed["switches"]] == ["chat:pause_all"]

    with Session(db_engine) as session:
        action = session.scalar(
            select(AdminAction).where(AdminAction.action == "switch_set")
        )
        assert action is not None
        assert action.target == "chat:pause_all"
        assert action.result == "on"


def test_admin_switches_set_rejects_an_invalid_body_with_400(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "not-a-mode"},
    )
    assert response.status_code == 400


def test_admin_switches_set_rejects_rollout_for_a_dormant_feature_with_400(
    db_engine: Engine,
) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "rollout:rag-answer-cache",
            "category": "rollout",
            "mode": "on",
        },
    )
    assert response.status_code == 400
    assert "launched" in response.text


def test_admin_switches_set_rejects_an_unknown_field_422(db_engine: Engine) -> None:
    """T12.3.6 (mass-assignment defence, ``StrictModel``): an unexpected field is a 422, not
    silently dropped."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "chat:pause_all",
            "category": "chat",
            "mode": "on",
            "admin_user_id": "attacker-controlled",
        },
    )
    assert response.status_code == 422


def test_admin_switches_clear_404s_when_nothing_was_set(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.delete("/admin/switches/chat:pause_all", headers=headers)
    assert response.status_code == 404


def test_admin_switches_clear_removes_it_and_is_audited(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "general:lockdown", "category": "general", "mode": "on"},
    )
    response = client.delete("/admin/switches/general:lockdown", headers=headers)
    assert response.status_code == 200, response.text

    listed = client.get("/admin/switches", headers=headers).json()
    assert listed["switches"] == []

    with Session(db_engine) as session:
        action = session.scalar(
            select(AdminAction).where(AdminAction.action == "switch_clear")
        )
        assert action is not None
        assert action.target == "general:lockdown"


def test_admin_switches_set_with_expiry_in_the_past_reads_as_not_engaged(
    db_engine: Engine,
) -> None:
    """Optional auto-expiry (T15.14.1): the stored row is still THERE (the admin can see it
    in the list), but the store's own effective-state read treats it as cleared."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "email:pause_sends",
            "category": "email",
            "mode": "on",
            "expires_at": "2000-01-01T00:00:00Z",
        },
    )
    with Session(db_engine) as session:
        from rag_app.switches.store import is_email_sending_paused

        assert is_email_sending_paused(session) is False
