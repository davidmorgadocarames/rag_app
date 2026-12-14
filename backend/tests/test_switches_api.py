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
        action = session.scalar(select(AdminAction).where(AdminAction.action == "switch_set"))
        assert action is not None
        assert action.target == "chat:pause_all"
        assert action.result == "on"

    # Fix round 1: this file's own `db_url` is session-scoped (one shared database for every
    # test in the run, conftest.py's own docstring) -- clean up the switch this test set so a
    # LATER test (`..._clear_404s_when_nothing_was_set`, which targets this exact switch_id
    # expecting it absent) is not accidentally left with something to clear.
    cleanup = client.delete("/admin/switches/chat:pause_all", headers=headers)
    assert cleanup.status_code == 200, cleanup.text


def test_admin_switches_set_reports_whether_the_switch_is_actually_enforced(
    db_engine: Engine,
) -> None:
    """DA-15-switches-be-2: an admin setting ``chat:pause_all`` during a live incident gets
    ``enforced: false`` in the SAME response that confirms the write (not a convincing "done"
    that implies the emergency action already took effect) -- ``accounts:freeze_creation`` is
    a real, wired category and must read ``enforced: true``. Fails against `8adf3af` (field
    does not exist yet, so this response body has no ``enforced`` key at all).

    DA-15-reqpanel-be-2 (fix round 1): ``/admin/requests``' "block IP" action (block
    15-reqpanel-be) sets an ``accounts:block_ip:<ip_hmac>`` switch through this same
    ``set_switch`` call, but nothing in a request path checks it yet -- it must read
    ``enforced: false`` too, same honesty reason as ``chat:pause_all``/``general:lockdown``.
    Fails on the old code (prefix missing from ``NOT_YET_ENFORCED_PREFIXES``): the switch
    would read ``enforced: true`` even though no request path blocks the IP yet."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)

    not_yet_wired = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "chat:pause_all", "category": "chat", "mode": "on"},
    )
    assert not_yet_wired.status_code == 200, not_yet_wired.text
    assert not_yet_wired.json()["switch"]["enforced"] is False

    lockdown = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "general:lockdown", "category": "general", "mode": "on"},
    )
    assert lockdown.status_code == 200, lockdown.text
    assert lockdown.json()["switch"]["enforced"] is False

    blocked_ip = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "accounts:block_ip:deadbeef",
            "category": "accounts",
            "mode": "on",
        },
    )
    assert blocked_ip.status_code == 200, blocked_ip.text
    assert blocked_ip.json()["switch"]["enforced"] is False

    wired = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": "accounts:freeze_creation", "category": "accounts", "mode": "on"},
    )
    assert wired.status_code == 200, wired.text
    assert wired.json()["switch"]["enforced"] is True

    listed = client.get("/admin/switches", headers=headers).json()
    by_id = {s["switch_id"]: s["enforced"] for s in listed["switches"]}
    assert by_id == {
        "chat:pause_all": False,
        "general:lockdown": False,
        "accounts:block_ip:deadbeef": False,
        "accounts:freeze_creation": True,
    }

    # Same session-scoped-database cleanup as the round-trip test above -- four switches
    # set here must not leak into later tests in this file (e.g. the clear/404 pair).
    for switch_id in (
        "chat:pause_all",
        "general:lockdown",
        "accounts:block_ip:deadbeef",
        "accounts:freeze_creation",
    ):
        cleanup = client.delete(f"/admin/switches/{switch_id}", headers=headers)
        assert cleanup.status_code == 200, cleanup.text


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
        # Fix round 1: narrowed by `target` too -- this file's own `db_url` is
        # session-scoped (shared database for the whole run), and earlier tests' own
        # cleanup `DELETE`s (added in this same fix round) now also record `switch_clear`
        # actions, so "the first switch_clear ever" is no longer unique to this test.
        action = session.scalar(
            select(AdminAction).where(
                AdminAction.action == "switch_clear",
                AdminAction.target == "general:lockdown",
            )
        )
        assert action is not None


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
