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


@pytest.mark.parametrize(
    ("switch_id", "category", "extra", "expected_enforced"),
    [
        # DA-15-switches-be-2-r1 (block 15-switches-wire): Chat/General are now wired for
        # real (rag_app.api.deps.require_chat_not_paused, rag_app.api.auth.get_current_user/
        # login) -- enforced: true, unlike the DA-15-switches-be-2 original which expected
        # false for both.
        ("chat:pause_all", "chat", {}, True),
        ("general:lockdown", "general", {}, True),
        # Already wired since 15-switches-be fix round 1 -- unchanged.
        ("accounts:freeze_creation", "accounts", {}, True),
        ("email:pause_sends", "email", {}, True),
        # Rollout is fully wired (rag_app.rollout/switches.store, used by GET /me/features).
        ("rollout:stack-health-endpoint", "rollout", {}, True),
        # DA-15-switches-be-2-r1: Agent tools / Models have no real target to gate yet (no
        # MCP/agent tool before Phase 17, no model catalogue before 15-model-be) -- the two
        # categories ADDED to NOT_YET_ENFORCED_PREFIXES by this block.
        ("agent_tools:tool:fake-tool", "agent_tools", {}, False),
        ("models:retire:fake-model", "models", {}, False),
        # DA-15-reqpanel-be-2 (block 15-reqpanel-be, fix round 1): `/admin/requests`' "block
        # IP" action sets an `accounts:block_ip:<ip_hmac>` switch through this same
        # `set_switch` call, but nothing in a request path checks it yet -- it must read
        # `enforced: false` too, same honesty reason as agent_tools/models above. Fails on
        # the old code (prefix missing from `NOT_YET_ENFORCED_PREFIXES`): the switch would
        # read `enforced: true` even though no request path blocks the IP yet.
        ("accounts:block_ip:deadbeef", "accounts", {}, False),
    ],
)
def test_admin_switches_set_reports_whether_the_switch_is_actually_enforced(
    db_engine: Engine,
    switch_id: str,
    category: str,
    extra: dict[str, object],
    expected_enforced: bool,
) -> None:
    """DA-15-switches-be-2 / DA-15-switches-be-2-r1 / DA-15-reqpanel-be-2: an admin setting a
    switch during a live incident gets ``enforced`` in the SAME response that confirms the
    write -- never a convincing "done" that implies an emergency action already took effect
    when nothing in the app actually reads that switch yet. One category at a time (own
    parametrize id), proving neither direction is hard-coded: a real, wired category reads
    ``true``, one with no real target yet (incl. ``accounts:block_ip:*``, block
    15-reqpanel-be) reads ``false``."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": switch_id, "category": category, "mode": "on", **extra},
    )
    assert response.status_code == 200, response.text
    assert response.json()["switch"]["enforced"] is expected_enforced

    listed = client.get("/admin/switches", headers=headers).json()
    by_id = {s["switch_id"]: s["enforced"] for s in listed["switches"]}
    assert by_id[switch_id] is expected_enforced

    # This file's own `db_url` is session-scoped (one shared database for every test in the
    # run) -- clean up so a later test/parametrize case is never left with something set.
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
