"""``/admin/requests`` (T15.15.1, block 15-reqpanel-be): admin + step-up (MFA) gated,
audited -- filters and the three actions, which call straight into the merged
15-switches-be machinery. Same test-harness conventions as ``test_switches_api.py``
(``_admin_headers``' own docstring there: a session's ``mfa_verified_at`` is set DIRECTLY,
no TOTP round trip)."""

from __future__ import annotations

import dataclasses
import datetime as dt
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
from rag_app.db.models import AdminAction, Switch, User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.request_log import store as request_log_store
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches import store as switch_store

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
    """T15.24.1: ``ensure_mfa_enrolled`` is unconditional; ``stepped_up=False`` decays
    ``mfa_verified_at`` into the past rather than never setting it, so the login-MFA gate
    still passes and only the admin step-up check is exercised."""
    from conftest import ensure_mfa_enrolled

    creds_email = f"reqpanel-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        if stepped_up:
            set_mfa_verified(session, raw)
        else:
            set_mfa_verified(session, raw, now=dt.datetime.now(dt.UTC) - dt.timedelta(minutes=20))
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def _make_user(db_engine: Engine) -> uuid.UUID:
    with Session(db_engine) as session:
        user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="user")
        session.add(user)
        session.flush()
        session.commit()
        return user.id


def _add_log_row(db_engine: Engine, **kwargs: object) -> uuid.UUID:
    with Session(db_engine) as session:
        record = request_log_store.record_request(session, **kwargs)  # type: ignore[arg-type]
        session.commit()
        return record.id


def _switchable_fixture_feature_id(monkeypatch: pytest.MonkeyPatch) -> str:
    """No real launched feature is switchable today (``test_rollout_never_switchable.py``'s
    own pinned contract) -- the success-path test below needs a rollout target that CLEARS
    ``validate_rollout_target`` without ever flipping a real, security-relevant entry to
    switchable. Same pattern as ``test_rollout_enforce.py``'s own fixture-router helper:
    patches a throwaway, switchable, launched entry into ``rag_app.rollout``'s own
    ``REGISTRY`` binding, which it reads at call time (never a module-level default), so the
    patch is visible to the real ``switch_off_feature`` write path."""
    import rag_app.rollout as rollout_module
    from rag_app.features import REGISTRY

    feature_id = f"__test_fixture_reqpanel_{uuid.uuid4().hex[:8]}__"
    fixture_entry = dataclasses.replace(
        REGISTRY[0],
        id=feature_id,
        name="Fixture",
        docs="n/a",
        stage="launched",
        dev_only=False,
        switchable=True,
        health_probe=None,
        metrics=(),
        router_tags=(),
        modules=(),
    )
    monkeypatch.setattr(rollout_module, "REGISTRY", REGISTRY + (fixture_entry,))
    return feature_id


# --- GET filters -------------------------------------------------------------------------


def test_admin_requests_list_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.get("/admin/requests", headers=headers)
    assert response.status_code == 403


def test_admin_requests_list_is_content_free_and_filters(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    user_id = _make_user(db_engine)
    _add_log_row(db_engine, kind="login", result="ok", user_id=user_id)
    _add_log_row(
        db_engine,
        kind="chat",
        result="blocked",
        user_id=user_id,
        suspicion_reason="jailbreak_blocked",
    )

    response = client.get("/admin/requests", headers=headers, params={"user_id": str(user_id)})
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body["requests"]) == 2
    for row in body["requests"]:
        assert set(row) == {
            "id",
            "created_at",
            "user_id",
            "kind",
            "result",
            "latency_ms",
            "tokens",
            "suspicion_reason",
            "ip_hmac",
        }

    suspicious = client.get(
        "/admin/requests", headers=headers, params={"suspicious_only": True}
    ).json()
    assert all(r["suspicion_reason"] is not None for r in suspicious["requests"])


def test_admin_requests_list_caps_the_limit(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.get("/admin/requests", headers=headers, params={"limit": 999999})
    assert response.status_code == 200, response.text
    assert response.json()["limit"] == 200


# --- actions: suspend_user ----------------------------------------------------------------


def test_admin_requests_action_requires_csrf(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    no_csrf = {"Cookie": headers["Cookie"]}
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    response = client.post(
        f"/admin/requests/{request_id}/actions", headers=no_csrf, json={"action": "block_ip"}
    )
    assert response.status_code == 403


def test_admin_requests_action_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    response = client.post(
        f"/admin/requests/{request_id}/actions", headers=headers, json={"action": "block_ip"}
    )
    assert response.status_code == 403


def test_admin_requests_action_404s_on_an_unknown_request_id(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    response = client.post(
        f"/admin/requests/{uuid.uuid4()}/actions", headers=headers, json={"action": "block_ip"}
    )
    assert response.status_code == 404


def test_suspend_user_action_sets_the_switch_and_is_audited(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    user_id = _make_user(db_engine)
    request_id = _add_log_row(db_engine, kind="chat", result="ok", user_id=user_id)

    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "suspend_user", "reason": "abuse report"},
    )
    assert response.status_code == 200, response.text
    assert response.json()["switch_id"] == switch_store.accounts_suspend_user_id(user_id)

    with Session(db_engine) as session:
        assert switch_store.is_user_suspended(session, user_id) is True
        action = session.scalar(
            select(AdminAction).where(AdminAction.action == "request_action:suspend_user")
        )
        assert action is not None and action.target == str(request_id)

    # Cleanup: db_engine is session-scoped across the whole run (test_switches_api.py's own
    # cleanup comment) -- clear the switch so no later test observes this user suspended.
    cleanup = client.delete(
        f"/admin/switches/{switch_store.accounts_suspend_user_id(user_id)}", headers=headers
    )
    assert cleanup.status_code == 200, cleanup.text


def test_suspend_user_action_400s_when_the_row_has_no_user(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="login", result="ok")  # no user_id
    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "suspend_user"},
    )
    assert response.status_code == 400


# --- actions: block_ip ---------------------------------------------------------------------


def test_block_ip_action_sets_a_switch_keyed_by_the_hmac(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    ip_hmac = uuid.uuid4().hex
    request_id = _add_log_row(db_engine, kind="chat", result="ok", ip_hmac=ip_hmac)

    response = client.post(
        f"/admin/requests/{request_id}/actions", headers=headers, json={"action": "block_ip"}
    )
    assert response.status_code == 200, response.text
    switch_id = response.json()["switch_id"]
    assert switch_id == f"accounts:block_ip:{ip_hmac}"

    with Session(db_engine) as session:
        assert switch_store.is_engaged(session, switch_id) is True

    cleanup = client.delete(f"/admin/switches/{switch_id}", headers=headers)
    assert cleanup.status_code == 200, cleanup.text


def test_block_ip_action_400s_when_the_row_has_no_ip(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")  # no ip_hmac
    response = client.post(
        f"/admin/requests/{request_id}/actions", headers=headers, json={"action": "block_ip"}
    )
    assert response.status_code == 400


# --- actions: switch_off_feature ------------------------------------------------------------


def test_switch_off_feature_action_disables_a_launched_feature(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    feature_id = _switchable_fixture_feature_id(monkeypatch)

    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "switch_off_feature", "feature_id": feature_id},
    )
    assert response.status_code == 200, response.text
    assert response.json()["switch_id"] == f"rollout:{feature_id}"

    with Session(db_engine) as session:
        assert switch_store.rollout_mode(session, feature_id) == "off"

    cleanup = client.delete(f"/admin/switches/rollout:{feature_id}", headers=headers)
    assert cleanup.status_code == 200, cleanup.text


def test_switch_off_feature_action_400s_for_a_non_switchable_feature(db_engine: Engine) -> None:
    """``stack-health-endpoint`` is launched but never opted into ``switchable`` (a
    security/infra control by this module's own pinned contract, see
    ``test_rollout_never_switchable.py``) -- the quick admin action must refuse it exactly
    like the dedicated admin-switches route does: a 400 naming "not switchable", no switch
    row written, and no admin_action audit row (the write and the audit call both happen
    only after validation succeeds -- a refused action must never partially apply)."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")

    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "switch_off_feature", "feature_id": "stack-health-endpoint"},
    )
    assert response.status_code == 400
    assert "not switchable" in response.text

    with Session(db_engine) as session:
        assert (
            session.scalar(
                select(Switch).where(Switch.switch_id == "rollout:stack-health-endpoint")
            )
            is None
        )
        assert (
            session.scalar(
                select(AdminAction).where(
                    AdminAction.action == "request_action:switch_off_feature",
                    AdminAction.target == str(request_id),
                )
            )
            is None
        )


def test_switch_off_feature_action_400s_without_a_feature_id(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "switch_off_feature"},
    )
    assert response.status_code == 400


def test_switch_off_feature_action_400s_for_an_unknown_feature_id(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "switch_off_feature", "feature_id": "no-such-feature-id"},
    )
    assert response.status_code == 400


def test_request_action_rejects_an_unknown_body_field(db_engine: Engine) -> None:
    """``StrictModel``'s mass-assignment defence (T12.3.6) -- an extra field is a 422, not
    silently ignored."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    request_id = _add_log_row(db_engine, kind="chat", result="ok")
    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "block_ip", "content": "should never be accepted"},
    )
    assert response.status_code == 422
