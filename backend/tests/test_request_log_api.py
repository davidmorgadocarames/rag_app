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
from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import AdminAction, Switch, User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.erasure import ERASURE_RETRY_AFTER_SECONDS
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


def _admin_headers_and_id(
    db_engine: Engine, *, stepped_up: bool
) -> tuple[dict[str, str], uuid.UUID]:
    """Same as :func:`_admin_headers` but also returns the created admin's own id -- the
    last-active-admin and self-block-ip guard tests below need to act AS that admin against
    a request-log row that names the admin's own account/IP.

    ``ensure_mfa_enrolled`` is unconditional, same as ``_admin_headers`` -- the login-MFA gate
    refuses every route for an account with no enabled ``UserMfa`` row at all, regardless of
    ``stepped_up``."""
    from conftest import ensure_mfa_enrolled

    creds_email = f"reqpanel-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        admin_id = user.id
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, admin_id)
        if stepped_up:
            set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    return headers, admin_id


def _retire_every_other_live_admin(db_engine: Engine, keep_id: uuid.UUID) -> None:
    """Test-only clean slate for the last-active-admin guard test below (same reasoning as
    ``backend/tests/security/test_admin_api.py``'s own ``_retire_every_live_admin``):
    ``db_url`` is session-scoped (one physical database for the whole pytest run), so
    earlier tests have already created other admin accounts that are still live and active.
    Marks every one OTHER than ``keep_id`` ``deleted_at`` only (not a real erasure), so
    ``keep_id`` is deterministically the only remaining active admin."""
    with Session(db_engine) as session:
        session.execute(
            update(User)
            .where(User.role == "admin", User.deleted_at.is_(None), User.id != keep_id)
            .values(deleted_at=dt.datetime.now(dt.UTC))
        )
        session.commit()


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


def test_suspend_user_action_409s_on_the_only_remaining_active_admin(db_engine: Engine) -> None:
    """Security review 2026-12-22 M2: this action reused the already-enforced
    ``accounts:suspend_user:<id>`` switch but had NO last-active-admin guard at all -- an
    admin acting on a row that names their OWN account (or the only other admin's) could
    suspend the last active admin, with no in-API recovery. Fails on the old code (the old
    ``admin_requests_action`` called ``switch_store.set_switch`` directly, with no guard in
    between)."""
    client = _client()
    headers, admin_id = _admin_headers_and_id(db_engine, stepped_up=True)
    _retire_every_other_live_admin(db_engine, admin_id)
    request_id = _add_log_row(db_engine, kind="chat", result="ok", user_id=admin_id)

    response = client.post(
        f"/admin/requests/{request_id}/actions",
        headers=headers,
        json={"action": "suspend_user"},
    )
    assert response.status_code == 409, response.text
    assert "only remaining active admin" in response.json()["detail"]

    with Session(db_engine) as session:
        assert switch_store.is_user_suspended(session, admin_id) is False


def test_suspend_user_action_lock_timeout_is_a_retryable_503(db_engine: Engine) -> None:
    """DA-sec-last-admin-3: the shared last-admin guard's ``FOR UPDATE`` timing out is the
    DEC-035 503 + Retry-After here too (old code: a 500)."""
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url=BASE_URL, raise_server_exceptions=False)
    headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target = create_admin(
            session,
            f"reqpanel-busy-target-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        bystander = create_admin(
            session,
            f"reqpanel-busy-bystander-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        target_id, bystander_id = target.id, bystander.id
        session.commit()
    request_id = _add_log_row(db_engine, kind="chat", result="ok", user_id=target_id)
    with db_engine.connect() as holder:
        holder.begin()
        holder.execute(text("SELECT 1 FROM users WHERE id = :u FOR UPDATE"), {"u": bystander_id})
        busy = client.post(
            f"/admin/requests/{request_id}/actions",
            headers=headers,
            json={"action": "suspend_user"},
        )
        holder.rollback()
    assert busy.status_code == 503, busy.text
    assert busy.headers["Retry-After"] == str(ERASURE_RETRY_AFTER_SECONDS)
    with Session(db_engine) as session:
        assert switch_store.is_user_suspended(session, target_id) is False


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


def test_block_ip_action_409s_on_the_acting_admins_own_current_ip(db_engine: Engine) -> None:
    """Security review 2026-12-22 M2: block_ip had no exemption for the acting admin's own
    IP -- blocking it would lock the admin out of the admin panel, with no in-API recovery.
    Starlette's ``TestClient`` reports ``"testclient"`` as the connection address by
    default (same constant ``test_block_ip_enforce.py`` uses); this test builds the SAME
    ``ip_hmac`` the route computes for the acting admin's own current request, for a log row
    that therefore names "my own IP". Fails on the old code (no exemption existed at all)."""
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=True)
    own_ip_hmac = audit.ip_hmac(get_settings().lockout_hmac_secret, "testclient")
    request_id = _add_log_row(db_engine, kind="chat", result="ok", ip_hmac=own_ip_hmac)

    response = client.post(
        f"/admin/requests/{request_id}/actions", headers=headers, json={"action": "block_ip"}
    )
    assert response.status_code == 409, response.text
    assert "acting from" in response.json()["detail"]

    with Session(db_engine) as session:
        assert switch_store.is_engaged(session, f"accounts:block_ip:{own_ip_hmac}") is False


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
