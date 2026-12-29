"""``rag_app.api.features.inactivity`` (T15.19.2, block inactive-accounts): the HTTP surface
on top of ``rag_app.accounts.inactivity`` (unit-tested directly in
``test_inactive_accounts.py``). Same test-harness conventions as
``backend/tests/test_switches_api.py`` (a session's ``mfa_verified_at`` is set directly, no
TOTP round trip)."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.accounts.inactivity import (
    AUTO_DEACTIVATED_REASON_PREFIX,
    DEACTIVATION_KIND_INACTIVITY,
)
from rag_app.admin import create_admin, create_verified_user
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches.store import accounts_suspend_user_id, is_user_suspended, set_switch

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


@pytest.fixture(autouse=True)
def _fixed_thresholds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INACTIVE_USER_WARN_DAYS", "90")
    monkeypatch.setenv("INACTIVE_USER_DEACTIVATE_DAYS", "120")
    monkeypatch.setenv("INACTIVE_USER_ERASE_DAYS", "180")
    monkeypatch.setenv("INACTIVE_ADMIN_WARN_DAYS", "30")
    monkeypatch.setenv("INACTIVE_ADMIN_DEACTIVATE_DAYS", "45")


@pytest.fixture(autouse=True)
def _clean_after_every_test(db_engine: Engine) -> Iterator[None]:
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM switches"))
        conn.execute(text("DELETE FROM admin_actions"))
        conn.execute(text("DELETE FROM deletion_requests"))
        conn.execute(text("DELETE FROM users"))


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _set_reference(engine: Engine, user_id: uuid.UUID, *, days_ago: int) -> None:
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE users SET last_login_at = :t WHERE id = :id"),
            {"t": dt.datetime.now(dt.UTC) - dt.timedelta(days=days_ago), "id": user_id},
        )


def _user_headers(db_engine: Engine, *, days_ago: int) -> dict[str, str]:
    """T15.24.1: the login-MFA gate now refuses every route for an unenrolled account, so
    this helper's session needs an enabled ``UserMfa`` row + its own login-time proof too,
    same as ``conftest.cookie_auth_headers``'s default."""
    from conftest import ensure_mfa_enrolled

    email = f"inactive-user-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_verified_user(session, email, "correct horse battery staple 9", role="user")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        set_mfa_verified(session, raw)
        session.commit()
        user_id = user.id
    _set_reference(db_engine, user_id, days_ago=days_ago)
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def _admin_headers(db_engine: Engine, *, stepped_up: bool) -> dict[str, str]:
    """T15.24.1: ``ensure_mfa_enrolled`` is unconditional; ``stepped_up=False`` decays
    ``mfa_verified_at`` into the past rather than never setting it, so the login-MFA gate
    still passes and only the admin step-up check is exercised."""
    from conftest import ensure_mfa_enrolled

    email = f"inactive-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, email, "correct horse battery staple 9")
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


def test_account_inactivity_notice_is_null_when_not_in_warn_window(db_engine: Engine) -> None:
    client = _client()
    headers = _user_headers(db_engine, days_ago=1)
    response = client.get("/account/inactivity-notice", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["notice"] is None


def test_account_inactivity_notice_is_set_in_warn_window(db_engine: Engine) -> None:
    client = _client()
    headers = _user_headers(db_engine, days_ago=95)
    response = client.get("/account/inactivity-notice", headers=headers)
    assert response.status_code == 200, response.text
    notice = response.json()["notice"]
    assert notice is not None
    assert "inactive" in notice.lower()


def test_admin_inactive_accounts_requires_mfa_step_up(db_engine: Engine) -> None:
    client = _client()
    headers = _admin_headers(db_engine, stepped_up=False)
    response = client.get("/admin/inactive/accounts", headers=headers)
    assert response.status_code == 403


def test_admin_inactive_accounts_lists_warned_account(db_engine: Engine) -> None:
    client = _client()
    _user_headers(db_engine, days_ago=95)  # only used to create the warned account
    admin_headers = _admin_headers(db_engine, stepped_up=True)
    response = client.get("/admin/inactive/accounts", headers=admin_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert any(a["status"] == "warn" for a in body["accounts"])


def test_admin_reactivate_requires_csrf(db_engine: Engine) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine, stepped_up=True)
    no_csrf = {"Cookie": admin_headers["Cookie"]}
    response = client.post(f"/admin/inactive/accounts/{uuid.uuid4()}/reactivate", headers=no_csrf)
    assert response.status_code == 403


def test_admin_reactivate_404s_when_not_suspended(db_engine: Engine) -> None:
    client = _client()
    _user_headers(db_engine, days_ago=1)
    admin_headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target = session.scalar(select(User).where(User.email.like("inactive-user-%")))
        target_id = target.id
    response = client.post(
        f"/admin/inactive/accounts/{target_id}/reactivate", headers=admin_headers
    )
    assert response.status_code == 404


def test_admin_reactivate_clears_the_suspend_switch(db_engine: Engine) -> None:
    client = _client()
    _user_headers(db_engine, days_ago=125)
    admin_headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target = session.scalar(select(User).where(User.email.like("inactive-user-%")))
        target_id = target.id
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(target_id),
            category="accounts",
            mode="on",
            admin_user_id=None,
            reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} inactive for 125 day(s)",
            deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
        )
        session.commit()
    response = client.post(
        f"/admin/inactive/accounts/{target_id}/reactivate", headers=admin_headers
    )
    assert response.status_code == 200, response.text


def test_admin_reactivate_409s_on_a_human_admin_suspension(db_engine: Engine) -> None:
    """Security review 2026-12-22 L4: reactivating from the inactive-accounts panel must
    never silently lift an incident-response suspension (``admin_user_id`` set, not the
    automatic cycle's own ``None``). Fails on the old code (200, switch cleared)."""
    client = _client()
    _user_headers(db_engine, days_ago=125)
    admin_headers = _admin_headers(db_engine, stepped_up=True)
    with Session(db_engine) as session:
        target = session.scalar(select(User).where(User.email.like("inactive-user-%")))
        target_id = target.id
        acting_admin = create_admin(
            session,
            f"reactivate-acting-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        set_switch(
            session,
            switch_id=accounts_suspend_user_id(target_id),
            category="accounts",
            mode="on",
            admin_user_id=acting_admin.id,
            reason="incident response",
        )
        session.commit()
    response = client.post(
        f"/admin/inactive/accounts/{target_id}/reactivate", headers=admin_headers
    )
    assert response.status_code == 409, response.text
    with Session(db_engine) as session:
        assert is_user_suspended(session, target_id) is True
