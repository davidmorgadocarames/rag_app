"""``rag_app.api.features.inactivity`` (T15.19.2, block inactive-accounts): the HTTP surface
on top of ``rag_app.accounts.inactivity`` (unit-tested directly in
``test_inactive_accounts.py``). Same test-harness conventions as
``backend/tests/test_switches_api.py`` (a session's ``mfa_verified_at`` is set directly, no
TOTP round trip)."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Iterator

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.admin import create_admin, create_verified_user
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.security import hash_token
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, rotate, set_mfa_verified
from rag_app.switches.store import accounts_suspend_user_id, set_switch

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


def _user_headers_with_prior_login(
    db_engine: Engine, *, prior_days_ago: int | None
) -> dict[str, str]:
    """Same shape as ``_user_headers`` above, but sets the NEW session's own
    ``prior_login_at`` directly -- the fixed notice endpoint
    reads THIS column, never ``users.last_login_at`` (which ``create_session`` has already
    stamped with "now" by the time any route runs). ``prior_days_ago=None`` leaves it
    ``NULL`` (first-ever login, ``account_inactivity_notice`` falls back to the account's
    own ``created_at``).

    The login-MFA gate now refuses every route for an unenrolled account or an unverified
    session, same as ``_user_headers`` above -- this helper's session needs both too."""
    from conftest import ensure_mfa_enrolled

    email = f"inactive-user-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_verified_user(session, email, "correct horse battery staple 9", role="user")
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
        set_mfa_verified(session, raw)
        session.commit()
    if prior_days_ago is not None:
        with db_engine.begin() as conn:
            conn.execute(
                text("UPDATE sessions SET prior_login_at = :t WHERE id = :id"),
                {
                    "t": dt.datetime.now(dt.UTC) - dt.timedelta(days=prior_days_ago),
                    "id": hash_token(raw),
                },
            )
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
    headers = _user_headers_with_prior_login(db_engine, prior_days_ago=1)
    response = client.get("/account/inactivity-notice", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["notice"] is None


def test_account_inactivity_notice_is_null_for_a_brand_new_account(db_engine: Engine) -> None:
    """``prior_login_at`` is ``NULL`` on an account's very first-ever session -- the notice
    falls back to ``created_at`` (just created, so never "warn")."""
    client = _client()
    headers = _user_headers_with_prior_login(db_engine, prior_days_ago=None)
    response = client.get("/account/inactivity-notice", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["notice"] is None


def test_notice_still_shows_after_an_mfa_step_up_rotates_the_session(db_engine: Engine) -> None:
    """``rotate()`` (the MFA step-up path,
    ``rag_app.api.admin.mfa_step_up``) must carry the old session's own ``prior_login_at``
    to the new one, the same way it already keeps ``device_hint`` -- otherwise every
    step-up throws away the inactivity reference point and the notice disappears right
    when an admin needs it most."""
    client = _client()
    headers = _user_headers_with_prior_login(db_engine, prior_days_ago=95)
    raw = headers["Cookie"].split(f"{SESSION_COOKIE_NAME}=", 1)[1].split(";", 1)[0]
    with Session(db_engine) as session:
        new_raw = rotate(session, raw)
        assert new_raw is not None
        # Same call sequence as the real route (rag_app.api.admin.mfa_step_up): rotate()
        # never sets mfa_verified_at on the new session itself, so the route always marks it
        # right after -- otherwise the brand-new session would fail the login-MFA gate.
        set_mfa_verified(session, new_raw)
        session.commit()
    assert new_raw is not None
    csrf = csrf_token(get_settings().csrf_secret, new_raw)
    new_headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={new_raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    response = client.get("/account/inactivity-notice", headers=new_headers)
    assert response.status_code == 200, response.text
    notice = response.json()["notice"]
    assert notice is not None
    assert "inactive" in notice.lower()


def test_account_inactivity_notice_is_set_in_warn_window(db_engine: Engine) -> None:
    client = _client()
    headers = _user_headers_with_prior_login(db_engine, prior_days_ago=95)
    response = client.get("/account/inactivity-notice", headers=headers)
    assert response.status_code == 200, response.text
    notice = response.json()["notice"]
    assert notice is not None
    assert "inactive" in notice.lower()


def test_login_after_long_inactivity_shows_the_notice_on_its_first_call(
    db_engine: Engine,
) -> None:
    """Regression test, exercised through the REAL ``/auth/login`` route (not
    ``create_session`` called directly, unlike the helpers above) -- reproduces the bug
    exactly as a browser would trigger it: logging in stamps
    ``users.last_login_at`` with "now" (``rag_app.sessions.create_session``) BEFORE this
    test's own call to ``GET /account/inactivity-notice``; the notice must still reflect
    the inactivity that existed immediately BEFORE this login, not the just-stamped value,
    or it would never show "on next login" at all (the bug).

    The login-MFA gate now refuses every route, including this one, until the account has
    MFA enrolled and the session has completed its own login-time proof -- so the browser-
    like flow here also completes the real ``/auth/login/mfa`` step, same as
    ``security/test_mfa_login.py::test_login_mfa_with_a_valid_totp_code_completes_the_login``.
    """
    from conftest import ensure_mfa_enrolled

    client = _client()
    email = f"inactive-real-login-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple 9"
    with Session(db_engine) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
        secret = ensure_mfa_enrolled(session, user_id)
        session.commit()
    _set_reference(db_engine, user_id, days_ago=95)  # the account's last login was 95 days ago
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    assert login.json()["mfa_required"] is True
    csrf = {CSRF_HEADER_NAME: login.cookies.get(CSRF_COOKIE_NAME)}
    verify = client.post("/auth/login/mfa", json={"code": pyotp.TOTP(secret).now()}, headers=csrf)
    assert verify.status_code == 200, verify.text
    # TestClient's own cookie jar already holds the session the verify response just completed.
    response = client.get("/account/inactivity-notice")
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
        )
        session.commit()
    response = client.post(
        f"/admin/inactive/accounts/{target_id}/reactivate", headers=admin_headers
    )
    assert response.status_code == 200, response.text
