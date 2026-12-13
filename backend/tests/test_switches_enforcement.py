"""Real-world effect of three of the six emergency-switch categories (T15.14.1, block
15-switches-be) -- the ones wired into an actual request path at the time this block was
written (``rag_app.api.admin_switches``'s own module docstring lists which three, and why
Chat/General are not among them yet: their call sites live in files owned by the
concurrently-running block ``guardrail-fix-1``, never edited here)."""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app import emailer
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches import store

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    monkeypatch.setenv("SMTP_HOST", "")


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine) -> dict[str, str]:
    with Session(db_engine) as session:
        user = create_admin(
            session,
            f"switches-enf-admin-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        raw = create_session(session, user)
        set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def _set_switch(client: TestClient, headers: dict[str, str], switch_id: str, category: str) -> None:
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={"switch_id": switch_id, "category": category, "mode": "on"},
    )
    assert response.status_code == 200, response.text


# --- accounts: suspend_user -------------------------------------------------------------


def test_a_suspended_user_cannot_log_in_even_with_the_correct_password(
    db_engine: Engine,
) -> None:
    client = _client()
    creds = {
        "email": f"suspend-me-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text  # works before suspension

    from sqlalchemy import select

    from rag_app.db.models import User

    with Session(db_engine) as session:
        user_id = session.scalar(select(User.id).where(User.email == creds["email"]))

    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.accounts_suspend_user_id(user_id), "accounts")

    blocked = client.post("/auth/login", json=creds)
    assert blocked.status_code == 403
    assert "suspended" in blocked.text


def test_suspending_an_already_logged_in_user_blocks_their_existing_session(
    db_engine: Engine,
) -> None:
    """DA-15-switches-be-1 (BLOCKER): the test above only proves suspension is checked at
    login -- a session created BEFORE the suspend switch flips must also lose access on its
    very next request (sessions are DB-backed with hour-long timeouts, not short-lived JWTs,
    T15.2.5), and must regain it once unsuspended. Fails against `8adf3af` (no per-request
    check existed yet)."""
    client = _client()
    creds = {
        "email": f"suspend-live-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text

    from sqlalchemy import select

    from rag_app.db.models import User

    with Session(db_engine) as session:
        user_id = session.scalar(select(User.id).where(User.email == creds["email"]))

    # Same cookie jar as the login above -- the session already exists.
    still_works = client.get("/me/features")
    assert still_works.status_code == 200, still_works.text

    admin_headers = _admin_headers(db_engine)
    switch_id = store.accounts_suspend_user_id(user_id)
    _set_switch(client, admin_headers, switch_id, "accounts")

    blocked = client.get("/me/features")
    assert blocked.status_code == 403
    assert "suspended" in blocked.text

    clear = client.delete(f"/admin/switches/{switch_id}", headers=admin_headers)
    assert clear.status_code == 200, clear.text

    restored = client.get("/me/features")
    assert restored.status_code == 200, restored.text


# --- accounts: freeze_creation ------------------------------------------------------------


def test_account_creation_is_refused_while_frozen(db_engine: Engine) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.accounts_freeze_creation_id(), "accounts")

    response = client.post(
        "/admin/users",
        headers=admin_headers,
        json={"email": f"frozen-out-{uuid.uuid4().hex[:10]}@example.test"},
    )
    assert response.status_code == 403
    assert "frozen" in response.text


def test_invite_creation_is_also_refused_while_frozen(db_engine: Engine) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.accounts_freeze_creation_id(), "accounts")

    response = client.post("/admin/invites", headers=admin_headers, json={})
    assert response.status_code == 403
    assert "frozen" in response.text


# --- email: pause_sends --------------------------------------------------------------------


def test_email_pause_sends_switch_stops_smtp_from_being_called(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SMTP_HOST", "localhost")
    with Session(db_engine) as session:
        admin = create_admin(
            session,
            f"switches-email-admin-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin.id,
        )
        session.commit()

    with patch("smtplib.SMTP") as mock_smtp:
        sent = emailer._send("someone@example.test", "subject", "body", kind="test")
    assert sent is False
    mock_smtp.assert_not_called()

    # Fix round 1: this file's own `db_url` is session-scoped (one shared database for the
    # whole run, conftest.py's own docstring) -- clear the switch this test set so the
    # negative-control test right below it is not accidentally still paused.
    with Session(db_engine) as session:
        store.clear_switch(session, store.email_pause_sends_id())
        session.commit()


def test_without_the_switch_engaged_smtp_is_called_normally(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control: the pause check above is not simply always returning ``False``."""
    monkeypatch.setenv("SMTP_HOST", "localhost")
    with patch("smtplib.SMTP") as mock_smtp:
        emailer._send("someone@example.test", "subject", "body", kind="test")
    mock_smtp.assert_called_once()
