"""Session + CSRF cookie attributes, read off the wire (T12.1.3, T15.11.4).

``test_auth_cookies.py`` proves the session cookie AUTHENTICATES; ``test_csrf.py`` already
reads the CSRF cookie's own raw ``Set-Cookie`` line to prove it is ``Secure``/``SameSite``/
``Path=/`` and NOT ``HttpOnly``
(``test_the_csrf_cookie_is_host_prefixed_secure_and_readable_by_script``).
Neither file reads the SESSION cookie's own raw header -- httpx/TestClient's cookie jar
(``response.cookies.get(...)``) exposes only name/value, never ``HttpOnly``/``Secure``/
``SameSite`` -- so nothing today would notice a refactor of
``rag_app.api.auth.set_session_cookie`` that silently dropped ``httponly=True`` (making the
session token readable by page script/XSS) while every existing cookie-auth test kept
passing unchanged. This file reads the literal header text for both the SET (login) and the
CLEAR (logout) cases.

An ``https://`` base_url is required: httpx/TestClient drops a ``Secure`` cookie received
over plain ``http://`` (B7 of 12a-B), and ``__Host-`` always implies ``Secure``.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def _client() -> TestClient:
    """A fresh app with its OWN signup-risk tracker and email-abuse limiter (same reasoning
    as test_auth_cookies.py/test_csrf.py: the default is a process-wide singleton that would
    otherwise trip across repeated register calls in this module)."""
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _credentials() -> dict[str, str]:
    return {
        "email": f"cookieflags-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _csrf_header(response: Any) -> dict[str, str]:
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _set_cookie_lines(response: Any, name: str) -> list[str]:
    """The raw ``Set-Cookie`` header line(s) for exactly ``name`` -- httpx's
    ``response.cookies`` strips every attribute, so attributes can only be read from here."""
    return [line for line in response.headers.get_list("set-cookie") if line.startswith(name)]


def _register_and_login(client: TestClient) -> Any:
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return login


def test_login_sets_the_session_cookie_host_prefixed_httponly_secure_samesite_lax(
    api_env: Engine,
) -> None:
    client = _client()
    login = _register_and_login(client)
    assert SESSION_COOKIE_NAME.startswith("__Host-")
    lines = _set_cookie_lines(login, SESSION_COOKIE_NAME)
    assert len(lines) == 1, lines
    line = lines[0].lower()
    for attribute in ("httponly", "secure", "samesite=lax", "path=/"):
        assert attribute in line, lines[0]
    # The __Host- prefix's own guarantee requires no Domain attribute at all.
    assert "domain=" not in line, lines[0]


def test_the_session_cookie_is_httponly_and_the_csrf_cookie_is_not(api_env: Engine) -> None:
    """Negative control: proves the HttpOnly assertion above is not accidentally true of
    every cookie this app happens to send -- the CSRF cookie must stay readable by page
    script (it is echoed in a request header by client-side JS), so this is the one
    attribute the two cookies must DIFFER on."""
    client = _client()
    login = _register_and_login(client)
    session_line = _set_cookie_lines(login, SESSION_COOKIE_NAME)[0].lower()
    csrf_line = _set_cookie_lines(login, CSRF_COOKIE_NAME)[0].lower()
    assert "httponly" in session_line
    assert "httponly" not in csrf_line


def test_logout_clears_the_session_cookie_with_the_same_security_attributes(
    api_env: Engine,
) -> None:
    """A future refactor that clears the cookie "by hand" (e.g. ``set_cookie(..., "")``
    instead of ``delete_cookie`` with the same flags as ``set_session_cookie``) would still
    pass every behavioural logout test (the cookie value is already gone server-side) while
    quietly sending an insecure clearing cookie -- this reads the CLEAR response's own
    header, not just the login one."""
    client = _client()
    login = _register_and_login(client)
    logout = client.post("/auth/logout", headers=_csrf_header(login))
    assert logout.status_code == 200
    lines = _set_cookie_lines(logout, SESSION_COOKIE_NAME)
    assert len(lines) == 1, lines
    line = lines[0].lower()
    for attribute in ("httponly", "secure", "samesite=lax", "path=/", "max-age=0"):
        assert attribute in line, lines[0]
