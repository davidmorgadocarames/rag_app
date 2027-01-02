"""CSRF protection end to end (T12.1.4, P12-D2, DEC-010 = A): a cookie-authenticated
state-changing request without a valid proof (missing / wrong / another session's token /
bad ``Origin``) is rejected with 403; with a valid one it succeeds; a request with no session
cookie at all (nothing to protect) is exempt. Login/register are protected by the lighter
``Origin`` check instead (no session exists yet). T12.5.3 removed the legacy Bearer-only
rollback path this exemption used to also cover (12a, TF10).

An ``https://`` base_url is required: httpx/TestClient drops a ``Secure`` cookie received
over plain ``http://`` (B7 of 12a-B), and the CSRF cookie, like the session cookie, is
``__Host-`` (always implies ``Secure``).
"""

from __future__ import annotations

import uuid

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
FRONTEND_ORIGIN = "http://localhost:3000"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("FRONTEND_ORIGIN", FRONTEND_ORIGIN)
    return db_engine


def _client() -> TestClient:
    """A fresh app with its OWN signup-risk tracker (see test_auth_cookies.py for why)."""
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _credentials() -> dict[str, str]:
    return {
        "email": f"csrf-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _register(client: TestClient) -> str:
    """T12.4.4: register no longer opens a session -- registers a fresh user on ``client``
    THEN logs in, and returns the LOGIN response's CSRF cookie value (every caller below just
    wants an authenticated session, not to test register's own contract)."""
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    csrf = login.cookies.get(CSRF_COOKIE_NAME)
    assert csrf
    return csrf


def test_logout_without_any_csrf_header_is_rejected(api_env: Engine) -> None:
    client = _client()
    _register(client)
    response = client.post("/auth/logout")
    assert response.status_code == 403


def test_logout_with_the_wrong_csrf_token_is_rejected(api_env: Engine) -> None:
    client = _client()
    _register(client)
    response = client.post("/auth/logout", headers={CSRF_HEADER_NAME: "not-the-real-token"})
    assert response.status_code == 403


def test_logout_with_another_sessions_csrf_token_is_rejected(api_env: Engine) -> None:
    client = _client()
    _register(client)
    other_client = _client()
    other_csrf = _register(other_client)

    # other_csrf is a validly-SIGNED token, just for a different session -- proves the check
    # is bound to THIS session's id, not merely "is this hex string well-formed".
    response = client.post("/auth/logout", headers={CSRF_HEADER_NAME: other_csrf})
    assert response.status_code == 403


def test_logout_with_a_bad_origin_is_rejected_even_with_a_valid_csrf_token(
    api_env: Engine,
) -> None:
    client = _client()
    csrf = _register(client)
    response = client.post(
        "/auth/logout",
        headers={CSRF_HEADER_NAME: csrf, "Origin": "https://evil.example"},
    )
    assert response.status_code == 403


def test_logout_with_a_valid_csrf_token_succeeds(api_env: Engine) -> None:
    client = _client()
    csrf = _register(client)
    response = client.post("/auth/logout", headers={CSRF_HEADER_NAME: csrf})
    assert response.status_code == 200


def test_logout_with_a_valid_csrf_token_and_correct_origin_succeeds(api_env: Engine) -> None:
    client = _client()
    csrf = _register(client)
    response = client.post(
        "/auth/logout",
        headers={CSRF_HEADER_NAME: csrf, "Origin": FRONTEND_ORIGIN},
    )
    assert response.status_code == 200


def test_a_request_with_no_session_cookie_at_all_fails_auth_before_csrf_is_even_checked(
    api_env: Engine,
) -> None:
    """T12.5.3: the legacy Bearer-only rollback path (12a, TF10) this used to prove CSRF-
    exempt is gone -- a request with no session cookie at all now fails authentication
    itself (401, from ``get_current_user``) well before ``require_csrf`` ever runs."""
    fresh_client = _client()  # no cookie jar entry at all
    # httpx 0.28's `.delete()` convenience method dropped its `json` parameter (spec
    # ambiguity); `.request("DELETE", ...)` is the one way left to send a DELETE body.
    response = fresh_client.request(
        "DELETE", "/account", json={"current_password": "x", "code": "123456"}
    )
    assert response.status_code == 401


def test_delete_account_without_a_csrf_header_is_rejected_when_a_session_cookie_is_present(
    api_env: Engine,
) -> None:
    """Security review 2026-12-22 M1: a body is now required for DELETE /account -- sending
    a well-formed (if bogus) one proves the route-level CSRF dependency is still checked
    BEFORE the body is ever parsed/validated (403 with its own detail, never a 422)."""
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    client.post("/auth/login", json=creds)
    # The client's cookie jar carries the session cookie from the login response, so this
    # request is cookie-authenticated -- but no X-CSRF-Token header is attached.
    response = client.request(
        "DELETE", "/account", json={"current_password": "wrong password", "code": "000000"}
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "missing or invalid CSRF token"


def test_resend_verification_needs_no_csrf_token(api_env: Engine) -> None:
    """T12.4.4: resend is reached by email now, not by an authenticated session (a freshly
    registered, unverified account has no session to protect any more) -- it uses the same
    lighter ``require_origin`` check as register/login, not ``require_csrf``."""
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    ok = client.post("/auth/resend-verification", json={"email": creds["email"]})
    assert ok.status_code == 200


def test_register_rejects_a_wrong_origin(api_env: Engine) -> None:
    client = _client()
    response = client.post(
        "/auth/register", json=_credentials(), headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403


def test_register_allows_the_correct_origin_or_no_origin_at_all(api_env: Engine) -> None:
    client = _client()
    response = client.post(
        "/auth/register", json=_credentials(), headers={"Origin": FRONTEND_ORIGIN}
    )
    assert response.status_code == 202
    no_origin = client.post("/auth/register", json=_credentials())
    assert no_origin.status_code == 202


def test_login_rejects_a_wrong_origin(api_env: Engine) -> None:
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    response = client.post("/auth/login", json=creds, headers={"Origin": "https://evil.example"})
    assert response.status_code == 403


def test_the_csrf_cookie_is_host_prefixed_secure_and_readable_by_script(
    api_env: Engine,
) -> None:
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    response = client.post("/auth/login", json=creds)
    set_cookie = response.headers.get("set-cookie", "")
    assert CSRF_COOKIE_NAME.startswith("__Host-")
    assert response.cookies.get(CSRF_COOKIE_NAME)
    for attribute in ("Secure", "SameSite=lax", "Path=/"):
        assert attribute.lower() in set_cookie.lower(), set_cookie
    # NOT HttpOnly: must be readable from page script to be echoed in the header. httpx/
    # TestClient does not surface per-cookie HttpOnly directly, so check the raw header text
    # for the CSRF cookie's own Set-Cookie line specifically.
    csrf_lines = [
        line
        for line in response.headers.get_list("set-cookie")
        if line.startswith(CSRF_COOKIE_NAME)
    ]
    assert csrf_lines and "httponly" not in csrf_lines[0].lower()


def test_login_also_rotates_the_csrf_cookie(api_env: Engine) -> None:
    """T12.4.4: register no longer sets a CSRF cookie at all -- the rotation this test
    proves is across TWO LOGINS (two sessions for the same account) instead of register ->
    login."""
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    first = client.post("/auth/login", json=creds)
    first_csrf = first.cookies.get(CSRF_COOKIE_NAME)
    second = client.post("/auth/login", json=creds)
    second_csrf = second.cookies.get(CSRF_COOKIE_NAME)
    assert second_csrf and second_csrf != first_csrf
    # The new session's token works; the old one (now a stale session id) does not.
    assert client.post("/auth/logout", headers={CSRF_HEADER_NAME: second_csrf}).status_code == 200
    assert client.cookies.get(SESSION_COOKIE_NAME) is None
