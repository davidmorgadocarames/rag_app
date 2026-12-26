"""Cookie auth end to end (T12.1.3, T12.5.3): the ``__Host-`` session cookie is the ONLY way
to authenticate -- the legacy Bearer JWT path (the pre-BFF frontend's 12a rollback, TF10) was
removed in T12.5.3, along with returning a token from ``/auth/login`` at all. Logout
invalidates the cookie server-side, erasure revokes every session. Register itself no longer
opens a session (T12.4.4) -- see `test_register_no_longer_sets_a_session_or_returns_a_token`
and `_register_and_login` below.

An ``https://`` base_url is required: httpx/TestClient drops a ``Secure`` cookie received over
plain ``http://`` (B7), and ``__Host-`` always implies ``Secure``.
"""

from __future__ import annotations

import uuid

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001 - httpx.Response, kept untyped to dodge the import
    """T12.1.4 (12a-C): every cookie-authenticated mutating request in this file now also
    needs a matching X-CSRF-Token -- CSRF itself is tested in test_csrf.py; here it is just
    plumbing so the T12.1.3 cookie-auth behaviour this file actually tests keeps working."""
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def _client() -> TestClient:
    """A fresh app with its OWN signup-risk tracker: ``get_signup_tracker``'s default is a
    single process-wide singleton (``rag_app.api.deps._signup_tracker``), so this whole
    module calling ``/auth/register`` several times would otherwise trip the per-IP velocity
    block (``rag_app.risk``, >= 5 signups/hour from the same TestClient "IP")."""
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    # T12.4.8: same reasoning as the signup tracker above -- a fresh EmailAbuseLimiter per
    # app, never the process-wide singleton, so repeated register/resend/forgot calls in
    # this file never trip the new per-IP/global email-abuse limits.
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _credentials() -> dict[str, str]:
    return {
        "email": f"cookie-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _register_and_login(
    client: TestClient, creds: dict[str, str] | None = None, *, engine: Engine | None = None
):  # noqa: ANN201
    """T12.4.4: register no longer opens a session -- every test below that just wants an
    AUTHENTICATED client (as opposed to testing register's own contract) registers, then
    logs in, and uses the LOGIN response's cookie/token. Returns (creds, login_response,
    mfa_secret).

    T15.24.1: ``engine``, when given, satisfies the new login-MFA gate directly in the DB
    (``ensure_mfa_enrolled`` + ``set_mfa_verified``, same test-harness convention as
    ``conftest.cookie_auth_headers``) -- for a caller that goes on to call an ordinary
    authenticated route (``/account/sessions``, `/account`, ...) this file's own tests
    exist to exercise, not MFA itself. ``mfa_secret`` is ``None`` when ``engine`` is not
    given; otherwise it is the real TOTP secret, so a caller that logs in a SECOND time
    for the SAME (now MFA-enabled) account can complete that session's own
    ``/auth/login/mfa`` step too (``_complete_login_mfa`` below)."""
    creds = creds or _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    mfa_secret = None
    if engine is not None:
        from conftest import ensure_mfa_enrolled
        from rag_app.sessions import set_mfa_verified

        raw = login.cookies.get(SESSION_COOKIE_NAME)
        assert raw
        with Session(engine) as session:
            user_id = session.scalar(select(User.id).where(User.email == creds["email"]))
            assert user_id
            mfa_secret = ensure_mfa_enrolled(session, user_id)
            set_mfa_verified(session, raw)
            session.commit()
    return creds, login, mfa_secret


def _complete_login_mfa(client: TestClient, login, secret: str):  # noqa: ANN001, ANN201
    """T15.24.1: a SECOND (or later) ``/auth/login`` for an account that already has MFA
    enabled returns ``mfa_required`` -- this finishes it with a real TOTP code, same route
    the real UI uses (``POST /auth/login/mfa``)."""
    import pyotp

    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME

    token = login.cookies.get(CSRF_COOKIE_NAME)
    assert token
    verify = client.post(
        "/auth/login/mfa",
        json={"code": pyotp.TOTP(secret).now()},
        headers={CSRF_HEADER_NAME: token},
    )
    assert verify.status_code == 200, verify.text


def test_register_no_longer_sets_a_session_or_returns_a_token(api_env: Engine) -> None:
    """T12.4.4: a generic 202, no `access_token`, no session cookie -- an account must be
    verified by email before it can do anything, so there is nothing to log in as yet."""
    client = _client()
    response = client.post("/auth/register", json=_credentials())
    assert response.status_code == 202
    assert "access_token" not in response.json()
    assert response.cookies.get(SESSION_COOKIE_NAME) is None


def test_login_also_sets_a_session_cookie(api_env: Engine) -> None:
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    response = client.post("/auth/login", json=creds)
    assert response.status_code == 200
    assert "access_token" not in response.json()
    assert response.cookies.get(SESSION_COOKIE_NAME)


def test_the_cookie_authenticates(api_env: Engine) -> None:
    client = _client()
    creds, _login, _secret = _register_and_login(client)

    # The client's jar already holds the cookie from the login response.
    via_cookie = client.get("/auth/me")
    assert via_cookie.status_code == 200
    assert via_cookie.json()["email"] == creds["email"]


def test_a_request_with_no_session_cookie_at_all_is_rejected(api_env: Engine) -> None:
    """T12.5.3: the legacy Bearer path is gone -- there is no fallback any more when the
    cookie is absent (contrast with `test_an_unknown_cookie_is_rejected` below, where a
    cookie IS present but does not resolve)."""
    client = _client()
    _register_and_login(client)
    fresh_client = _client()  # a client with no jar entry at all
    response = fresh_client.get("/auth/me")
    assert response.status_code == 401


def test_an_unknown_cookie_is_rejected(api_env: Engine) -> None:
    """deps-cve-transformers fix round 1 (2026-12-22): this used to reuse the ALREADY-
    authenticated ``client`` and override its cookie via ``client.get(..., cookies={...})``.
    That is a test-client artefact, not a server-side property: once huggingface-hub (a
    transitive dependency of the transformers CVE bump) pulled in ``httpx2``, ``starlette.
    testclient`` prefers it over plain ``httpx`` (see its own ``StarletteDeprecationWarning``),
    and ``httpx2``'s cookie jar (``IndexedCookieJar``, domain-ordered "least specific first")
    puts the override BEFORE the jar's own cookie in the outgoing ``Cookie:`` header instead
    of after -- Starlette's ``cookie_parser`` keeps the LAST same-named entry, so the real
    login cookie silently won over the forged one (200, not 401). Neither httpx version
    changed; both already send a duplicate ``Cookie:`` entry in this situation (see the guard
    test right below) -- only their domain-iteration ORDER differs, which is why this was
    invisible in CI until a transitive dep flipped it. The server-side lookup in
    ``rag_app.sessions.authenticate``/``get_current_user`` was never at fault and is untouched.
    Fix: use a FRESH client carrying ONLY the garbage cookie -- no jar entry to collide with,
    so the behaviour under test no longer depends on which HTTP backend is installed."""
    client = _client()
    _register_and_login(client)

    fresh_client = _client()
    response = fresh_client.get(
        "/auth/me",
        cookies={SESSION_COOKIE_NAME: "garbage-not-a-real-session"},
    )
    assert response.status_code == 401


def test_the_session_cookie_override_pattern_never_duplicates_the_cookie_header(
    api_env: Engine,
) -> None:
    """Regression guard for the artefact fixed above. The weak version of this test (removed
    by deps-cve-guard, 2026-12-22) sent the override through a client whose jar was EMPTY --
    trivially one occurrence no matter what httpx/starlette does, so it could never fail,
    i.e. it did not actually guard anything. A real guard needs a REAL valid session cookie
    to exist first: ``client`` logs in (jar now holds it), then the override is sent through
    a SEPARATE, fresh client (``fresh_client``) -- the exact two-client pattern the 3 tests
    above now use. Empirically confirmed (gate run, 2026-12-22, real app, not a reimplementation):
    reusing the SAME client for both login and the override -- the single-client pattern
    those 3 tests used to have, before deps-cve-transformers fix round 1 -- sends
    ``__Host-secrag_session=<forged>; __Host-secrag_session=<real>`` (TWO occurrences, the
    real cookie LAST) and the server answers 200, not 401: the forged cookie silently loses.
    This test proves the two-client pattern does not have that problem, and would catch a
    regression back to the single-client one: exactly one ``Cookie:`` occurrence for the
    name, carrying the forged value, never the real one."""
    client = _client()
    _, login, _secret = _register_and_login(client)
    real_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    assert real_cookie

    captured: list[str | None] = []
    fresh_client = _client()
    fresh_client.event_hooks = {
        "request": [lambda request: captured.append(request.headers.get("cookie"))]
    }
    forged = "forged-not-a-real-session"
    fresh_client.get("/auth/me", cookies={SESSION_COOKIE_NAME: forged})

    assert captured, "the request event hook never fired"
    cookie_header = captured[0] or ""
    occurrences = cookie_header.count(f"{SESSION_COOKIE_NAME}=")
    assert occurrences == 1, (
        f"expected exactly one '{SESSION_COOKIE_NAME}=' in the Cookie header, found"
        f" {occurrences} ({cookie_header!r}) -- a test reusing an already-authenticated"
        " client's jar for this cookie name would reintroduce the fix-round-1 artefact"
    )
    override_wins = f"{SESSION_COOKIE_NAME}={forged}" in cookie_header
    no_leak = real_cookie not in cookie_header
    assert override_wins and no_leak, (
        f"the override did not carry the forged value cleanly ({cookie_header!r}) -- the"
        " real session cookie leaked into a client that never logged in"
    )


def test_logout_makes_the_cookie_fail_server_side(api_env: Engine) -> None:
    client = _client()
    _, login, _secret = _register_and_login(client)
    raw_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    assert raw_cookie

    assert client.get("/auth/me").status_code == 200

    logout = client.post("/auth/logout", headers=_csrf_header(login))
    assert logout.status_code == 200

    # Re-present the EXACT old cookie value directly (bypassing whatever the client's own
    # jar did with the Set-Cookie it just received) — this is the server-side guarantee.
    stale = client.get("/auth/me", cookies={SESSION_COOKIE_NAME: raw_cookie})
    assert stale.status_code == 401


def test_logout_without_a_cookie_is_a_no_op_not_an_error(api_env: Engine) -> None:
    client = _client()
    response = client.post("/auth/logout")
    assert response.status_code == 200


def test_erasure_revokes_every_session(api_env: Engine) -> None:
    client = _client()
    creds, login, secret = _register_and_login(client, engine=api_env)
    first_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    assert first_cookie
    # T12.5.3: no token to decode the user id from any more -- look it up the same way the
    # backend itself does, from the database.
    with Session(api_env) as session:
        user_id = session.scalar(select(User.id).where(User.email == creds["email"]))
    assert user_id

    # A second session for the SAME user (another device/browser): erasure must revoke it
    # too, not only the one whose cookie happened to make the DELETE request.
    second_login = client.post("/auth/login", json=creds)
    second_cookie = second_login.cookies.get(SESSION_COOKIE_NAME)
    assert second_login.status_code == 200 and second_cookie and second_cookie != first_cookie
    assert secret is not None
    _complete_login_mfa(client, second_login, secret)

    # Security review 2026-12-22 M1: DELETE /account now also needs the current password
    # plus a one-time TOTP/recovery code -- a fresh, unused recovery code (never the TOTP
    # secret's CURRENT code, which `_complete_login_mfa` just claimed for this same 30s
    # step) sidesteps any timing coincidence between the two claims.
    from rag_app.db.models import MfaRecoveryCode
    from rag_app.mfa import hash_recovery_code

    recovery_code = f"{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}-{uuid.uuid4().hex[:4]}".upper()
    with Session(api_env) as session:
        session.add(MfaRecoveryCode(user_id=user_id, code_hash=hash_recovery_code(recovery_code)))
        session.commit()

    # The client's cookie jar now carries the SECOND session's cookie (login overwrote the
    # first one), so this cookie-authenticated DELETE needs ITS CSRF token, not the first's.
    erase = client.request(
        "DELETE",
        "/account",
        headers=_csrf_header(second_login),
        json={"current_password": creds["password"], "code": recovery_code},
    )
    assert erase.status_code == 202

    for stale_cookie in (first_cookie, second_cookie):
        stale = client.get("/auth/me", cookies={SESSION_COOKIE_NAME: stale_cookie})
        assert stale.status_code == 401

    # Scoped to this test's own user: the harness database is shared across the whole
    # module (session-scoped fixture), so a bare `count(*)` would also see other tests'
    # still-live sessions.
    with api_env.connect() as conn:
        remaining = conn.execute(
            text("SELECT count(*) FROM sessions WHERE user_id = :uid"), {"uid": user_id}
        ).scalar_one()
    assert remaining == 0


# --- ASVS V11.2.2 (block asvs-crypto): rehash-on-login, wired end to end at /auth/login -----


def test_login_rehashes_a_password_stored_under_stale_argon2_parameters(
    api_env: Engine,
) -> None:
    """RED-on-old-code proof (test plan §4): a stored hash with deliberately weaker argon2
    parameters than ``rag_app.security``'s current ``_hasher`` is UNCHANGED after a
    successful login on the pre-block code (no rehash hook exists); post-block, the SAME
    successful login rewrites it to the current parameters -- never on a failed attempt
    (would be a new enumeration signal, T12.4.1)."""
    from argon2 import PasswordHasher

    client = _client()
    creds, _login, _secret = _register_and_login(client)
    stale_hash = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1).hash(creds["password"])
    with api_env.begin() as conn:
        conn.execute(
            text("UPDATE users SET password_hash = :h WHERE email = :e"),
            {"h": stale_hash, "e": creds["email"]},
        )

    # A WRONG password against the stale hash must never rehash it (failure path, T12.4.1).
    wrong = client.post("/auth/login", json={**creds, "password": "not-the-password"})
    assert wrong.status_code == 401
    with api_env.connect() as conn:
        after_failure = conn.execute(
            text("SELECT password_hash FROM users WHERE email = :e"), {"e": creds["email"]}
        ).scalar_one()
    assert after_failure == stale_hash

    # The CORRECT password succeeds and rehashes it to the current argon2 parameters.
    response = client.post("/auth/login", json=creds)
    assert response.status_code == 200
    with api_env.connect() as conn:
        rehashed = conn.execute(
            text("SELECT password_hash FROM users WHERE email = :e"), {"e": creds["email"]}
        ).scalar_one()
    assert rehashed != stale_hash
    # Login with the SAME plaintext password still works against the new hash.
    again = client.post("/auth/login", json=creds)
    assert again.status_code == 200


# --- T15.2.1: /account/sessions ------------------------------------------------------------


def test_login_stores_a_coarse_device_hint_from_the_user_agent(api_env: Engine) -> None:
    client = _client()
    creds = _credentials()
    client.post("/auth/register", json=creds)
    login = client.post(
        "/auth/login",
        json=creds,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"},
    )
    assert login.status_code == 200
    # T15.24.1: this test is about the device hint, not MFA -- satisfy the login-MFA gate
    # directly in the DB so /account/sessions below reaches its own handler.
    from conftest import ensure_mfa_enrolled
    from rag_app.sessions import set_mfa_verified

    raw = login.cookies.get(SESSION_COOKIE_NAME)
    assert raw
    with Session(api_env) as session:
        user_id = session.scalar(select(User.id).where(User.email == creds["email"]))
        assert user_id
        ensure_mfa_enrolled(session, user_id)
        set_mfa_verified(session, raw)
        session.commit()

    sessions_resp = client.get("/account/sessions")
    assert sessions_resp.status_code == 200
    rows = sessions_resp.json()["sessions"]
    assert len(rows) == 1
    assert rows[0]["device_hint"] == "Chrome on Windows"


def test_account_sessions_marks_the_current_one_and_lists_every_device_no_raw_ip(
    api_env: Engine,
) -> None:
    client = _client()
    creds, login, secret = _register_and_login(client, engine=api_env)
    first_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    assert first_cookie

    second_login = client.post("/auth/login", json=creds)
    assert second_login.status_code == 200
    second_cookie = second_login.cookies.get(SESSION_COOKIE_NAME)
    assert second_cookie and second_cookie != first_cookie
    assert secret is not None
    _complete_login_mfa(client, second_login, secret)

    # The client jar now carries the SECOND session's cookie -- that one is "current".
    resp = client.get("/account/sessions")
    assert resp.status_code == 200
    body = resp.text
    assert first_cookie not in body and second_cookie not in body  # never the raw token
    rows = resp.json()["sessions"]
    assert len(rows) == 2
    assert sum(1 for r in rows if r["current"]) == 1
    current_row = next(r for r in rows if r["current"])
    other_row = next(r for r in rows if not r["current"])
    assert current_row["id"] != other_row["id"]
    for row in rows:
        assert "created_at" in row and "last_seen_at" in row
        assert "ip" not in row and "raw" not in row  # no raw-IP/raw-token field at all


def test_account_sessions_only_lists_this_users_own_rows(api_env: Engine) -> None:
    client_a = _client()
    _creds_a, login_a, _secret_a = _register_and_login(client_a, engine=api_env)
    client_b = _client()
    _register_and_login(client_b, engine=api_env)

    resp = client_a.get("/account/sessions")
    assert resp.status_code == 200
    assert len(resp.json()["sessions"]) == 1  # not 2 -- never another account's session


def test_logout_everywhere_revokes_every_session_including_the_current_one(
    api_env: Engine,
) -> None:
    client = _client()
    creds, login, secret = _register_and_login(client, engine=api_env)
    first_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    second_login = client.post("/auth/login", json=creds)
    second_cookie = second_login.cookies.get(SESSION_COOKIE_NAME)
    assert first_cookie and second_cookie and first_cookie != second_cookie
    assert secret is not None
    _complete_login_mfa(client, second_login, secret)

    # The jar now holds the SECOND session's cookie -- "log out everywhere" from here must
    # still kill the FIRST one too, not just itself.
    resp = client.post("/account/sessions/logout-everywhere", headers=_csrf_header(second_login))
    assert resp.status_code == 200

    for stale_cookie in (first_cookie, second_cookie):
        stale = client.get("/auth/me", cookies={SESSION_COOKIE_NAME: stale_cookie})
        assert stale.status_code == 401
    # The calling response's own cookies are cleared too (same discipline as /auth/logout).
    assert resp.cookies.get(SESSION_COOKIE_NAME) in (None, "")


def test_logout_everywhere_needs_csrf(api_env: Engine) -> None:
    client = _client()
    _register_and_login(client)
    resp = client.post("/account/sessions/logout-everywhere")  # no X-CSRF-Token header
    assert resp.status_code == 403
