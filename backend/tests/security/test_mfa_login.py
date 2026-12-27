"""MFA required at login for EVERY account (T15.24.1, ASVS V6.3.3, DEC-156 Q1) + fresh
re-authentication before MFA enrol/confirm (T15.24.2, ASVS V7.5.1, DEC-156).

Before this block: ``login()`` never checked MFA at all -- a correct password alone issued a
fully-usable session, whatever the account's own ``UserMfa`` state. The tests below prove the
new behaviour for every account-creation path this codebase has TODAY (ordinary user, admin,
invite-redeemed user)."""

from __future__ import annotations

import datetime as dt
import uuid

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app.admin import create_admin, create_verified_user
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import Department
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.mfa import MFA_LOCKOUT_THRESHOLD, generate_recovery_codes, hash_recovery_code
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    return db_engine


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _enable_mfa_directly(db_engine: Engine, user_id: uuid.UUID) -> tuple[str, list[str]]:
    """Test-only: enrols+enables MFA for ``user_id`` with a KNOWN secret, bypassing the
    enrol/confirm HTTP round trip (that round trip is already covered end to end by
    ``test_mfa.py``) -- returns ``(secret, recovery_codes)``."""
    import rag_app.mfa as mfa_service
    from rag_app.crypto import wrap_key
    from rag_app.db.models import MfaRecoveryCode, UserMfa

    secret = mfa_service.generate_totp_secret()
    codes = generate_recovery_codes()
    with Session(db_engine) as session:
        session.add(
            UserMfa(
                user_id=user_id,
                secret_encrypted=wrap_key(secret.encode()),
                enabled=True,
                confirmed_at=dt.datetime.now(dt.UTC),
            )
        )
        for code in codes:
            session.add(MfaRecoveryCode(user_id=user_id, code_hash=hash_recovery_code(code)))
        session.commit()
    return secret, codes


# --- T15.24.1: a correct password alone no longer finishes a login --------------------------


def test_login_with_correct_password_and_mfa_enabled_does_not_grant_a_full_session(
    api_env: Engine,
) -> None:
    """RED on the pre-block code: ``login()`` returned "Logged in." and GET /account/sessions
    succeeded immediately on the password alone. GREEN: the response signals ``mfa_required``
    and the SAME cookie is refused on an ordinary authenticated route until the code step
    completes."""
    client = _client()
    email = f"mfalogin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
    _enable_mfa_directly(api_env, user_id)

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    body = login.json()
    assert body["mfa_required"] is True
    assert body["mfa_enrollment_required"] is False
    assert body["detail"] != "Logged in."

    # The pre-MFA cookie must never reach an ordinary authenticated route.
    blocked = client.get("/account/sessions")
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "MFA verification required"


def test_a_stolen_pre_mfa_cookie_is_refused_on_every_route_outside_the_allowlist(
    api_env: Engine,
) -> None:
    """Direct proof of the edge case the brief calls out explicitly: a correct password but
    no completed MFA step must never set a fully-privileged session cookie usable by other
    API routes -- even presented by a totally different client (simulating theft)."""
    client = _client()
    email = f"mfalogin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
    _enable_mfa_directly(api_env, user_id)
    login = client.post("/auth/login", json={"email": email, "password": password})
    raw_cookie = login.cookies.get(SESSION_COOKIE_NAME)
    assert raw_cookie

    thief_client = _client()
    response = thief_client.get("/account/sessions", cookies={SESSION_COOKIE_NAME: raw_cookie})
    assert response.status_code == 403
    assert response.json()["detail"] == "MFA verification required"


def test_login_mfa_with_a_valid_totp_code_completes_the_login(api_env: Engine) -> None:
    client = _client()
    email = f"mfalogin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
    secret, _codes = _enable_mfa_directly(api_env, user_id)

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.json()["mfa_required"] is True
    csrf = _csrf_header(login)

    verify = client.post("/auth/login/mfa", json={"code": pyotp.TOTP(secret).now()}, headers=csrf)
    assert verify.status_code == 200, verify.text
    assert verify.json()["detail"] == "Logged in."

    # The SAME session is now fully usable.
    assert client.get("/account/sessions").status_code == 200
    assert client.get("/auth/me").status_code == 200


def test_login_mfa_with_a_valid_recovery_code_completes_the_login(api_env: Engine) -> None:
    client = _client()
    email = f"mfalogin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
    _secret, codes = _enable_mfa_directly(api_env, user_id)

    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)

    verify = client.post("/auth/login/mfa", json={"code": codes[0]}, headers=csrf)
    assert verify.status_code == 200, verify.text
    assert client.get("/account/sessions").status_code == 200

    # Single-use: the SAME recovery code cannot complete a second login.
    other_login = client.post("/auth/login", json={"email": email, "password": password})
    other_csrf = _csrf_header(other_login)
    replay = client.post("/auth/login/mfa", json={"code": codes[0]}, headers=other_csrf)
    assert replay.status_code == 403


def test_login_mfa_with_an_invalid_code_is_refused_and_locks_out(api_env: Engine) -> None:
    """Reuses the SAME per-account MFA lockout as /account/mfa/step-up (T15.11.1) -- no
    second, parallel budget."""
    client = _client()
    email = f"mfalogin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        user = create_verified_user(session, email, password, role="user")
        user_id = user.id
    _enable_mfa_directly(api_env, user_id)

    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)

    for _ in range(MFA_LOCKOUT_THRESHOLD + 1):
        attempt = client.post("/auth/login/mfa", json={"code": "000000"}, headers=csrf)
        assert attempt.status_code in (403, 429)

    locked = client.post("/auth/login/mfa", json={"code": "000000"}, headers=csrf)
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers


# --- T15.24.1: forced enrolment for EVERY account type that exists today --------------------


def test_forced_enrolment_for_a_fresh_ordinary_user(api_env: Engine) -> None:
    client = _client()
    email = f"forced-user-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_verified_user(session, email, password, role="user")

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    assert login.json()["mfa_enrollment_required"] is True

    # No password-only route ever reaches an ordinary authenticated route.
    blocked = client.get("/account/sessions")
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "MFA enrolment required"

    # But the enrolment/confirm routes themselves stay reachable.
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    assert enroll.status_code == 200, enroll.text


def test_forced_enrolment_for_a_fresh_admin_account(api_env: Engine) -> None:
    """Admin accounts get NO exemption either (DEC-156 Q1, "everyone")."""
    client = _client()
    email = f"forced-admin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_admin(session, email, password)

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    assert login.json()["mfa_enrollment_required"] is True

    blocked = client.get("/admin/ping")
    assert blocked.status_code == 403
    assert blocked.json()["detail"] == "MFA enrolment required"


def test_forced_enrolment_for_an_invite_redeemed_account(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The invite-redemption signup path creates a plain user row -- no MFA shortcut just
    because the account arrived through an invite link."""
    from rag_app.invites import create_invite

    monkeypatch.setenv("AUTH_MODE", "invite")
    client = _client()
    with Session(api_env) as session:
        admin_id = create_admin(
            session, f"inv-admin-{uuid.uuid4().hex[:10]}@example.test", _password()
        ).id
        dept = session.scalar(select(Department).where(Department.code == "engineering"))
        assert dept is not None, "seed department 'engineering' missing"
        _, raw_token, _ = create_invite(session, admin_id, department_id=dept.id)

    email = f"invited-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    register = client.post(
        "/auth/register", json={"email": email, "password": password, "invite": raw_token}
    )
    assert register.status_code == 202, register.text

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    assert login.json()["mfa_enrollment_required"] is True


# --- T15.24.2: fresh re-authentication before MFA enrol/confirm (require_fresh_reauth) ------


def test_first_enrolment_without_the_current_password_is_refused(api_env: Engine) -> None:
    """RED on the pre-block code: first-time enrolment needed only a live session -- no
    password check at all. GREEN: a missing ``current_password`` is refused."""
    client = _client()
    email = f"reauth-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_verified_user(session, email, password, role="user")
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)

    missing = client.post("/account/mfa/enroll", json={}, headers=csrf)
    assert missing.status_code == 422  # StrictModel: current_password is required

    wrong = client.post(
        "/account/mfa/enroll", json={"current_password": "not-the-real-password"}, headers=csrf
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == "re-authentication required"

    right = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    assert right.status_code == 200, right.text


def test_confirm_without_the_current_password_is_refused(api_env: Engine) -> None:
    client = _client()
    email = f"reauth-confirm-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_verified_user(session, email, password, role="user")
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]

    wrong = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": "wrong"},
        headers=csrf,
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == "re-authentication required"


def test_confirming_first_enrolment_satisfies_the_login_mfa_gate_too(api_env: Engine) -> None:
    """A forced-first-enrolment account that just confirmed its own brand-new secret has
    already proven possession of the second factor for this login -- no SECOND code entry
    through /auth/login/mfa is needed afterwards."""
    client = _client()
    email = f"confirm-login-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_verified_user(session, email, password, role="user")
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=csrf,
    )
    assert confirm.status_code == 200, confirm.text

    # Fully usable immediately -- no 403 from either MFA gate.
    assert client.get("/account/sessions").status_code == 200


def test_a_pre_mfa_admin_cookie_is_refused_on_every_declared_route_outside_the_allowlist(
    api_env: Engine,
) -> None:
    """Walker form of the stolen-cookie test above: every permission-declared route mounted
    on the app (no path parameter needed) refuses a password-only ADMIN session with the
    login gate's own 403 -- including routes added after this gate by other blocks (21-B's
    ``/admin/departments`` and ``/admin/users``; their path-parameter routes are covered in
    ``test_admin_departments.py``). An admin cookie is used so no permission check could
    answer first and mask a missing gate."""
    from rag_app.api.auth import LOGIN_MFA_ALLOWED_ROUTES
    from rag_app.authz import DECLARED_PERMISSION_ROUTES
    from rag_app.features import iter_routes

    client = _client()
    email = f"mfawalk-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        admin = create_admin(session, email, password)
        admin_id = admin.id
    _enable_mfa_directly(api_env, admin_id)
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.json()["mfa_required"] is True
    csrf = _csrf_header(login)

    app_routes = {
        (method, route.path)
        for route in iter_routes(create_app())
        for method in getattr(route, "methods", None) or set()
    }
    checked: set[tuple[str, str]] = set()
    for method, path in DECLARED_PERMISSION_ROUTES:
        if (method, path) not in app_routes or "{" in path:
            continue
        if (method, path) in LOGIN_MFA_ALLOWED_ROUTES:
            continue
        response = client.request(method, path, headers=csrf)
        assert response.status_code == 403, (method, path, response.text)
        assert response.json()["detail"] == "MFA verification required", (method, path)
        checked.add((method, path))
    assert {("GET", "/admin/departments"), ("GET", "/admin/users")} <= checked
    assert len(checked) >= 10, "the walker did not exercise enough routes -- did discovery break?"
