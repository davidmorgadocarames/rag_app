"""Route-level tests for optional SSO's login/callback round trip, mounted through the
preview-all shape (the feature ships dormant -- see ``docs/SSO.md``). OIDC network calls
(``discover_provider``/``exchange_code_for_id_token``/``verify_id_token``) are monkeypatched
at the module level; ID-token verification itself is already covered end to end against a
locally-signed token in ``test_sso_oidc.py``, and the account/department side against a
plain claim dict in ``test_sso_login.py`` -- this file is about the HTTP surface: status
codes, cookies, and the settings/claim checks wired into the route."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.api.sso import STATE_COOKIE_NAME
from rag_app.config import get_settings
from rag_app.db.models import Department, SsoGroupDepartmentMap, UserDepartment
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sso import login, oidc, state

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"
ISSUER = "https://idp.example.test"


def _client() -> TestClient:
    app = create_app(preview_all=True)
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _prod_client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def test_the_admin_group_map_routes_are_not_mounted_in_the_normal_shape() -> None:
    """All three `/admin/sso/group-map*` routes live on this feature's OWN dormant router
    (`rag_app.api.sso`), not on the always-mounted admin router -- a 404 here (route not
    found at all), never a 401/403 (which would mean the route exists and only
    authorisation refused it)."""
    client = _prod_client()
    assert client.get("/admin/sso/group-map").status_code == 404
    assert client.post("/admin/sso/group-map", json={}).status_code == 404
    assert client.delete("/admin/sso/group-map/not-a-real-id").status_code == 404


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("PROMETHEUS_URL", "")
    monkeypatch.setenv("SSO_OIDC_ISSUER_URL", ISSUER)
    monkeypatch.setenv("SSO_OIDC_CLIENT_ID", "secrag-test-client")
    monkeypatch.setenv("SSO_OIDC_CLIENT_SECRET", "throwaway-test-secret")
    monkeypatch.setenv("SSO_OIDC_REDIRECT_URI", "https://app.example.test/api/auth/sso/callback")
    return db_engine


def _provider() -> oidc.OidcProviderConfig:
    return oidc.OidcProviderConfig(
        issuer=ISSUER,
        authorization_endpoint=f"{ISSUER}/auth",
        token_endpoint=f"{ISSUER}/token",
        jwks_uri=f"{ISSUER}/keys",
    )


def _state_cookie(
    verifier: str = "test-verifier",
    nonce: str = "test-nonce",
    callback_state: str = "test-state",
) -> str:
    return state.pack(
        get_settings().data_master_key, state=callback_state, verifier=verifier, nonce=nonce
    )


def _mock_oidc(monkeypatch: pytest.MonkeyPatch, claims: dict) -> None:
    monkeypatch.setattr(oidc, "discover_provider", lambda issuer: _provider())
    monkeypatch.setattr(
        oidc, "exchange_code_for_id_token", lambda provider, **kwargs: "unused-raw-id-token"
    )
    monkeypatch.setattr(
        oidc, "verify_id_token", lambda id_token, *, provider, client_id, nonce: claims
    )


def _department_code(engine: Engine, user_id: uuid.UUID) -> list[str]:
    with Session(engine) as session:
        rows = session.scalars(
            select(Department).join(UserDepartment).where(UserDepartment.user_id == user_id)
        ).all()
        return [d.code for d in rows]


def test_sso_login_is_unreachable_when_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptography.fernet import Fernet

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("SSO_OIDC_ISSUER_URL", "")
    client = _client()
    response = client.get("/auth/sso/login", follow_redirects=False)
    assert response.status_code == 503


def test_sso_login_redirects_to_the_idp_with_pkce_and_sets_a_state_cookie(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(oidc, "discover_provider", lambda issuer: _provider())
    client = _client()
    response = client.get("/auth/sso/login", follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith(f"{ISSUER}/auth?")
    assert "code_challenge=" in location
    assert "code_challenge_method=S256" in location
    assert STATE_COOKIE_NAME in response.headers.get("set-cookie", "")


def test_a_mapped_group_gets_that_department(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(api_env) as session:
        dept = session.scalar(select(Department).where(Department.code == "engineering"))
        assert dept is not None
        session.add(SsoGroupDepartmentMap(group_value="eng-team", department_id=dept.id))
        session.commit()
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": f"sso-{uuid.uuid4().hex[:8]}@example.test",
            "email_verified": True,
            "groups": ["eng-team"],
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "/"
    with Session(api_env) as session:
        from rag_app.db.models import User

        user = session.scalar(select(User).where(User.email.like("sso-%@example.test")))
        assert user is not None
        assert user.role == "user"
    assert _department_code(api_env, user.id) == ["engineering"]


def test_an_unmapped_group_falls_back_to_the_demo_department(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": email,
            "email_verified": True,
            "groups": ["nobody-mapped"],
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    with Session(api_env) as session:
        from rag_app.db.models import User

        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
    assert _department_code(api_env, user.id) == ["demo"]


def test_an_admin_shaped_claim_grants_nothing(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": email,
            "email_verified": True,
            "role": "admin",
            "is_admin": True,
            "groups": ["admin"],
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    with Session(api_env) as session:
        from rag_app.db.models import User

        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert user.role == "user"


def test_a_callback_department_id_query_param_is_ignored(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Edge case (docs/security/FIELD_ACCESS.md `department_id` row): `sso_callback`'s
    signature (`rag_app.api.sso.sso_callback`) declares only `code`/`state`/`error` -- no
    department-shaped field exists on this route at all, unlike the admin-only
    `/admin/sso/group-map` body. A client appending its own `department_id` to the callback
    URL, pointing at a department it is not entitled to, must have zero effect: the
    department actually granted still comes only from the verified ID token's own group
    claim against the admin-managed mapping table."""
    group_value = f"eng-team-{uuid.uuid4().hex[:8]}"
    with Session(api_env) as session:
        engineering = session.scalar(select(Department).where(Department.code == "engineering"))
        hr = session.scalar(select(Department).where(Department.code == "hr"))
        assert engineering is not None
        assert hr is not None
        session.add(SsoGroupDepartmentMap(group_value=group_value, department_id=engineering.id))
        session.commit()
        attacker_target_department_id = str(hr.id)
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": email,
            "email_verified": True,
            "groups": [group_value],
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get(
        "/auth/sso/callback?code=abc&state=test-state"
        f"&department_id={attacker_target_department_id}",
        follow_redirects=False,
    )
    assert response.status_code == 302
    with Session(api_env) as session:
        from rag_app.db.models import User

        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
    assert _department_code(api_env, user.id) == ["engineering"]


def test_require_idp_mfa_refuses_a_login_without_an_mfa_factor(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSO_REQUIRE_IDP_MFA", "true")
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    _mock_oidc(
        monkeypatch,
        {"iss": ISSUER, "sub": f"sub-{uuid.uuid4().hex[:8]}", "email": email, "amr": ["pwd"]},
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 403
    with Session(api_env) as session:
        from rag_app.db.models import User

        assert session.scalar(select(User).where(User.email == email)) is None


def test_require_idp_mfa_accepts_a_login_with_an_mfa_factor_and_sets_step_up(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SSO_REQUIRE_IDP_MFA", "true")
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": email,
            "amr": ["pwd", "otp"],
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    from rag_app import sessions as session_service

    raw_session = client.cookies.get(session_service.SESSION_COOKIE_NAME)
    assert raw_session is not None
    with Session(api_env) as session:
        assert session_service.mfa_verified_at(session, raw_session) is not None


def test_an_email_already_used_by_a_local_account_is_refused(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rag_app.admin import create_verified_user

    email = f"local-{uuid.uuid4().hex[:8]}@example.test"
    with Session(api_env) as session:
        create_verified_user(session, email, "correct horse battery staple 99", role="user")
    _mock_oidc(
        monkeypatch,
        {
            "iss": ISSUER,
            "sub": f"sub-{uuid.uuid4().hex[:8]}",
            "email": email,
            "email_verified": True,
        },
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 403


def test_an_unverified_email_at_an_existing_local_account_is_not_refused_and_not_stored(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rag_app.admin import create_verified_user

    email = f"local-{uuid.uuid4().hex[:8]}@example.test"
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    with Session(api_env) as session:
        create_verified_user(session, email, "correct horse battery staple 99", role="user")
    _mock_oidc(
        monkeypatch,
        {"iss": ISSUER, "sub": subject, "email": email, "email_verified": False},
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    with Session(api_env) as session:
        from rag_app.db.models import SsoIdentity, User

        identity = session.scalar(
            select(SsoIdentity).where(SsoIdentity.issuer == ISSUER, SsoIdentity.subject == subject)
        )
        assert identity is not None
        new_account = session.get(User, identity.user_id)
        assert new_account is not None
        assert new_account.email is None


def test_email_verified_sent_as_the_string_false_is_treated_as_unverified(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Some identity providers send ``email_verified`` as a JSON string, not a boolean.
    ``bool("false")`` is ``True`` in Python -- a naive cast would store and link an email
    the IdP never actually asserted as verified."""
    email = f"sso-{uuid.uuid4().hex[:8]}@example.test"
    subject = f"sub-{uuid.uuid4().hex[:8]}"
    _mock_oidc(
        monkeypatch,
        {"iss": ISSUER, "sub": subject, "email": email, "email_verified": "false"},
    )
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie())
    response = client.get("/auth/sso/callback?code=abc&state=test-state", follow_redirects=False)
    assert response.status_code == 302
    with Session(api_env) as session:
        from rag_app.db.models import SsoIdentity, User

        identity = session.scalar(
            select(SsoIdentity).where(SsoIdentity.issuer == ISSUER, SsoIdentity.subject == subject)
        )
        assert identity is not None
        new_account = session.get(User, identity.user_id)
        assert new_account is not None
        assert new_account.email is None


def test_a_state_mismatch_is_refused_before_any_idp_call(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    called = False

    def _unexpected(*args: object, **kwargs: object) -> oidc.OidcProviderConfig:
        nonlocal called
        called = True
        return _provider()

    monkeypatch.setattr(oidc, "discover_provider", _unexpected)
    client = _client()
    client.cookies.set(STATE_COOKIE_NAME, _state_cookie(callback_state="original-state"))
    response = client.get(
        "/auth/sso/callback?code=abc&state=a-different-state", follow_redirects=False
    )
    assert response.status_code == 400
    assert called is False


# --- the admin-managed group -> department mapping table ----------------------------------


def _admin_headers(engine: Engine) -> dict[str, str]:
    from conftest import ensure_mfa_enrolled
    from rag_app.admin import create_admin
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
    from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

    creds_email = f"sso-admin-{uuid.uuid4().hex[:10]}@example.test"
    creds_password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(engine) as session:
        user = create_admin(session, creds_email, creds_password)
        ensure_mfa_enrolled(session, user.id)
        raw = create_session(session, user)
        set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


def test_a_plain_user_cannot_create_a_group_mapping(api_env: Engine) -> None:
    from conftest import ensure_mfa_enrolled
    from rag_app.admin import create_verified_user
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
    from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified

    with Session(api_env) as session:
        user = create_verified_user(
            session,
            f"sso-plain-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple " + uuid.uuid4().hex[:6],
            role="user",
        )
        # Enrol MFA so this test's 403 provably comes from the role check on
        # /admin/sso/group-map, not from the (now unconditional) login-MFA enrolment gate.
        ensure_mfa_enrolled(session, user.id)
        raw = create_session(session, user)
        set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    headers = {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }
    with Session(api_env) as session:
        dept = session.scalar(select(Department).where(Department.code == "demo"))
        assert dept is not None
        department_id = str(dept.id)
    response = _client().post(
        "/admin/sso/group-map",
        json={"group_value": "some-group", "department_id": department_id},
        headers=headers,
    )
    assert response.status_code == 403


def test_an_admin_can_create_and_remove_a_group_mapping(api_env: Engine) -> None:
    headers = _admin_headers(api_env)
    with Session(api_env) as session:
        dept = session.scalar(select(Department).where(Department.code == "engineering"))
        assert dept is not None
        department_id = str(dept.id)
    client = _client()
    create_response = client.post(
        "/admin/sso/group-map",
        json={"group_value": f"group-{uuid.uuid4().hex[:8]}", "department_id": department_id},
        headers=headers,
    )
    assert create_response.status_code == 201
    mapping_id = create_response.json()["id"]

    list_response = client.get("/admin/sso/group-map", headers=headers)
    assert list_response.status_code == 200
    assert any(m["id"] == mapping_id for m in list_response.json()["mappings"])

    delete_response = client.delete(f"/admin/sso/group-map/{mapping_id}", headers=headers)
    assert delete_response.status_code == 200
    list_after = client.get("/admin/sso/group-map", headers=headers)
    assert all(m["id"] != mapping_id for m in list_after.json()["mappings"])


def test_the_break_glass_local_admin_still_logs_in_with_sso_configured(
    api_env: Engine,
) -> None:
    """A local admin's own password login path (`rag_app.api.auth.login`, untouched by
    this whole package -- see `login.py`'s own module docstring) keeps working exactly the
    same whether or not `SSO_OIDC_ISSUER_URL`/the rest are set -- `api_env` sets every one
    of them."""
    from rag_app.admin import create_admin

    email = f"breakglass-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(api_env) as session:
        create_admin(session, email, password)
        session.commit()

    response = _client().post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    assert "secrag_session" in response.headers.get("set-cookie", "")


def test_forgot_password_refuses_an_sso_only_account_but_still_works_for_a_local_one(
    api_env: Engine,
) -> None:
    """An SSO-linked account (even with a verified, stored email) must never get a
    password-reset token minted -- `rag_app.sso.login` never gives it a local password, so a
    reset would hand the attacker a local-password login path `docs/SSO.md` says does not
    exist for such an account. A plain local account is the control: it still gets a token,
    and both requests get the identical, enumeration-safe response."""
    from rag_app.admin import create_verified_user
    from rag_app.db.models import PasswordResetToken, SsoIdentity, User

    sso_email = f"sso-forgot-{uuid.uuid4().hex[:10]}@example.test"
    with Session(api_env) as session:
        sso_user, created = login.find_or_create_user(
            session,
            issuer=ISSUER,
            subject=f"sub-{uuid.uuid4().hex[:8]}",
            email=sso_email,
            email_verified=True,
            claim_group_values=[],
        )
        session.commit()
        assert created is True
        sso_user_id = sso_user.id
        assert session.scalar(
            select(SsoIdentity).where(SsoIdentity.user_id == sso_user_id)
        ), "setup: the account must actually be SSO-linked"

    local_email = f"local-forgot-{uuid.uuid4().hex[:10]}@example.test"
    local_password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(api_env) as session:
        create_verified_user(session, local_email, local_password, role="user")
        session.commit()

    client = _client()
    sso_response = client.post("/auth/forgot-password", json={"email": sso_email})
    local_response = client.post("/auth/forgot-password", json={"email": local_email})
    assert sso_response.status_code == 200
    assert local_response.status_code == 200
    assert sso_response.json()["detail"] == local_response.json()["detail"]

    with Session(api_env) as session:
        assert (
            session.scalar(
                select(PasswordResetToken).where(PasswordResetToken.user_id == sso_user_id)
            )
            is None
        )
        local_user = session.scalar(select(User).where(User.email == local_email))
        assert local_user is not None
        assert (
            session.scalar(
                select(PasswordResetToken).where(PasswordResetToken.user_id == local_user.id)
            )
            is not None
        )
