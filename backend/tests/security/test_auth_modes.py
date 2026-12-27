"""Access modes: AUTH_MODE closed signup + admin-created accounts (T15.9.1-3, DEC-072 = E1 +
D1).

Covers: register refused per mode (same generic error, no enumeration); the dev/test-only
``AUTH_ALLOW_OPEN_SIGNUP`` escape hatch; ``POST /admin/users`` (step-up + CSRF, no usable
password, one-time set-password link reusing the password-reset token machinery); the daily
new-account cap (metric + audit row when hit); the forced-change gate blocking every route
except change-password/logout/MFA-enrol (route-walker style, over every declared route)."""

from __future__ import annotations

import datetime as dt
import uuid

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text, update
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.authz import DECLARED_PERMISSION_ROUTES
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import AuditEvent, Department, PasswordResetToken, User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.features import iter_routes
from rag_app.risk import SignupTracker

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.delenv("AUTH_ALLOW_OPEN_SIGNUP", raising=False)  # closed by default, this file
    return db_engine


def _client(*, raise_server_exceptions: bool = True) -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL, raise_server_exceptions=raise_server_exceptions)


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _department_id(engine: Engine, code: str = "engineering") -> str:
    """T21.1.4 (block 21-B): ``department_id`` is now mandatory on ``POST /admin/users`` --
    every call in this file that expects the request to actually reach the handler body
    (as opposed to a 403 from the MFA/permission dependency, which still wins over body
    validation) needs a real, non-``requires_approval`` department id."""
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _stepped_up_admin(db_engine: Engine, client: TestClient) -> dict[str, str]:
    """A fresh admin account, logged in AND MFA-stepped-up -- the only way this backend ever
    grants ``admin:users``+MFA. Same shape as ``test_client_tampering.py``'s own helper."""
    email = f"admin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(db_engine) as session:
        create_admin(session, email, password)
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": password},
        headers=csrf,
    )
    totp = pyotp.TOTP(secret)
    next_code = totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))
    step_up = client.post("/account/mfa/step-up", json={"code": next_code}, headers=csrf)
    assert step_up.status_code == 200, step_up.text
    return _csrf_header(step_up)


# --- T15.9.1: closed public signup, both modes ----------------------------------------------


@pytest.mark.parametrize(
    ("mode", "reason"),
    [("enterprise", "auth_mode_enterprise"), ("invite", "auth_mode_invite")],
)
def test_register_is_refused_in_every_mode(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch, mode: str, reason: str
) -> None:
    monkeypatch.setenv("AUTH_MODE", mode)
    before = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason=reason)._value.get()
    client = _client()
    response = client.post(
        "/auth/register",
        json={"email": f"x-{uuid.uuid4().hex[:8]}@example.test", "password": _password()},
    )
    assert response.status_code == 403
    after = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason=reason)._value.get()
    assert after == before + 1
    with Session(api_env) as session:
        assert session.scalar(select(User).where(User.email.like("x-%@example.test"))) is None


def test_register_refusal_message_is_the_same_whatever_the_mode_or_address(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No enumeration: the SAME wording whether the address is real, fake, enterprise or
    invite mode."""
    client = _client()
    monkeypatch.setenv("AUTH_MODE", "enterprise")
    enterprise = client.post(
        "/auth/register", json={"email": "anything@example.test", "password": _password()}
    )
    monkeypatch.setenv("AUTH_MODE", "invite")
    invite = client.post(
        "/auth/register", json={"email": "anything-else@example.test", "password": _password()}
    )
    assert enterprise.status_code == invite.status_code == 403
    assert enterprise.json()["detail"] == invite.json()["detail"]


def test_auth_allow_open_signup_restores_the_old_behaviour(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dev/test-only escape hatch (changes-since-plan item (d)) -- with it on, register
    behaves exactly as it did before AUTH_MODE existed."""
    monkeypatch.setenv("AUTH_MODE", "enterprise")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    client = _client()
    email = f"open-{uuid.uuid4().hex[:8]}@example.test"
    response = client.post("/auth/register", json={"email": email, "password": _password()})
    assert response.status_code == 202

    # RED on old code: before this block, a dev-only open-signup account got no department
    # at all -- it now gets exactly the placeholder (read from `is_demo`, never the literal
    # code), same "no account left without a department" invariant admin-created accounts
    # already had.
    with Session(api_env) as session:
        from rag_app.db.models import UserDepartment

        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        memberships = session.scalars(
            select(Department.code)
            .join(UserDepartment, UserDepartment.department_id == Department.id)
            .where(UserDepartment.user_id == user.id)
        ).all()
        assert memberships == ["demo"]


# --- T15.9.2: admin-created accounts ---------------------------------------------------------


def test_admin_creates_an_account_with_no_usable_password(api_env: Engine) -> None:
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    email = f"new-{uuid.uuid4().hex[:10]}@example.test"
    response = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env)},
        headers=csrf,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["set_password_link"] is not None  # SMTP_HOST="" -> the no-mail case
    assert "token=" in body["set_password_link"]

    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert user.password_hash is None
        assert user.must_change_password is True
        assert user.email_verified is True
        assert user.role == "user"
        token_row = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.user_id == user.id)
        )
        assert token_row is not None

    # Login never succeeds without a password having been set yet.
    login = client.post("/auth/login", json={"email": email, "password": "whatever-not-real"})
    assert login.status_code == 401


def test_admin_create_user_requires_step_up(api_env: Engine) -> None:
    client = _client()
    email = f"admin2-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        create_admin(session, email, password)
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)
    response = client.post("/admin/users", json={"email": "whoever@example.test"}, headers=csrf)
    assert response.status_code == 403


def test_admin_create_user_rejects_a_non_admin(api_env: Engine) -> None:
    client = _client()
    email, password = f"plain-{uuid.uuid4().hex[:10]}@example.test", _password()
    # AUTH_MODE is closed in this file (no register route available) -- create a plain,
    # already-verified user directly, the same shape rag_app.admin.create_verified_user uses.
    with Session(api_env) as session:
        from rag_app.crypto import generate_user_key, wrap_key
        from rag_app.db.models import UserKey
        from rag_app.security import hash_password

        user = User(email=email, password_hash=hash_password(password), email_verified=True)
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    csrf = _csrf_header(login)
    response = client.post("/admin/users", json={"email": "x@example.test"}, headers=csrf)
    assert response.status_code == 403


def test_admin_create_user_duplicate_email_is_a_generic_400_no_oracle(api_env: Engine) -> None:
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    email = f"dup-{uuid.uuid4().hex[:10]}@example.test"
    dept_id = _department_id(api_env)
    first = client.post(
        "/admin/users", json={"email": email, "department_id": dept_id}, headers=csrf
    )
    assert first.status_code == 201
    second = client.post(
        "/admin/users", json={"email": email, "department_id": dept_id}, headers=csrf
    )
    assert second.status_code == 400
    assert "ERASE" not in second.text and email not in second.text  # no raw detail leaked


def test_account_created_by_admin_audit_row_has_no_plaintext_email(api_env: Engine) -> None:
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    email = f"audit-{uuid.uuid4().hex[:10]}@example.test"
    response = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env)},
        headers=csrf,
    )
    assert response.status_code == 201
    with Session(api_env) as session:
        row = session.scalar(
            select(AuditEvent).where(AuditEvent.event_type == "account_created_by_admin")
        )
        assert row is not None
        assert row.target is None or email not in (row.target or "")


# --- T15.9.1: daily new-account cap -----------------------------------------------------------


def test_new_account_daily_cap_hit_refuses_blocks_metric_and_audit(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    # The counter is shared (one row per UTC day) across every test in this module that
    # already created an account today -- reset it so THIS test starts from zero, same
    # isolation concern as rag_app.usage_cap's own tests.
    with Session(api_env) as session:
        session.execute(text("DELETE FROM new_accounts_daily"))
        session.commit()
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    dept_id = _department_id(api_env)
    first = client.post(
        "/admin/users",
        json={"email": f"cap1-{uuid.uuid4().hex[:8]}@example.test", "department_id": dept_id},
        headers=csrf,
    )
    assert first.status_code == 201
    before = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap")._value.get()
    second = client.post(
        "/admin/users",
        json={"email": f"cap2-{uuid.uuid4().hex[:8]}@example.test", "department_id": dept_id},
        headers=csrf,
    )
    assert second.status_code == 429
    after = metrics.SIGNUP_BLOCKED_TOTAL.labels(reason="new_account_cap")._value.get()
    assert after == before + 1
    with Session(api_env) as session:
        row = session.scalar(
            select(AuditEvent)
            .where(AuditEvent.event_type == "new_account_cap_hit")
            .order_by(AuditEvent.created_at.desc())
        )
        assert row is not None


# --- T15.9.2: the set-password link (reused password-reset token machinery) ------------------


def test_set_password_link_is_single_use_and_logs_in_after(api_env: Engine) -> None:
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    email = f"setpw-{uuid.uuid4().hex[:10]}@example.test"
    created = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env)},
        headers=csrf,
    )
    link = created.json()["set_password_link"]
    token = link.rsplit("token=", 1)[1]
    new_password = _password()

    first = client.post("/auth/reset", json={"token": token, "password": new_password})
    assert first.status_code == 200, first.text
    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert user.must_change_password is False

    login = client.post("/auth/login", json={"email": email, "password": new_password})
    assert login.status_code == 200

    # Single-use: the SAME token cannot be consumed again.
    second = client.post("/auth/reset", json={"token": token, "password": _password()})
    assert second.status_code == 400


def test_set_password_link_expires(api_env: Engine) -> None:
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    email = f"expired-{uuid.uuid4().hex[:10]}@example.test"
    created = client.post(
        "/admin/users",
        json={"email": email, "department_id": _department_id(api_env)},
        headers=csrf,
    )
    raw_token = created.json()["set_password_link"].rsplit("token=", 1)[1]

    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == user.id)
            .values(expires_at=dt.datetime.now(dt.UTC) - dt.timedelta(seconds=1))
        )
        session.commit()

    response = client.post("/auth/reset", json={"token": raw_token, "password": _password()})
    assert response.status_code == 400
    with Session(api_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None and user.password_hash is None  # unchanged


# --- T15.9.3: forced password change blocks every route except the allow-list ----------------


def test_forced_password_change_blocks_every_route_except_the_allowlist(api_env: Engine) -> None:
    from rag_app.api.auth import FORCED_CHANGE_ALLOWED_ROUTES

    client = _client()
    email = f"forced-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(api_env) as session:
        from rag_app.crypto import generate_user_key, wrap_key
        from rag_app.db.models import UserKey
        from rag_app.security import hash_password

        user = User(
            email=email,
            password_hash=hash_password(password),
            email_verified=True,
            must_change_password=True,
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()

    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    csrf_headers = _csrf_header(login)

    app_routes = {
        (method, route.path)
        for route in iter_routes(create_app())
        for method in getattr(route, "methods", None) or set()
    }
    checked = 0
    for (method, path), _permission in DECLARED_PERMISSION_ROUTES.items():
        if (method, path) not in app_routes:
            continue  # declared by an unrelated test's import, never mounted on THIS app
        if "{" in path:
            continue  # needs a real path parameter -- out of scope for this generic walker
        response = client.request(method, path, headers=csrf_headers)
        checked += 1
        if (method, path) in FORCED_CHANGE_ALLOWED_ROUTES:
            assert response.json().get("detail") != "password change required", (method, path)
        else:
            assert response.status_code == 403, (method, path, response.text)
            assert response.json()["detail"] == "password change required", (method, path)
    assert checked >= 10, "the walker did not exercise enough routes -- did discovery break?"
