"""Telemetry-only audit writes on an already-decided rejection must fail closed to the
INTENDED response, never to an unrelated 500.

Three call sites record an audit row for a rejection whose real state change already
committed separately (the new-account-cap reservation, or the MFA lockout counter): `POST
/admin/users` and `POST /auth/register` (new-account daily cap hit) and `POST
/account/mfa/step-up` (per-account MFA lockout). Each now uses
``rag_app.audit.record_event_safe`` (a SAVEPOINT, same pattern already used by
``generation.py`` and ``output_guard.py`` for their own event types) instead of the bare,
commit-deferred ``record_event`` -- so a DB hiccup writing just that audit row can never turn
the deliberate 429 into a 500, and (for the lockout site) never undoes the lockout itself,
which was already persisted before this audit write even runs.

Each forced-failure test monkeypatches ``rag_app.audit.record_event`` to raise ONLY for the
target event type (every other event type -- login, enrol, confirm -- still writes for real),
proving the SAVEPOINT swallows exactly this one row's failure without touching anything else
in the request."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Callable

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from rag_app import audit
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.db.models import AuditEvent, Department
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.mfa import MFA_LOCKOUT_THRESHOLD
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
    monkeypatch.delenv("AUTH_ALLOW_OPEN_SIGNUP", raising=False)
    return db_engine


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME

    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _password() -> str:
    return "correct horse battery staple " + uuid.uuid4().hex[:6]


def _department_id(engine: Engine, code: str = "engineering") -> str:
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _stepped_up_admin(db_engine: Engine, client: TestClient) -> dict[str, str]:
    email = f"admin-{uuid.uuid4().hex[:10]}@example.test"
    password = _password()
    with Session(db_engine) as session:
        create_admin(session, email, password)
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    csrf = _csrf_header(login)
    # ASVS V7.5.1 (require_fresh_reauth): both enrol and confirm also need the account's
    # current password -- a session cookie + CSRF token alone is no longer enough (see
    # schemas.MfaEnrollRequest/MfaConfirmRequest).
    enroll = client.post(
        "/account/mfa/enroll", json={"current_password": password}, headers=csrf
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": password, "code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )
    assert confirm.status_code == 200, confirm.text
    totp = pyotp.TOTP(secret)
    next_code = totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval))
    step_up = client.post("/account/mfa/step-up", json={"code": next_code}, headers=csrf)
    assert step_up.status_code == 200, step_up.text
    return _csrf_header(step_up)


def _break_audit_write_for(monkeypatch: pytest.MonkeyPatch, event_type: str) -> Callable[[], None]:
    """Make ``record_event``/``record_event_safe`` fail ONLY for ``event_type`` -- every
    other event type (login, MFA enrol/confirm, ...) still writes for real, so the rest of
    the request under test is unaffected."""
    original = audit.record_event

    def _maybe_raise(session, et: str, **kwargs):  # noqa: ANN001, ANN003
        if et == event_type:
            raise RuntimeError("simulated audit write failure (test)")
        return original(session, et, **kwargs)

    monkeypatch.setattr(audit, "record_event", _maybe_raise)
    return lambda: None


def _count_events(engine: Engine, event_type: str) -> int:
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = :t"), {"t": event_type}
        ).scalar_one()


# --- POST /admin/users: new-account daily cap hit (admin.py) -------------------------------


def _spend_the_one_cap_slot(db_engine: Engine, client: TestClient, csrf: dict[str, str]) -> None:
    with Session(db_engine) as session:
        session.execute(text("DELETE FROM new_accounts_daily"))
        session.commit()
    first = client.post(
        "/admin/users",
        json={
            "email": f"cap1-{uuid.uuid4().hex[:8]}@example.test",
            "department_id": _department_id(db_engine),
        },
        headers=csrf,
    )
    assert first.status_code == 201, first.text


def test_admin_create_user_cap_hit_still_returns_429_when_the_audit_write_fails(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    _spend_the_one_cap_slot(api_env, client, csrf)

    _break_audit_write_for(monkeypatch, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    response = client.post(
        "/admin/users",
        json={
            "email": f"cap2-{uuid.uuid4().hex[:8]}@example.test",
            "department_id": _department_id(api_env),
        },
        headers=csrf,
    )
    assert response.status_code == 429, response.text
    assert response.json()["detail"] == "daily new-account limit reached"
    # The session is still usable afterwards -- a later, unrelated admin action succeeds.
    ping = client.get("/admin/ping", headers=csrf)
    assert ping.status_code == 200, ping.text


def test_admin_create_user_cap_hit_writes_the_audit_row_when_the_db_is_fine(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    _spend_the_one_cap_slot(api_env, client, csrf)

    before = _count_events(api_env, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    response = client.post(
        "/admin/users",
        json={
            "email": f"cap3-{uuid.uuid4().hex[:8]}@example.test",
            "department_id": _department_id(api_env),
        },
        headers=csrf,
    )
    assert response.status_code == 429, response.text
    after = _count_events(api_env, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    assert after == before + 1


# --- POST /auth/register (invite mode): new-account daily cap hit (auth.py) ----------------


def test_register_invite_cap_hit_still_returns_429_when_the_audit_write_fails(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTH_MODE", "invite")
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    _spend_the_one_cap_slot(api_env, client, csrf)
    created = client.post("/admin/invites", json={}, headers=csrf)
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    _break_audit_write_for(monkeypatch, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    response = client.post(
        "/auth/register",
        json={
            "email": f"reg1-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert response.status_code == 429, response.text
    assert response.json()["detail"] == "daily new-account limit reached"

    # Not burned by the cap refusal, same as the plain cap-hit case: once the cap frees up,
    # the SAME invite still works (registration itself never half-happened).
    with Session(api_env) as session:
        session.execute(text("DELETE FROM new_accounts_daily"))
        session.commit()
    retry = client.post(
        "/auth/register",
        json={
            "email": f"reg2-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert retry.status_code == 202, retry.text


def test_register_invite_cap_hit_writes_the_audit_row_when_the_db_is_fine(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTH_MODE", "invite")
    monkeypatch.setenv("NEW_ACCOUNT_DAILY_CAP", "1")
    client = _client()
    csrf = _stepped_up_admin(api_env, client)
    _spend_the_one_cap_slot(api_env, client, csrf)
    created = client.post("/admin/invites", json={}, headers=csrf)
    raw_token = created.json()["register_link"].rsplit("invite=", 1)[1]

    before = _count_events(api_env, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    response = client.post(
        "/auth/register",
        json={
            "email": f"reg3-{uuid.uuid4().hex[:8]}@example.test",
            "password": _password(),
            "invite": raw_token,
        },
    )
    assert response.status_code == 429, response.text
    after = _count_events(api_env, audit.EVENT_NEW_ACCOUNT_CAP_HIT)
    assert after == before + 1


# --- POST /account/mfa/step-up: per-account MFA lockout (admin.py) -------------------------


def _register_and_login(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> tuple:
    # This file lives outside `backend/tests/security/` (whose own `conftest.py` sets this
    # for every test there) -- same narrowly-scoped override as `test_log_hygiene.py`/
    # `test_risk.py`/`test_erasure.py`, only where a test actually calls `/auth/register`.
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    creds = {
        "email": f"mfalock-{uuid.uuid4().hex[:10]}@example.test",
        "password": _password(),
    }
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return login, creds


def _lock_the_account(
    client: TestClient, login, password: str  # noqa: ANN001
) -> tuple[str, dict[str, str]]:
    # ASVS V7.5.1 (require_fresh_reauth): both enrol and confirm also need the account's
    # current password (see schemas.MfaEnrollRequest/MfaConfirmRequest).
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": password},
        headers=_csrf_header(login),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": password, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(login),
    )
    assert confirm.status_code == 200, confirm.text
    for _ in range(MFA_LOCKOUT_THRESHOLD + 1):
        attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(login)
        )
        assert attempt.status_code == 403, attempt.text
    return secret, _csrf_header(login)


@pytest.fixture(autouse=True)
def _clean_security_alerts_after_every_test(db_engine: Engine):  # noqa: ANN201
    """``record_mfa_failure`` writes a dedup-keyed row into the shared ``security_alerts``
    table once the lockout engages -- clean it so it never leaks into another test file
    sharing the same gate database (same discipline as ``test_mfa_lockout.py``'s own
    fixture)."""
    yield
    with db_engine.begin() as conn:
        conn.execute(text("DELETE FROM security_alerts"))
        conn.execute(text("DELETE FROM security_alert_daily"))


def test_mfa_lockout_still_returns_429_when_the_audit_write_fails(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client()
    login, creds = _register_and_login(client, monkeypatch)
    secret, csrf = _lock_the_account(client, login, creds["password"])

    _break_audit_write_for(monkeypatch, audit.EVENT_MFA_LOCKOUT)
    locked = client.post(
        "/account/mfa/step-up",
        json={"code": pyotp.TOTP(secret).now()},  # a genuinely correct code -- still refused
        headers=csrf,
    )
    assert locked.status_code == 429, locked.text
    assert "Retry-After" in locked.headers

    # The lockout itself (a DB state change committed well before this audit write even
    # runs) is unaffected by the audit write failing: the account is STILL locked on the
    # very next attempt, not accidentally cleared.
    still_locked = client.post(
        "/account/mfa/step-up",
        json={"code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )
    assert still_locked.status_code == 429, still_locked.text


def test_mfa_lockout_writes_the_audit_row_when_the_db_is_fine(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = _client()
    login, creds = _register_and_login(client, monkeypatch)
    secret, csrf = _lock_the_account(client, login, creds["password"])

    before = _count_events(api_env, audit.EVENT_MFA_LOCKOUT)
    locked = client.post(
        "/account/mfa/step-up",
        json={"code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )
    assert locked.status_code == 429, locked.text
    after = _count_events(api_env, audit.EVENT_MFA_LOCKOUT)
    assert after == before + 1
    with Session(api_env) as session:
        row = session.scalars(
            select(AuditEvent).where(AuditEvent.event_type == audit.EVENT_MFA_LOCKOUT)
        ).first()
        assert row is not None and row.result == "blocked"
