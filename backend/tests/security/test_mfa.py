"""Admin MFA end to end (T12.3.4/T12.3.5): enrol -> confirm -> step-up, and the placeholder
``/admin/ping`` (T12.3.2/T12.3.2b) gated by BOTH the permission map and a fresh step-up.

Same cookie/CSRF harness as ``test_auth_cookies.py``/``test_csrf.py``.
"""

from __future__ import annotations

import datetime as dt
import inspect
import threading
import uuid

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy import update as _sa_update
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app.admin import create_admin
from rag_app.api.admin import claim_recovery_code, claim_totp_step
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import MfaRecoveryCode, User, UserMfa, UserSession
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.mfa import hash_recovery_code, verify_totp_code_with_step
from rag_app.risk import SignupTracker
from rag_app.security import hash_password
from rag_app.sessions import MFA_STEP_UP_TTL_MINUTES as _STEP_UP_TTL_MINUTES
from rag_app.sessions import SESSION_COOKIE_NAME, set_mfa_verified

_timedelta = dt.timedelta


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _next_code(secret: str) -> str:
    """T15.2.12/DEBT-052: a TOTP code for the step AFTER ``.now()``'s current one -- used
    whenever a test needs a SECOND, still-valid code for the SAME secret in the same test
    (e.g. confirm, then step-up). Anti-replay now refuses the exact same time-step twice, so
    two calls for one secret must come from two different steps, never the literal
    ``.now()`` called twice -- this models a real user's two SEPARATE actions (confirm one
    day, step-up another) rather than a same-instant double-submit, which is exactly the
    replay DEBT-052 closes."""
    totp = pyotp.TOTP(secret)
    return str(totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval)))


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
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _csrf_header(response) -> dict[str, str]:  # noqa: ANN001
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


# T15.24.2 (ASVS V7.5.1, require_fresh_reauth): every account in THIS file logs in with
# the SAME fixed password (only the email needs to stay unique for isolation) -- lets every
# existing `/account/mfa/enroll`/`/account/mfa/confirm` call below add the now-required
# `current_password` field without threading a per-test password variable through every
# `_register_and_login`/`_csrf_header(register)` call site.
_MFA_TEST_PASSWORD = "correct horse battery staple fixed-test-pw-1"


def _credentials() -> dict[str, str]:
    return {
        "email": f"mfa-{uuid.uuid4().hex[:10]}@example.test",
        "password": _MFA_TEST_PASSWORD,
    }


def _register_and_login(client: TestClient):  # noqa: ANN201
    """T12.4.4: register no longer opens a session -- every test below that just wants an
    AUTHENTICATED ordinary-user client registers, then logs in, and uses the LOGIN
    response's cookies (not register's)."""
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return login


def _register_and_login_with_email(client: TestClient) -> tuple[str, object]:
    """Same as ``_register_and_login`` but also returns the account's email -- the DEBT-051
    re-enrolment tests below need it to look the account's ``UserMfa``/recovery-code rows up
    directly in the database."""
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    return creds["email"], login


def _login_as_admin(
    db_engine: Engine, client: TestClient, *, mfa_enrolled: bool = False
) -> tuple[str, dict[str, str]]:
    """Creates a FRESH admin account (the bootstrap CLI, T12.3.3 -- no API path does this),
    logs in through the normal endpoint and returns (password, csrf headers).

    T15.24.1: ``mfa_enrolled=False`` (the default, pre-block behaviour) is for a caller that
    enrols MFA itself right afterwards (first-time enrolment through the real route).
    ``mfa_enrolled=True`` is for a caller that wants "a real, WORKING admin session that has
    not freshly stepped up for admin-grade actions" (e.g. ``test_account_is_admin_is_200_
    for_an_admin_with_no_step_up_at_all``'s own docstring: "must say yes BEFORE any
    step-up") WITHOUT enrolling itself -- MFA is enrolled DIRECTLY in the DB
    (``ensure_mfa_enrolled``, same test-harness convention as ``conftest.
    cookie_auth_headers``) and the resulting session's login-time proof is stamped DECAYED
    (``set_mfa_verified``, ``now`` in the past) rather than never -- the login-MFA gate
    (never decays) passes, and only the admin step-up check (which DOES decay after
    ``MFA_STEP_UP_TTL_MINUTES``) still refuses a route that needs it, exactly as before this
    block. An admin that never enrolled MFA at all would instead be stuck in the
    forced-enrolment gate (every route refused, not just admin-grade ones) -- a different
    state than either of these two callers wants."""
    email = f"admin-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(db_engine) as session:
        user = create_admin(session, email, password)
        if mfa_enrolled:
            from conftest import ensure_mfa_enrolled

            ensure_mfa_enrolled(session, user.id)
        session.commit()
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    if mfa_enrolled:
        raw = login.cookies.get(SESSION_COOKIE_NAME)
        assert raw
        with Session(db_engine) as session:
            set_mfa_verified(
                session, raw, now=_utc_now() - _timedelta(minutes=_STEP_UP_TTL_MINUTES + 1)
            )
            session.commit()
    return password, _csrf_header(login)


def test_enroll_returns_a_secret_and_a_provisioning_uri(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    assert enroll.status_code == 200
    body = enroll.json()
    assert len(body["secret"]) >= 16
    assert body["provisioning_uri"].startswith("otpauth://totp/")


def test_auth_me_returns_the_accounts_own_mfa_enabled_flag(api_env: Engine) -> None:
    """DA-13-F2-1: a direct, targeted unit test for ``/auth/me``'s own ``mfa_enabled`` --
    ``false`` for a brand-new account, ``true`` after enrol+confirm, through the REAL route
    (never a direct ``UserMfa`` read) -- and never another account's value, proven through a
    second, fully independent client/session (no shared cookie jar)."""
    client = _client()
    register = _register_and_login(client)

    before = client.get("/auth/me")
    assert before.status_code == 200
    assert before.json()["mfa_enabled"] is False

    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200

    after = client.get("/auth/me")
    assert after.status_code == 200
    assert after.json()["mfa_enabled"] is True

    other_client = _client()
    _register_and_login(other_client)
    other_me = other_client.get("/auth/me")
    assert other_me.status_code == 200
    assert other_me.json()["mfa_enabled"] is False  # never the first account's own true


def test_confirm_with_a_wrong_code_fails_and_mfa_stays_disabled(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": "000000"},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 400
    assert enroll.status_code == 200  # sanity: enrolment itself succeeded


def test_confirm_with_the_right_code_enables_mfa_and_returns_recovery_codes(
    api_env: Engine,
) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200
    codes = confirm.json()["recovery_codes"]
    assert len(codes) == 10
    assert len({c.replace("-", "") for c in codes}) == 10  # all distinct


def test_step_up_with_a_valid_totp_code_rotates_the_session_and_sets_mfa_verified(
    api_env: Engine,
) -> None:
    client = _client()
    register = _register_and_login(client)
    old_cookie = register.cookies.get(SESSION_COOKIE_NAME)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    code = pyotp.TOTP(secret).now()
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )

    step_up = client.post(
        "/account/mfa/step-up",
        json={"code": _next_code(secret)},
        headers=_csrf_header(register),
    )
    assert step_up.status_code == 200
    new_cookie = step_up.cookies.get(SESSION_COOKIE_NAME)
    assert new_cookie and new_cookie != old_cookie

    # The OLD session id is gone (rotate() deletes it) -- it must not authenticate any more.
    # A FRESH client presents it: reusing ``client`` (whose jar now holds the NEW, valid
    # cookie) and overriding via ``cookies={...}`` is a test-client artefact, not a
    # server-side property -- see ``test_an_unknown_cookie_is_rejected``'s docstring in
    # ``test_auth_cookies.py`` (deps-cve-transformers fix round 1, 2026-12-22) for the full
    # httpx/httpx2 root cause.
    stale_client = _client()
    stale = stale_client.get("/auth/me", cookies={SESSION_COOKIE_NAME: old_cookie})
    assert stale.status_code == 401


def test_step_up_with_an_invalid_code_is_rejected(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    step_up = client.post(
        "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 403


def test_an_alerts_failure_never_changes_the_mfa_step_up_outcome(
    api_env: Engine, db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-15-H-alerts-fix-1, updated for T15.11.1 (block 15-H-mfa): the
    ``record_security_event_safe`` call this test exercises now lives inside
    ``rag_app.mfa.record_mfa_failure``, called by ``rag_app.api.admin.mfa_step_up``'s
    failure branch, and -- same conditional shape as ``rag_app.lockout.record_failed_
    login``'s own ``account_lockout`` alert -- it only fires on the ONE attempt that
    actually SETS the lockout, never on every mere failure. Drives
    ``MFA_LOCKOUT_THRESHOLD`` harmless failures first (none of which reach the alert call
    at all), then the locking attempt, which is the only one that reaches the
    (monkeypatched, raising) alert and shares the SAME session/transaction as the
    ``EVENT_MFA_STEPUP_FAILURE`` audit row written immediately before it. Forcing the
    underlying ``record_security_event`` to raise must NOT turn this routine 403 into an
    unhandled 500, and must NOT roll back the audit row or the session's own commit --
    the SAVEPOINT isolates the alert write alone."""
    from rag_app.mfa import MFA_LOCKOUT_THRESHOLD

    monkeypatch.setattr(
        "rag_app.alerts.events.record_security_event",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom: simulated alerts failure")),
    )
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    for _ in range(MFA_LOCKOUT_THRESHOLD):
        free_attempt = client.post(
            "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(register)
        )
        assert free_attempt.status_code == 403

    with db_engine.connect() as conn:
        before_audit = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = 'mfa_stepup_failure'")
        ).scalar_one()

    step_up = client.post(
        "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(register)
    )
    # Outcome unchanged: still a routine 403, never an unhandled 500 -- this IS the
    # locking attempt, the only one that reaches record_security_event_safe.
    assert step_up.status_code == 403

    with db_engine.connect() as conn:
        after_audit = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = 'mfa_stepup_failure'")
        ).scalar_one()
    # The audit row (written in the SAME session, BEFORE the failing alert call) was still
    # committed -- the alerts failure never rolled back the caller's own transaction.
    assert after_audit - before_audit == 1


# --- secrag_mfa_step_up_total: driven through the real route, not called directly ---------


def test_step_up_failure_increments_the_mfa_step_up_metric(api_env: Engine) -> None:
    """DA-13-A-3: ``secrag_mfa_step_up_total`` (``rag_app.api.admin.mfa_step_up``) is wired
    at its real call site but, before this test, was only ever exercised by calling the
    metric directly (``test_metrics.py``). Drives the real ``/account/mfa/step-up`` route
    with a wrong code and proves the ``result="failure"`` counter actually increments."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    before = metrics.MFA_STEP_UP_TOTAL.labels(result="failure")._value.get()
    step_up = client.post(
        "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 403
    after = metrics.MFA_STEP_UP_TOTAL.labels(result="failure")._value.get()
    assert after == before + 1


def test_step_up_success_increments_the_mfa_step_up_metric(api_env: Engine) -> None:
    """Same reasoning as the failure case above, for the ``result="success"`` label."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    before = metrics.MFA_STEP_UP_TOTAL.labels(result="success")._value.get()
    step_up = client.post(
        "/account/mfa/step-up",
        json={"code": _next_code(secret)},
        headers=_csrf_header(register),
    )
    assert step_up.status_code == 200
    after = metrics.MFA_STEP_UP_TOTAL.labels(result="success")._value.get()
    assert after == before + 1


def test_step_up_requires_mfa_to_be_enabled_first(api_env: Engine) -> None:
    """T15.24.1: an account with no enabled UserMfa record never reaches `/account/mfa/
    step-up`'s own body at all any more -- `get_current_user`'s forced-enrolment gate
    refuses it first (403 "MFA enrolment required"), not the route's own 400."""
    client = _client()
    register = _register_and_login(client)
    step_up = client.post(
        "/account/mfa/step-up", json={"code": "123456"}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 403
    assert step_up.json()["detail"] == "MFA enrolment required"


def test_a_recovery_code_steps_up_and_is_then_single_use(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    recovery_code = confirm.json()["recovery_codes"][0]

    first = client.post(
        "/account/mfa/step-up", json={"code": recovery_code}, headers=_csrf_header(register)
    )
    assert first.status_code == 200

    # The session rotated, so the CSRF cookie did too -- re-present it to isolate the
    # recovery code's single-use behaviour from an unrelated CSRF failure.
    second = client.post(
        "/account/mfa/step-up", json={"code": recovery_code}, headers=_csrf_header(first)
    )
    assert second.status_code == 403


# --- DEBT-051/DEC-041: re-enrolling an ALREADY-ENABLED record needs proof of the current
# factor (a session cookie + CSRF token alone is not enough) ------------------------------


def test_reenrolling_an_enabled_account_without_proof_is_rejected_and_nothing_changes(
    api_env: Engine, db_engine: Engine
) -> None:
    """Negative control (DEC-041): the exact gap a stolen session could abuse. A session
    cookie + CSRF token alone -- no TOTP code, no recovery code -- must NOT be enough to
    replace an already-enabled account's secret or wipe its recovery codes."""
    client = _client()
    email, register = _register_and_login_with_email(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200

    with Session(db_engine) as session:
        user_id = session.query(User).filter(User.email == email).one().id
        before = session.get(UserMfa, user_id)
        before_secret = before.secret_encrypted
        before_codes = sorted(
            row.code_hash
            for row in session.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id)
        )
        assert before_codes  # sanity: confirm really did create 10 codes

    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 403

    with Session(db_engine) as session:
        after = session.get(UserMfa, user_id)
        after_codes = sorted(
            row.code_hash
            for row in session.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id)
        )
    assert after.enabled is True
    assert after.secret_encrypted == before_secret
    assert after_codes == before_codes


def test_reenrolling_an_enabled_account_with_a_wrong_totp_code_is_rejected(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": "000000"},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 403


def test_reenrolling_an_enabled_account_with_a_valid_totp_code_succeeds(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    old_secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(old_secret).now()},
        headers=_csrf_header(register),
    )

    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": _next_code(old_secret)},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 200
    assert reenroll.json()["secret"] != old_secret


def test_reenrolling_an_enabled_account_with_a_valid_recovery_code_succeeds(
    api_env: Engine,
) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    recovery_code = confirm.json()["recovery_codes"][0]

    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": recovery_code},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 200
    assert reenroll.json()["secret"] != secret


def test_reenrolling_with_an_already_used_recovery_code_is_rejected(api_env: Engine) -> None:
    """The code was already claimed (by a step-up elsewhere) -- it must not ALSO work as
    proof for a re-enrolment: ``claim_recovery_code``'s atomic ``UPDATE ... WHERE used_at IS
    NULL`` (X10) never matches an already-used row."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    recovery_code = confirm.json()["recovery_codes"][0]

    step_up = client.post(
        "/account/mfa/step-up", json={"code": recovery_code}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 200  # consumes the code; session/CSRF rotated

    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": recovery_code},
        headers=_csrf_header(step_up),
    )
    assert reenroll.status_code == 403


def test_first_time_enrolment_still_works_without_any_code(api_env: Engine) -> None:
    """DEC-041: the proof requirement only applies to an already-ENABLED record -- a brand
    new account (no record at all) still enrols with nothing but an authenticated session,
    exactly as before this fix."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    assert enroll.status_code == 200
    assert len(enroll.json()["secret"]) >= 16


def test_reenroll_failure_increments_the_mfa_reenroll_metric(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    before = metrics.MFA_REENROLL_TOTAL.labels(result="failure")._value.get()
    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": "000000"},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 403
    after = metrics.MFA_REENROLL_TOTAL.labels(result="failure")._value.get()
    assert after == before + 1


def test_reenroll_success_increments_the_mfa_reenroll_metric(api_env: Engine) -> None:
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    before = metrics.MFA_REENROLL_TOTAL.labels(result="success")._value.get()
    reenroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD, "code": _next_code(secret)},
        headers=_csrf_header(register),
    )
    assert reenroll.status_code == 200
    after = metrics.MFA_REENROLL_TOTAL.labels(result="success")._value.get()
    assert after == before + 1


def test_concurrent_claims_of_the_same_recovery_code_let_exactly_one_through(
    db_engine: Engine,
) -> None:
    """DA-12bA-3 / X10 (docs/security/THREAT_MODEL.md "X10", REC-04): ``claim_recovery_code``
    is a SINGLE ``UPDATE ... WHERE used_at IS NULL`` statement, so N threads racing to claim
    the SAME recovery code get exactly one success, whatever the DB's scheduling -- never
    two. Calls the exact production function at the DB level (own ``Session`` per thread,
    each committing), deliberately bypassing ``/account/mfa/step-up``: going through the
    HTTP endpoint entangles the result with session-rotation side effects (the winning call
    deletes/replaces the session row, which can turn a losing thread's own
    ``get_current_user`` into a 401 instead of a clean "claim failed")."""
    code = "concurrent-recovery-code"
    with Session(db_engine) as session:
        user = User(
            email=f"mfa-race-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(MfaRecoveryCode(user_id=user.id, code_hash=hash_recovery_code(code)))
        session.commit()
        user_id = user.id

    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bool] = []
    lock = threading.Lock()

    def claim() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            claimed = claim_recovery_code(session, user_id, code)
            session.commit()
        with lock:
            results.append(claimed)

    threads = [threading.Thread(target=claim) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert len(results) == thread_count
    assert results.count(True) == 1, "more than one thread claimed the same recovery code"
    assert results.count(False) == thread_count - 1

    with Session(db_engine) as session:
        row = session.query(MfaRecoveryCode).filter(MfaRecoveryCode.user_id == user_id).one()
        assert row.used_at is not None


def test_claim_recovery_code_is_a_single_atomic_statement() -> None:
    """Cheap, deterministic companion to the threaded race test above (12b-A phase 2 note,
    the phase status notes): the DA-12bA-3 race only reproduces in ~1/30 runs of the threaded test
    (confirmed by temporarily reverting to a naive SELECT-then-UPDATE and looping the gate),
    so a future regression could easily slip through on a lucky run. This structural check
    is deterministic every single run: ``claim_recovery_code`` must issue exactly ONE
    ``session.execute`` call, and that statement must be the atomic conditional
    ``UPDATE ... WHERE used_at IS NULL`` -- never a separate SELECT (TOCTOU) feeding a later
    UPDATE."""
    source = inspect.getsource(claim_recovery_code)
    assert source.count("session.execute(") == 1, (
        "claim_recovery_code must issue exactly one DB statement (a single atomic UPDATE), "
        "not a SELECT followed by a separate UPDATE"
    )
    assert "update(MfaRecoveryCode)" in source
    assert (
        "MfaRecoveryCode.used_at.is_(None)" in source
    ), "the UPDATE must be conditional on used_at IS NULL"
    assert (
        "select(" not in source and "session.query(" not in source and "session.get(" not in source
    )


# --- /admin/ping: permission map + MFA step-up, end to end ----------------------------------


def test_an_ordinary_user_gets_403_on_admin_ping(api_env: Engine) -> None:
    client = _client()
    _register_and_login(client)
    assert client.get("/auth/me").status_code == 200  # sanity: the user IS authenticated
    response = client.get("/admin/ping")
    assert response.status_code == 403


def test_an_admin_without_mfa_stepup_gets_403_on_admin_ping(
    api_env: Engine, db_engine: Engine
) -> None:
    client = _client()
    _login_as_admin(db_engine, client, mfa_enrolled=True)
    response = client.get("/admin/ping")
    assert response.status_code == 403


def test_a_stepped_up_admin_gets_200_on_admin_ping(api_env: Engine, db_engine: Engine) -> None:
    client = _client()
    _password, csrf = _login_as_admin(db_engine, client)
    enroll = client.post("/account/mfa/enroll", json={"current_password": _password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _password, "code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )
    step_up = client.post("/account/mfa/step-up", json={"code": _next_code(secret)}, headers=csrf)
    assert step_up.status_code == 200

    response = client.get("/admin/ping")
    assert response.status_code == 200
    assert response.json()["detail"] == "pong"


def test_no_session_at_all_gets_401_on_admin_ping(api_env: Engine) -> None:
    client = _client()
    assert client.get("/admin/ping").status_code == 401


# --- T15.2.10 (DEBT-055e): /account/is-admin, role only, no MFA required ------------------


def test_account_is_admin_is_200_for_an_admin_with_no_step_up_at_all(
    api_env: Engine, db_engine: Engine
) -> None:
    """The whole point: unlike /admin/ping, this must say yes BEFORE any step-up -- the
    frontend uses it to decide whether to show the button that LEADS to step-up."""
    client = _client()
    _login_as_admin(db_engine, client, mfa_enrolled=True)
    assert client.get("/account/is-admin").status_code == 200


def test_account_is_admin_is_403_for_an_ordinary_user(api_env: Engine) -> None:
    client = _client()
    _register_and_login(client)
    assert client.get("/account/is-admin").status_code == 403


def test_account_is_admin_is_401_with_no_session(api_env: Engine) -> None:
    client = _client()
    assert client.get("/account/is-admin").status_code == 401


# --- T15.2.7/DEBT-055b: the step-up decays after its TTL, end to end ----------------------


def test_admin_ping_403s_again_after_the_step_up_ttl_without_a_fresh_one(
    api_env: Engine, db_engine: Engine
) -> None:
    client = _client()
    _password, csrf = _login_as_admin(db_engine, client)
    enroll = client.post("/account/mfa/enroll", json={"current_password": _password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _password, "code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )
    step_up = client.post("/account/mfa/step-up", json={"code": _next_code(secret)}, headers=csrf)
    assert step_up.status_code == 200
    assert client.get("/admin/ping").status_code == 200  # fresh: still granted

    # Simulate the TTL elapsing by moving every session row's own `mfa_verified_at` into the
    # past -- the session itself (idle/absolute timeouts) stays untouched, only the step-up.
    decayed = _utc_now() - _timedelta(minutes=_STEP_UP_TTL_MINUTES + 1)
    with Session(db_engine) as session:
        session.execute(_sa_update(UserSession).values(mfa_verified_at=decayed))
        session.commit()

    response = client.get("/admin/ping")
    assert response.status_code == 403
    assert response.json()["detail"] == "MFA step-up required"
    # The session itself (cookie auth) still works -- only the elevated step-up decayed.
    assert client.get("/auth/me").status_code == 200


# --- T15.2.3 (DEBT-055 bundle, revoke on trust change): MFA re-enrolment ------------------


def test_reenrolling_mfa_revokes_every_other_session_but_keeps_this_one(
    api_env: Engine, db_engine: Engine
) -> None:
    email = f"reenroll-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(db_engine) as session:
        create_admin(session, email, password)

    client = _client()
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": password, "code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )

    # A SECOND device logs in as the same admin -- its session must be revoked once the
    # re-enrolment below proves possession of the current factor.
    other_client = _client()
    other_login = other_client.post("/auth/login", json={"email": email, "password": password})
    assert other_login.status_code == 200
    assert other_client.get("/auth/me").status_code == 200  # alive before the re-enrolment

    response = client.post(
        "/account/mfa/enroll",
        json={"current_password": password, "code": _next_code(secret)},
        headers=csrf,
    )
    assert response.status_code == 200
    # The CURRENT session (the one that just re-enrolled) still works...
    assert client.get("/auth/me").status_code == 200
    # ...but the OTHER device's session is gone.
    assert other_client.get("/auth/me").status_code == 401


def test_reenrolling_mfa_with_a_wrong_code_revokes_no_session(
    api_env: Engine, db_engine: Engine
) -> None:
    """The negative control: a FAILED re-enrolment attempt must not have any side effect on
    other sessions either (the revoke only follows a PROVEN re-enrolment, T15.2.3)."""
    email = f"reenroll-fail-{uuid.uuid4().hex[:10]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    with Session(db_engine) as session:
        create_admin(session, email, password)

    client = _client()
    login = client.post("/auth/login", json={"email": email, "password": password})
    csrf = _csrf_header(login)
    enroll = client.post("/account/mfa/enroll", json={"current_password": password}, headers=csrf)
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": password, "code": pyotp.TOTP(secret).now()},
        headers=csrf,
    )

    other_client = _client()
    other_login = other_client.post("/auth/login", json={"email": email, "password": password})
    assert other_login.status_code == 200

    bad = client.post(
        "/account/mfa/enroll", json={"current_password": password, "code": "000000"}, headers=csrf
    )
    assert bad.status_code == 403
    assert other_client.get("/auth/me").status_code == 200  # untouched


# --- T15.2.12/DEBT-052: TOTP anti-replay (claim_totp_step) --------------------------------


def test_confirming_enrolment_claims_the_totp_step_so_the_same_code_cannot_also_step_up(
    api_env: Engine,
) -> None:
    """DEBT-052's own example scenario: the SAME code used for one action (confirm) must
    not also work for a DIFFERENT action (step-up) a moment later, even though pyotp's own
    ``valid_window=1`` would still accept it on its own."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    code = pyotp.TOTP(secret).now()
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200

    step_up = client.post(
        "/account/mfa/step-up", json={"code": code}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 403


def test_the_same_totp_code_cannot_step_up_twice(api_env: Engine) -> None:
    """Negative control (sequential): a code that already stepped up once is refused the
    second time it is presented, even for the very same account/session lineage."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    code = _next_code(secret)
    first = client.post("/account/mfa/step-up", json={"code": code}, headers=_csrf_header(register))
    assert first.status_code == 200

    second = client.post("/account/mfa/step-up", json={"code": code}, headers=_csrf_header(first))
    assert second.status_code == 403


def test_a_fresh_code_at_the_next_time_step_after_a_claim_still_works(api_env: Engine) -> None:
    """Positive control: anti-replay only refuses the EXACT step already claimed -- the very
    next step's own (different) code still works normally."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    step_up = client.post(
        "/account/mfa/step-up", json={"code": _next_code(secret)}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 200


def test_a_code_from_step_n_minus_1_is_refused_after_step_n_was_claimed(
    api_env: Engine,
) -> None:
    """DA-15-B2 low-severity note: the tests above only cover the EXACT same step presented
    twice. This names the distinct (but already covered by construction, per
    ``test_claim_totp_step_is_a_single_atomic_statement``'s pinned WHERE clause) case of an
    OLDER step's own code, still within pyotp's own ``valid_window=1``, presented AFTER a
    NEWER step was already claimed -- refused because ``N-1 < N`` is false once ``N`` is
    already stored, not because it is literally the same code as any prior request."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    step_n_minus_1_code = pyotp.TOTP(secret).now()  # claims step N-1
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": step_n_minus_1_code},
        headers=_csrf_header(register),
    )
    assert confirm.status_code == 200

    step_n_code = _next_code(secret)  # claims step N
    step_up = client.post(
        "/account/mfa/step-up", json={"code": step_n_code}, headers=_csrf_header(register)
    )
    assert step_up.status_code == 200

    # Step N-1's own code presented again now that step N is already claimed.
    stale = client.post(
        "/account/mfa/step-up",
        json={"code": step_n_minus_1_code},
        headers=_csrf_header(step_up),
    )
    assert stale.status_code == 403


def test_confirm_with_an_already_claimed_step_says_so_distinctly_from_a_wrong_code(
    api_env: Engine,
) -> None:
    """DA-15-B2-2 fix: ``/account/mfa/confirm`` can tell "this code WAS correct but already
    claimed" apart from "this code never matched anything" for an already-authenticated
    session, without creating a guessing oracle (only a correct code ever reaches the first
    branch) -- the frontend hint (DA-15-B2-2) relies on this exact distinct detail string."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    code = pyotp.TOTP(secret).now()
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )

    replayed = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": code},
        headers=_csrf_header(register),
    )
    assert replayed.status_code == 400
    assert replayed.json()["detail"] == "code already used"

    wrong = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": "000000"},
        headers=_csrf_header(register),
    )
    assert wrong.status_code == 400
    assert wrong.json()["detail"] == "invalid code"


def test_step_up_with_an_already_claimed_step_says_so_distinctly_from_a_wrong_code(
    api_env: Engine,
) -> None:
    """Same distinction as the confirm test above, on ``/account/mfa/step-up``."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )

    code = _next_code(secret)
    first = client.post("/account/mfa/step-up", json={"code": code}, headers=_csrf_header(register))
    assert first.status_code == 200

    replayed = client.post("/account/mfa/step-up", json={"code": code}, headers=_csrf_header(first))
    assert replayed.status_code == 403
    assert replayed.json()["detail"] == "code already used"

    wrong = client.post(
        "/account/mfa/step-up", json={"code": "000000"}, headers=_csrf_header(first)
    )
    assert wrong.status_code == 403
    assert wrong.json()["detail"] == "invalid code"


def test_claim_totp_step_lets_exactly_one_concurrent_attempt_through(db_engine: Engine) -> None:
    """DEBT-052, same shape as REC-04's recovery-code race (X10): ``claim_totp_step`` is a
    SINGLE ``UPDATE ... WHERE last_totp_step IS NULL OR last_totp_step < :step`` statement,
    so N threads racing to claim the SAME time-step for the SAME account get exactly one
    success. Calls the production function directly at the DB level (own ``Session`` per
    thread, each committing) -- same reasoning as the recovery-code race test for bypassing
    the HTTP route."""
    with Session(db_engine) as session:
        user = User(
            email=f"totp-race-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserMfa(user_id=user.id, secret_encrypted=b"not-really-wrapped", enabled=True))
        session.commit()
        user_id = user.id

    step = 123456789
    thread_count = 8
    barrier = threading.Barrier(thread_count)
    results: list[bool] = []
    lock = threading.Lock()

    def claim() -> None:
        barrier.wait()
        with Session(db_engine) as session:
            claimed = claim_totp_step(session, user_id, step)
            session.commit()
        with lock:
            results.append(claimed)

    threads = [threading.Thread(target=claim) for _ in range(thread_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)

    assert len(results) == thread_count
    assert results.count(True) == 1, "more than one thread claimed the same TOTP step"
    assert results.count(False) == thread_count - 1

    with Session(db_engine) as session:
        row = session.get(UserMfa, user_id)
        assert row is not None and row.last_totp_step == step


def test_claim_totp_step_is_a_single_atomic_statement() -> None:
    """Deterministic companion to the threaded race test above (same reasoning as
    ``test_claim_recovery_code_is_a_single_atomic_statement``): ``claim_totp_step`` must
    issue exactly ONE ``session.execute`` call, and it must be the atomic conditional
    ``UPDATE`` -- never a separate SELECT (TOCTOU) feeding a later UPDATE."""
    source = inspect.getsource(claim_totp_step)
    assert source.count("session.execute(") == 1, (
        "claim_totp_step must issue exactly one DB statement (a single atomic UPDATE), not "
        "a SELECT followed by a separate UPDATE"
    )
    assert "update(UserMfa)" in source
    assert "UserMfa.last_totp_step.is_(None)" in source
    assert "UserMfa.last_totp_step < step" in source
    assert (
        "select(" not in source and "session.query(" not in source and "session.get(" not in source
    )


def test_verify_totp_code_with_step_matches_the_window_and_returns_the_matched_step() -> None:
    """Unit-level proof of the building block ``claim_totp_step`` is fed from: the current
    step's own code matches and returns ITS step number; a wrong code matches nothing."""
    secret = pyotp.random_base32()
    now = dt.datetime.now()
    totp = pyotp.TOTP(secret)
    current_step = totp.timecode(now)

    matched = verify_totp_code_with_step(secret, totp.at(now), for_time=now)
    assert matched == current_step

    next_code = totp.at(now, 1)
    matched_next = verify_totp_code_with_step(secret, next_code, for_time=now)
    assert matched_next == current_step + 1

    assert verify_totp_code_with_step(secret, "000000", for_time=now) is None
    assert verify_totp_code_with_step(secret, "not-digits", for_time=now) is None


def test_a_recovery_code_is_still_single_use_unaffected_by_totp_anti_replay(
    api_env: Engine,
) -> None:
    """Recovery codes go through the SEPARATE ``claim_recovery_code`` path -- DEBT-052 must
    not change their own, pre-existing single-use behaviour (REC-04)."""
    client = _client()
    register = _register_and_login(client)
    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": _MFA_TEST_PASSWORD},
        headers=_csrf_header(register),
    )
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"current_password": _MFA_TEST_PASSWORD, "code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(register),
    )
    recovery_code = confirm.json()["recovery_codes"][1]

    first = client.post(
        "/account/mfa/step-up", json={"code": recovery_code}, headers=_csrf_header(register)
    )
    assert first.status_code == 200
    second = client.post(
        "/account/mfa/step-up", json={"code": recovery_code}, headers=_csrf_header(first)
    )
    assert second.status_code == 403
