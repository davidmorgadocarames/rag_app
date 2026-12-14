"""Request-log wiring into real request paths (T15.15.3, DEC-129, block reqpanel-wire).

``rag_app.request_log.store.record_request_safe`` is the failure-tolerant entry point every
real request path below calls (directly for login/MFA, through
``rag_app.assistant.core.record_chat_request`` for chat): metadata only -- never a prompt,
an answer or a citation -- proven the same structural way as ``test_request_log_store.py``'s
own tests; exactly ONE row per real request through the ACTUAL route (never called
directly, so the wiring itself is under test, not just the store); and a failing log write
never changes the outcome of the request it describes (DEC-129's own "a log write never
breaks or slows a request" rule).

Same cookie/CSRF/register-then-login harness as ``test_auth_cookies.py``/``test_mfa.py``;
the chat harness (closed-port Ollama, the exact-greeting fast path + its template fallback,
T14.2.2) is the same one ``test_chat_stream.py`` already uses -- a real ``/chat/stream`` turn
that needs no live LLM."""

from __future__ import annotations

import inspect
import uuid
from collections.abc import Iterator
from typing import Any

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME
from rag_app.db.models import User
from rag_app.lockout import LOCKOUT_THRESHOLD
from rag_app.mfa import MFA_LOCKOUT_THRESHOLD
from rag_app.request_log import store as request_log_store

pytestmark = [pytest.mark.db, pytest.mark.security]

BASE_URL = "https://testserver"


# --- login/MFA harness (same shape as test_auth_cookies.py / test_mfa.py) ------------------


@pytest.fixture()
def api_env(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Engine:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    # T15.9.1 (DEC-072): closed signup is AUTH_MODE's default -- this file lives at
    # `backend/tests/` (root), not under `backend/tests/security/`, so it does NOT get that
    # directory's own `_auth_allow_open_signup_by_default` autouse fixture; same narrowly
    # scoped local override `test_log_hygiene.py`/`test_risk.py`/`test_erasure.py` already
    # use, for the same reason (see that fixture's own docstring).
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    return db_engine


def _client() -> TestClient:
    from rag_app.api.app import create_app
    from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
    from rag_app.email_abuse import EmailAbuseLimiter
    from rag_app.risk import SignupTracker

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _csrf_header(response: Any) -> dict[str, str]:
    token = response.cookies.get(CSRF_COOKIE_NAME)
    assert token
    return {CSRF_HEADER_NAME: token}


def _credentials() -> dict[str, str]:
    return {
        "email": f"reqlog-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }


def _next_code(secret: str) -> str:
    """A code for the TOTP step AFTER ``.now()``'s -- same anti-replay-safe helper as
    ``test_mfa.py``'s own, needed whenever a test drives confirm then a separate step-up for
    the SAME secret."""
    import datetime as dt

    totp = pyotp.TOTP(secret)
    return str(totp.at(dt.datetime.now() + dt.timedelta(seconds=totp.interval)))


def _user_id_by_email(engine: Engine, email: str) -> uuid.UUID:
    with Session(engine) as session:
        return session.scalars(select(User).where(User.email == email)).one().id


# --- structural: no content-shaped parameter anywhere in the wiring ------------------------


def test_record_request_safe_has_no_content_shaped_parameter() -> None:
    params = set(inspect.signature(request_log_store.record_request_safe).parameters)
    assert params == {
        "kind",
        "result",
        "user_id",
        "latency_ms",
        "tokens",
        "suspicion_reason",
        "ip_hmac",
    }


def test_record_chat_request_has_no_content_shaped_parameter() -> None:
    from rag_app.assistant import core

    params = set(inspect.signature(core.record_chat_request).parameters)
    assert params == {"user_id", "result", "latency_ms", "tokens", "ip_hmac"}


# --- login ------------------------------------------------------------------------------


def test_a_successful_login_writes_exactly_one_content_free_request_log_row(
    api_env: Engine,
) -> None:
    client = _client()
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text

    user_id = _user_id_by_email(api_env, creds["email"])
    with Session(api_env) as session:
        rows = request_log_store.list_requests(session, kind="login", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "success"
    assert rows[0].suspicion_reason is None
    assert rows[0].ip_hmac is not None


def test_repeated_wrong_passwords_lock_the_account_and_only_the_locking_row_is_suspicious(
    api_env: Engine,
) -> None:
    client = _client()
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    user_id = _user_id_by_email(api_env, creds["email"])

    wrong = {"email": creds["email"], "password": "definitely-the-wrong-password"}
    # LOCKOUT_THRESHOLD free attempts, plus one more that SETS the lock -- all still 401
    # (rag_app.api.auth.login checks the lock at the START of the NEXT request only).
    for _ in range(LOCKOUT_THRESHOLD + 1):
        attempt = client.post("/auth/login", json=wrong)
        assert attempt.status_code == 401, attempt.text

    with Session(api_env) as session:
        # Scoped to THIS user_id, known the whole time: every failure above names it.
        before_locked = request_log_store.list_requests(
            session, kind="login", result="locked", limit=1000
        )

    locked_attempt = client.post("/auth/login", json=wrong)
    assert locked_attempt.status_code == 429

    with Session(api_env) as session:
        failures = request_log_store.list_requests(
            session, kind="login", result="invalid_credentials", user_id=user_id, limit=1000
        )
        after_locked = request_log_store.list_requests(
            session, kind="login", result="locked", limit=1000
        )
    assert len(failures) == LOCKOUT_THRESHOLD + 1
    assert all(r.suspicion_reason is None for r in failures)
    # The lockout row is keyed by email HMAC, not user_id (same enumeration-safe shape as
    # its own audit.EVENT_LOCKOUT row -- see rag_app.api.auth.login's own comment), so it is
    # identified by a before/after diff instead (same pattern as this suite's own
    # test_login_lockout_increments_the_metric_through_the_real_route).
    assert len(after_locked) - len(before_locked) == 1
    newest_locked = after_locked[0]  # list_requests orders newest first
    assert newest_locked.suspicion_reason == "repeated_failures"


def test_a_failing_request_log_write_still_serves_the_login_request(
    api_env: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "rag_app.request_log.store.record_request",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom: simulated request_log failure")),
    )
    client = _client()
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text  # the login itself is unaffected

    user_id = _user_id_by_email(api_env, creds["email"])
    with Session(api_env) as session:
        rows = request_log_store.list_requests(session, kind="login", user_id=user_id)
    assert rows == []  # the write genuinely failed, not silently succeeded some other way


# --- MFA step-up --------------------------------------------------------------------------


def test_mfa_step_up_outcomes_write_rows_with_suspicion_only_when_locked(
    api_env: Engine,
) -> None:
    client = _client()
    creds = _credentials()
    register = client.post("/auth/register", json=creds)
    assert register.status_code == 202, register.text
    login = client.post("/auth/login", json=creds)
    assert login.status_code == 200, login.text
    user_id = _user_id_by_email(api_env, creds["email"])

    enroll = client.post("/account/mfa/enroll", headers=_csrf_header(login))
    assert enroll.status_code == 200
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now()},
        headers=_csrf_header(login),
    )
    assert confirm.status_code == 200

    step_up = client.post(
        "/account/mfa/step-up", json={"code": _next_code(secret)}, headers=_csrf_header(login)
    )
    assert step_up.status_code == 200
    # T12.3.5: a SUCCESSFUL step-up rotates the session (and reissues the CSRF cookie) --
    # every call from here on must use THIS response's CSRF token, not the stale
    # pre-rotation one from `login` (a stale token fails CSRF validation before the route
    # body -- including the lockout counter -- ever runs, which would make every
    # "failure" below silently a CSRF 403 instead of a real one).
    csrf_headers = _csrf_header(step_up)

    # MFA_LOCKOUT_THRESHOLD free failures, plus ONE more that SETS the lock -- all still
    # 403 (the lock is only checked at the START of the NEXT request); same convention as
    # test_mfa.py's own test_an_alerts_failure_never_changes_the_mfa_step_up_outcome and
    # auth.login's own LOCKOUT_THRESHOLD + 1 pattern.
    for _ in range(MFA_LOCKOUT_THRESHOLD + 1):
        bad = client.post("/account/mfa/step-up", json={"code": "000000"}, headers=csrf_headers)
        assert bad.status_code == 403, bad.text
    locked = client.post("/account/mfa/step-up", json={"code": "000000"}, headers=csrf_headers)
    assert locked.status_code == 429, locked.text

    with Session(api_env) as session:
        rows = request_log_store.list_requests(session, kind="mfa", user_id=user_id, limit=50)
    by_result: dict[str, list[request_log_store.RequestLogRecord]] = {}
    for row in rows:
        by_result.setdefault(row.result, []).append(row)

    assert len(by_result["success"]) == 1
    assert by_result["success"][0].suspicion_reason is None
    assert len(by_result["failure"]) == MFA_LOCKOUT_THRESHOLD + 1
    assert all(r.suspicion_reason is None for r in by_result["failure"])
    assert len(by_result["locked"]) == 1
    assert by_result["locked"][0].suspicion_reason == "repeated_failures"


# --- chat -----------------------------------------------------------------------------------


@pytest.fixture()
def chat_env(monkeypatch: pytest.MonkeyPatch) -> str:
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("DATA_MASTER_KEY", key)
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("ENV", "dev")
    # Closed port -- a real ConnectError on anything that actually reaches the LLM; the
    # exact-greeting fast path below never needs to (it falls back to its own fixed
    # template on a generation failure, T14.2.2), so this turn still succeeds.
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    return key


@pytest.fixture()
def chat_client(chat_env: str) -> Iterator[Any]:
    from rag_app.api.app import create_app
    from rag_app.api.deps import get_rate_limiter
    from rag_app.ratelimit import RateLimiter

    app = create_app()
    app.dependency_overrides[get_rate_limiter] = lambda: RateLimiter(100_000, 1_000.0)
    yield TestClient(app)


def _make_chat_user(engine: Engine) -> uuid.UUID:
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"reqlog-chat-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        return user.id


def test_chat_stream_writes_exactly_one_content_free_row_per_turn(
    db_engine: Engine, chat_client: Any
) -> None:
    from conftest import cookie_auth_headers

    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post("/chat/stream", json={"question": "hi?"}, headers=headers)
    assert res.status_code == 200
    assert '"type": "done"' in res.text, res.text  # the turn actually succeeded

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    row = rows[0]
    assert row.result == "ok"
    assert row.ip_hmac is not None
    assert row.latency_ms is not None and row.latency_ms >= 0
    assert row.tokens is not None


def test_a_failing_request_log_write_still_serves_the_chat_request(
    db_engine: Engine, chat_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from conftest import cookie_auth_headers

    monkeypatch.setattr(
        "rag_app.request_log.store.record_request",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom: simulated request_log failure")),
    )
    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post("/chat/stream", json={"question": "hi?"}, headers=headers)
    assert res.status_code == 200
    assert '"type": "done"' in res.text, res.text  # the turn itself is unaffected

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert rows == []
