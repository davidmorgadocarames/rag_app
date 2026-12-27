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
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app import emailer
from rag_app.admin import create_admin
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import Department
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


def _client(*, preview_all: bool = False, raise_server_exceptions: bool = True) -> TestClient:
    app = create_app(preview_all=preview_all)
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL, raise_server_exceptions=raise_server_exceptions)


def _csrf_header(response: object) -> dict[str, str]:
    from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME

    token = response.cookies.get(CSRF_COOKIE_NAME)  # type: ignore[attr-defined]
    assert token
    return {CSRF_HEADER_NAME: token}


def _plain_user_headers(engine: Engine, *, email_prefix: str) -> tuple[uuid.UUID, dict[str, str]]:
    """A plain, non-admin user created directly in the database (bypassing register/login,
    T12.5.3 -- same shape as ``test_daily_cap.py``'s own ``_make_user``/``_auth``) with the
    cookie/CSRF headers a cookie-only client needs, returned explicitly rather than left in a
    shared TestClient cookie jar -- so two different users can be exercised by the SAME
    client in one test without one login overwriting the other's cookie."""
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey
    from rag_app.security import hash_password

    with Session(engine) as session:
        user = User(
            email=f"{email_prefix}-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery staple 9"),
            email_verified=True,
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
        user_id = user.id

    from conftest import cookie_auth_headers

    return user_id, cookie_auth_headers(engine, user_id)


def _department_id(engine: Engine, code: str = "engineering") -> str:
    """T21.1.4 (block 21-B): ``department_id`` is now mandatory on ``POST /admin/users``."""
    with Session(engine) as session:
        dept = session.scalar(select(Department).where(Department.code == code))
        assert dept is not None, f"seed department {code!r} missing"
        return str(dept.id)


def _admin_headers(db_engine: Engine) -> dict[str, str]:
    from conftest import ensure_mfa_enrolled

    with Session(db_engine) as session:
        user = create_admin(
            session,
            f"switches-enf-admin-{uuid.uuid4().hex[:10]}@example.test",
            "correct horse battery staple 9",
        )
        raw = create_session(session, user)
        ensure_mfa_enrolled(session, user.id)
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

    # T15.24.1: this test is about SUSPENSION, not MFA -- satisfy the login-MFA gate
    # directly in the DB (same test-harness convention as conftest.cookie_auth_headers) so
    # the probe below actually reaches the suspension check, not an earlier 403.
    from conftest import ensure_mfa_enrolled
    from rag_app.sessions import SESSION_COOKIE_NAME, set_mfa_verified

    raw = login.cookies.get(SESSION_COOKIE_NAME)
    assert raw
    with Session(db_engine) as session:
        ensure_mfa_enrolled(session, user_id)
        set_mfa_verified(session, raw)
        session.commit()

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
        json={
            "email": f"frozen-out-{uuid.uuid4().hex[:10]}@example.test",
            "department_id": _department_id(db_engine),
        },
    )
    assert response.status_code == 403
    assert "frozen" in response.text


def test_invite_creation_is_also_refused_while_frozen(db_engine: Engine) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.accounts_freeze_creation_id(), "accounts")

    response = client.post(
        "/admin/invites",
        headers=admin_headers,
        json={"department_id": _department_id(db_engine)},
    )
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


# --- chat: pause_all / pause_user (block 15-switches-wire, T15.14.1) ------------------------
#
# Fails against `4474739` (base_sha): `chat:pause_all`/`chat:pause_user:<id>` were stored and
# read-helper-tested (`test_switches_store.py`), but nothing on the real request path ever
# called `rag_app.switches.store.is_chat_paused_for` -- the ADR's own "self-reported
# boundaries" section said so explicitly.


class _FakeChatPipeline:
    """Stands in for ``answer_question_stream`` -- counts calls (= LLM calls it would make),
    same shape as ``test_daily_cap.py``'s own ``_FakePipeline`` -- so a chat request that
    gets PAST the pause dependency never needs a real Ollama."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, _session: Session, _question: str, **_kw: object) -> object:
        from rag_app.generation import Answer, StreamResult, StreamStage, StreamToken
        from rag_app.llm import Usage

        self.calls += 1
        yield StreamStage("generating")
        yield StreamToken("Use prepared statements.")
        yield StreamResult(Answer(text="Use prepared statements."), usage=Usage(10, 5))


def test_chat_pause_all_blocks_chat_stream_then_clearing_restores_it(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rag_app.api import conversations

    pipeline = _FakeChatPipeline()
    monkeypatch.setattr(conversations, "answer_question_stream", pipeline)
    client = _client()
    _user_id, headers = _plain_user_headers(db_engine, email_prefix="chat-pause-all")

    before = client.post("/chat/stream", json={"question": "q"}, headers=headers)
    assert before.status_code == 200, before.text
    assert pipeline.calls == 1

    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.chat_pause_all_id(), "chat")

    # "Already-open session too" (brief): the SAME cookie/session used above, not a fresh
    # login -- proves a pause engaged mid-session blocks the very next request.
    blocked = client.post("/chat/stream", json={"question": "q"}, headers=headers)
    assert blocked.status_code == 503, blocked.text
    assert "paused" in blocked.text
    assert pipeline.calls == 1, "a paused request reached the pipeline (LLM)"

    clear = client.delete(f"/admin/switches/{store.chat_pause_all_id()}", headers=admin_headers)
    assert clear.status_code == 200, clear.text

    restored = client.post("/chat/stream", json={"question": "q"}, headers=headers)
    assert restored.status_code == 200, restored.text
    assert pipeline.calls == 2


def test_chat_pause_one_user_blocks_only_that_user(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Proves the "one user" half, not just "all": a DIFFERENT user's chat keeps working."""
    from rag_app.api import conversations

    pipeline = _FakeChatPipeline()
    monkeypatch.setattr(conversations, "answer_question_stream", pipeline)
    client = _client()
    target_id, target_headers = _plain_user_headers(db_engine, email_prefix="chat-pause-target")
    _other_id, other_headers = _plain_user_headers(db_engine, email_prefix="chat-pause-other")

    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.chat_pause_user_id(target_id), "chat")

    blocked = client.post("/chat/stream", json={"question": "q"}, headers=target_headers)
    assert blocked.status_code == 503, blocked.text

    still_works = client.post("/chat/stream", json={"question": "q"}, headers=other_headers)
    assert still_works.status_code == 200, still_works.text
    assert pipeline.calls == 1

    clear = client.delete(
        f"/admin/switches/{store.chat_pause_user_id(target_id)}", headers=admin_headers
    )
    assert clear.status_code == 200, clear.text


def test_chat_pause_all_also_blocks_the_dormant_stream_v2_start_route_in_preview_all(
    db_engine: Engine,
) -> None:
    """X13: a dormant feature's own security enforcement is never itself dormant. Checked in
    BOTH shapes (``docs/DORMANT_FEATURES.md``'s "two test shapes"): the prod shape never
    mounts this route at all, paused or not (no bypass of the "a dormant route does not
    exist" guarantee by toggling an unrelated switch); the preview-all shape mounts it and
    this block's own ``require_chat_not_paused`` still applies."""
    from rag_app.api.features import stream_v2

    client = _client(preview_all=True)
    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.chat_pause_all_id(), "chat")
    _user_id, headers = _plain_user_headers(db_engine, email_prefix="stream-v2-pause")

    response = client.post(stream_v2.CHAT_PATH, json={"question": "q"}, headers=headers)
    assert response.status_code == 503, response.text

    prod_client = _client()
    still_404 = prod_client.post(stream_v2.CHAT_PATH, json={"question": "q"}, headers=headers)
    assert still_404.status_code == 404

    clear = client.delete(f"/admin/switches/{store.chat_pause_all_id()}", headers=admin_headers)
    assert clear.status_code == 200, clear.text


def test_chat_pause_check_fails_closed_on_a_store_read_error(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security control (unlike ``email:pause_sends``, which fails open): an exception
    reading the switch propagates as a 500, never silently lets a chat turn through."""

    def _raise(*_a: object, **_k: object) -> bool:
        raise RuntimeError("store unreachable")

    from rag_app.api import deps

    monkeypatch.setattr(deps, "is_chat_paused_for", _raise)
    client = _client(raise_server_exceptions=False)
    _user_id, headers = _plain_user_headers(db_engine, email_prefix="chat-failclosed")

    response = client.post("/chat/stream", json={"question": "q"}, headers=headers)
    assert response.status_code == 500


# --- general: lockdown (admins only) (block 15-switches-wire, T15.14.1) ---------------------
#
# Fails against `4474739` (base_sha): same gap as chat above -- `general:lockdown` was stored
# and read-helper-tested but nothing on the real request path ever called
# `rag_app.switches.store.is_general_lockdown_active`.


def test_general_lockdown_blocks_every_declared_route_for_a_non_admin_but_not_an_admin(
    db_engine: Engine,
) -> None:
    """Route-walker style, same shape as ``test_auth_modes.py``'s own forced-password-change
    walker: a plain user is refused on EVERY ``DECLARED_PERMISSION_ROUTES`` entry this app
    actually mounts once ``general:lockdown`` is engaged -- including admin-grade ones (a
    plain user never reaches them anyway); the admin switches API itself stays reachable to
    an actual admin, so the lockdown can always be lifted."""
    from rag_app.authz import DECLARED_PERMISSION_ROUTES
    from rag_app.features import iter_routes

    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    client = TestClient(app, base_url=BASE_URL)
    admin_headers = _admin_headers(db_engine)
    _user_id, plain_headers = _plain_user_headers(db_engine, email_prefix="lockdown-plain")

    app_routes = {
        (method, route.path)
        for route in iter_routes(app)
        for method in getattr(route, "methods", None) or set()
    }

    _set_switch(client, admin_headers, store.general_lockdown_id(), "general")

    checked = 0
    for (method, path), _permission in DECLARED_PERMISSION_ROUTES.items():
        if (method, path) not in app_routes or "{" in path:
            continue
        response = client.request(method, path, headers=plain_headers)
        checked += 1
        assert response.status_code == 403, (method, path, response.text)
        assert response.json()["detail"] == "general lockdown is active", (method, path)
    assert checked >= 8, "the walker did not exercise enough routes -- did discovery break?"

    # The admin switches API itself (and the admin role generally) stays reachable.
    still_reachable = client.get("/admin/switches", headers=admin_headers)
    assert still_reachable.status_code == 200, still_reachable.text

    clear = client.delete(f"/admin/switches/{store.general_lockdown_id()}", headers=admin_headers)
    assert clear.status_code == 200, clear.text

    # Cleared: the same plain user's same declared route works again.
    restored = client.get("/me/features", headers=plain_headers)
    assert restored.status_code == 200, restored.text


def test_general_lockdown_blocks_a_non_admin_login_but_not_an_admin_login(
    db_engine: Engine,
) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine)

    plain_creds = {
        "email": f"lockdown-login-{uuid.uuid4().hex[:10]}@example.test",
        "password": "correct horse battery staple " + uuid.uuid4().hex[:6],
    }
    register = client.post("/auth/register", json=plain_creds)
    assert register.status_code == 202, register.text

    admin_email = f"lockdown-admin-{uuid.uuid4().hex[:10]}@example.test"
    admin_password = "correct horse battery staple 9"
    with Session(db_engine) as session:
        create_admin(session, admin_email, admin_password)
        session.commit()

    _set_switch(client, admin_headers, store.general_lockdown_id(), "general")

    blocked = client.post("/auth/login", json=plain_creds)
    assert blocked.status_code == 403
    assert "lockdown" in blocked.text

    admin_login = client.post(
        "/auth/login", json={"email": admin_email, "password": admin_password}
    )
    assert admin_login.status_code == 200, admin_login.text

    clear = client.delete(f"/admin/switches/{store.general_lockdown_id()}", headers=admin_headers)
    assert clear.status_code == 200, clear.text

    restored = client.post("/auth/login", json=plain_creds)
    assert restored.status_code == 200, restored.text


def test_health_and_readiness_stay_reachable_during_general_lockdown(db_engine: Engine) -> None:
    client = _client()
    admin_headers = _admin_headers(db_engine)
    _set_switch(client, admin_headers, store.general_lockdown_id(), "general")
    try:
        assert client.get("/health").status_code == 200
        assert client.get("/health/ready").status_code == 200
    finally:
        cleared = client.delete(
            f"/admin/switches/{store.general_lockdown_id()}", headers=admin_headers
        )
        assert cleared.status_code == 200, cleared.text


def test_general_lockdown_check_fails_closed_on_a_store_read_error(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Security control (same fail-closed contract as the pre-existing suspend check right
    next to it in ``get_current_user``): an exception reading the switch propagates as a
    500, never silently lets a locked-down caller through."""

    def _raise(*_a: object, **_k: object) -> bool:
        raise RuntimeError("store unreachable")

    from rag_app.api import auth

    monkeypatch.setattr(auth, "is_general_lockdown_active", _raise)
    client = _client(raise_server_exceptions=False)
    _user_id, headers = _plain_user_headers(db_engine, email_prefix="lockdown-failclosed")

    response = client.get("/me/features", headers=headers)
    assert response.status_code == 500
