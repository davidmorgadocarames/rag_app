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
that needs no live LLM.

**Fix round 1 (DA-reqpanel-wire-3):** one test per non-"ok" exit point ``_chat_events`` sets
in ``result_holder`` (blocked/key_unavailable/storage_failed/retrieval_failed/
generation_failed/interrupted) -- each reusing the exact same failure-injection technique
``test_chat_stream.py`` already proved for that failure (foreign-key-wrapped data key,
``_start_turn`` monkeypatched to raise, the closed-port Ollama's own real retrieval/
generation failure, a slow pipeline closed mid-stream), checked at the ``request_log`` row
level instead of the SSE error-event level."""

from __future__ import annotations

import datetime as dt
import inspect
import uuid
from collections.abc import Iterator
from typing import Any

import pyotp
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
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


def test_a_spray_guard_blocked_attempt_is_flagged_suspicious(api_env: Engine) -> None:
    """Fix round 1 (DA-reqpanel-wire-2): a DIFFERENT random email on every attempt (never
    the same one twice) so the per-EMAIL lockout branch above never fires -- this is purely
    the per-IP spray guard, bucketed by the client address alone (``rag_app.spray_guard``)."""
    from rag_app.spray_guard import SPRAY_GUARD_CAPACITY

    client = _client()

    def _attempt() -> Any:
        creds = {"email": f"reqlog-spray-{uuid.uuid4().hex[:10]}@example.test", "password": "no"}
        return client.post("/auth/login", json=creds)

    with Session(api_env) as session:
        before = request_log_store.list_requests(
            session, kind="login", result="invalid_credentials", limit=1000
        )

    # SPRAY_GUARD_CAPACITY free failures (still 401 -- the shared per-IP budget has not run
    # out yet), plus ONE more that exhausts it (429).
    for _ in range(int(SPRAY_GUARD_CAPACITY)):
        attempt = _attempt()
        assert attempt.status_code == 401, attempt.text
    blocked = _attempt()
    assert blocked.status_code == 429, blocked.text

    with Session(api_env) as session:
        after = request_log_store.list_requests(
            session, kind="login", result="invalid_credentials", limit=1000
        )
    new_rows = after[: len(after) - len(before)]  # newest first -- the ones THIS test added
    assert len(new_rows) == int(SPRAY_GUARD_CAPACITY) + 1
    assert new_rows[0].suspicion_reason == "ip_spray_blocked"  # the spray-blocked attempt
    assert all(r.suspicion_reason is None for r in new_rows[1:])  # every ordinary failure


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

    enroll = client.post(
        "/account/mfa/enroll",
        json={"current_password": creds["password"]},
        headers=_csrf_header(login),
    )
    assert enroll.status_code == 200
    secret = enroll.json()["secret"]
    confirm = client.post(
        "/account/mfa/confirm",
        json={"code": pyotp.TOTP(secret).now(), "current_password": creds["password"]},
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


def _make_chat_user(engine: Engine, *, foreign_key: bool = False) -> uuid.UUID:
    """``foreign_key`` wraps the data key with ANOTHER master key (the ``key_unavailable``
    case below) -- same technique as ``test_chat_stream.py``'s own ``_make_user``."""
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import UserKey
    from rag_app.security import hash_password

    if foreign_key:
        wrapped = Fernet(Fernet.generate_key()).encrypt(generate_user_key())
    else:
        wrapped = wrap_key(generate_user_key())
    with Session(engine) as session:
        user = User(
            email=f"reqlog-chat-{uuid.uuid4().hex[:10]}@example.test",
            password_hash=hash_password("correct horse battery"),
        )
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrapped))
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


# --- chat SSE non-"ok" exit points (fix round 1, DA-reqpanel-wire-3) -----------------------


def test_a_blocked_turn_writes_a_row_with_the_blocked_code(
    db_engine: Engine, chat_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real (non-fast-path) question: the daily cap is checked AFTER the fast-path
    short-circuit (``_reserve_stream_answer``'s own first check) -- a bare "hi?" would never
    reach the cap at all, same reasoning as ``test_daily_cap.py``'s own ``QUESTION``."""
    from conftest import cookie_auth_headers
    from rag_app.usage_cap import DAILY_CAP_CODE

    monkeypatch.setenv("DAILY_ANSWER_CAP", "1")
    with db_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO usage_daily (day, answers, tokens) VALUES (:d, 1, 0)"
                " ON CONFLICT (day) DO UPDATE SET answers = 1, tokens = 0"
            ),
            {"d": dt.datetime.now(dt.UTC).date()},
        )
    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post(
        "/chat/stream", json={"question": "How do I prevent SQL injection?"}, headers=headers
    )
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == DAILY_CAP_CODE
    assert rows[0].tokens is None


def test_a_key_unavailable_turn_writes_a_row_with_the_key_unavailable_result(
    db_engine: Engine, chat_client: Any
) -> None:
    from conftest import cookie_auth_headers

    user_id = _make_chat_user(db_engine, foreign_key=True)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post("/chat/stream", json={"question": "hi?"}, headers=headers)
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "key_unavailable"
    assert rows[0].tokens is None


def test_a_storage_failure_writes_a_row_with_the_storage_failed_result(
    db_engine: Engine, chat_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from conftest import cookie_auth_headers
    from rag_app.api import conversations

    def _down(*_a: object, **_k: object) -> None:
        raise OperationalError("INSERT", {}, Exception("server closed the connection"))

    monkeypatch.setattr(conversations, "_start_turn", _down)
    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post("/chat/stream", json={"question": "hi?"}, headers=headers)
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "storage_failed"
    assert rows[0].tokens is None


def test_a_retrieval_failure_writes_a_row_with_the_retrieval_failed_result(
    db_engine: Engine, chat_client: Any
) -> None:
    """No monkeypatching needed: ``chat_env``'s own closed-port Ollama already fails a real
    (non-greeting) question at the ``retrieving`` stage -- same real failure
    ``test_chat_stream.py``'s ``test_an_embedding_failure_...`` relies on."""
    from conftest import cookie_auth_headers

    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post(
        "/chat/stream", json={"question": "How do I prevent SQL injection?"}, headers=headers
    )
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "retrieval_failed"
    # The turn never reached generation (no LLM call for the answer was ever made), so it is
    # now explicitly charged 0 -- correct, not a gap -- rather than left NULL (a `finally`-
    # based charge now covers this exit path too, unlike before).
    assert rows[0].tokens == 0


def test_a_generation_failure_writes_a_row_with_the_generation_failed_result(
    db_engine: Engine, chat_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retrieval monkeypatched to succeed (same technique as ``test_chat_stream.py``'s
    ``test_an_llm_failure_ends_with_an_error_event``) so the turn reaches ``generating``,
    where ``chat_env``'s own closed-port Ollama fails the real LLM call."""
    from conftest import cookie_auth_headers
    from rag_app import generation, reranking
    from rag_app.retrieval import RetrievedChunk

    chunk = RetrievedChunk(
        chunk_uid="reqlog-gen::0",
        heading="SQL Injection Prevention",
        text="Use prepared statements.",
        version="current",
        effective_date=None,
        score=1.0,
    )
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [chunk])
    monkeypatch.setattr(
        reranking.CrossEncoderReranker, "rerank", lambda _self, _q, chunks, _n: chunks
    )
    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post(
        "/chat/stream", json={"question": "How do I prevent SQL injection?"}, headers=headers
    )
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "generation_failed"
    # The LLM call for the answer was actually attempted (reached `_stream_answer_tokens`)
    # and failed before the provider ever reported real usage (the closed port refuses the
    # connection outright) -- this is exactly the "reached generation, got 0 real tokens"
    # case the estimate fallback covers, so the charged count is a non-zero approximation
    # (prompt chars/4 + the call's `max_tokens` bound), never left NULL.
    assert rows[0].tokens is not None
    assert rows[0].tokens > 0


# --- a turn whose answer already streamed before a LATER failure --------------------------


def test_a_groundedness_failure_after_the_answer_streamed_still_charges_real_tokens(
    db_engine: Engine, chat_client: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The documented gap (M1): the answer tokens are streamed before the groundedness
    check; a groundedness-call failure AFTER that (e.g. an Azure 429 with no retry) used to
    charge 0 against both the global counter and the per-user budget even though the client
    already received the whole answer. The fake pipeline fills `usage` with REAL numbers (as
    a completed generation call would) before raising, proving they are not discarded."""
    from conftest import cookie_auth_headers
    from rag_app.api import conversations
    from rag_app.generation import StreamStage, StreamToken
    from rag_app.llm import Usage
    from rag_app.token_budget import user_tokens_used_today

    def fails_after_answer_streamed(
        _session: Session, _question: str, *, usage: Usage | None = None, **_kw: Any
    ) -> Iterator[Any]:
        yield StreamStage("generating")
        if usage is not None:
            usage.add(Usage(prompt_tokens=120, completion_tokens=40))
        yield StreamToken(text="Use prepared statements.")
        yield StreamStage("checking")
        raise RuntimeError("simulated groundedness-call failure (e.g. an Azure 429)")

    monkeypatch.setattr(conversations, "answer_question_stream", fails_after_answer_streamed)
    user_id = _make_chat_user(db_engine)
    headers = cookie_auth_headers(db_engine, user_id)
    res = chat_client.post(
        "/chat/stream", json={"question": "How do I prevent SQL injection?"}, headers=headers
    )
    assert res.status_code == 200
    assert '"type": "error"' in res.text, res.text

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
        tokens_today = user_tokens_used_today(session, user_id)
    assert len(rows) == 1
    assert rows[0].result == "generation_failed"
    assert rows[0].tokens == 160  # 120 + 40, the REAL numbers the fake filled -- not 0
    assert tokens_today == 160  # the per-user daily budget was charged too


def test_a_disconnect_during_checking_still_charges_real_tokens(
    db_engine: Engine, chat_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same gap (M1), the client-disconnect variant: a client that reads the `token` events
    and goes away as soon as `stage: checking` arrives has received the whole answer, but
    used to be charged 0."""
    import json
    import time

    from rag_app.api import conversations
    from rag_app.api.schemas import ChatStreamRequest
    from rag_app.db.models import UserKey
    from rag_app.generation import StreamStage, StreamToken
    from rag_app.llm import Usage
    from rag_app.token_budget import user_tokens_used_today

    def fake_pipeline(
        _session: Session, _question: str, *, usage: Usage | None = None, **_kw: Any
    ) -> Iterator[Any]:
        yield StreamStage("generating")
        if usage is not None:
            usage.add(Usage(prompt_tokens=80, completion_tokens=30))
        yield StreamToken(text="Use prepared statements.")
        yield StreamStage("checking")
        time.sleep(5)

    monkeypatch.setattr(conversations, "answer_question_stream", fake_pipeline)
    user_id = _make_chat_user(db_engine)
    with Session(db_engine) as session:
        wrapped = (
            session.scalars(select(UserKey).where(UserKey.user_id == user_id)).one().wrapped_key
        )

    events = conversations._chat_events_with_metrics(
        user_id, bytes(wrapped), ChatStreamRequest(question="How do I prevent SQL injection?")
    )
    saw_checking = False
    for raw in events:
        payload = json.loads(raw[len("data: ") :])
        if payload.get("type") == "stage" and payload.get("stage") == "checking":
            saw_checking = True
            break
    assert saw_checking
    events.close()  # the client went away

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
        tokens_today = user_tokens_used_today(session, user_id)
    assert len(rows) == 1
    assert rows[0].result == "interrupted"
    assert rows[0].tokens == 110  # 80 + 30, the REAL numbers the fake filled -- not 0
    assert tokens_today == 110


def test_an_interrupted_turn_writes_a_row_with_the_interrupted_result(
    db_engine: Engine, chat_env: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Calls ``_chat_events_with_metrics`` directly (the generator ``chat_stream`` hands to
    the SSE response) and closes it after the first event -- the same "client went away"
    shape ``test_chat_stream.py``'s own ``test_a_client_that_goes_away_leaves_an_interrupted_
    marker`` drives through ``_chat_events``, one level further out so the ``finally`` that
    writes the ``request_log`` row (``_chat_events_with_metrics``, never ``_chat_events``
    itself) is actually under test."""
    import json
    import time

    from rag_app.api import conversations
    from rag_app.api.schemas import ChatStreamRequest
    from rag_app.db.models import UserKey
    from rag_app.generation import StreamStage

    def slow_pipeline(_session: Session, _question: str, **_kw: Any) -> Iterator[Any]:
        yield StreamStage("retrieving")
        time.sleep(5)

    monkeypatch.setattr(conversations, "answer_question_stream", slow_pipeline)
    user_id = _make_chat_user(db_engine)
    with Session(db_engine) as session:
        wrapped = (
            session.scalars(select(UserKey).where(UserKey.user_id == user_id)).one().wrapped_key
        )

    events = conversations._chat_events_with_metrics(
        user_id, bytes(wrapped), ChatStreamRequest(question="hi?")
    )
    first = json.loads(next(events)[len("data: ") :])
    assert first["type"] == "conversation"
    events.close()  # the client went away

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="chat", user_id=user_id)
    assert len(rows) == 1
    assert rows[0].result == "interrupted"
    # Disconnected before the pipeline even started (closed right after the first
    # "conversation" event) -- never reached generation, so still explicitly charged 0
    # (correct, not a gap), not left NULL now that every exit past turn-start is charged.
    assert rows[0].tokens == 0


# --- record_request_safe's own pool, under load (fix round 1, DA-reqpanel-wire-1) ----------


def test_record_request_safe_returns_quickly_when_its_own_pool_is_exhausted(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Holds every connection the dedicated log pool can give out (``_LOG_POOL_SIZE +
    _LOG_MAX_OVERFLOW``), then calls ``record_request_safe`` and times it: before this fix,
    ``_log_session_factory`` reused SQLAlchemy's QueuePool default (``timeout=30.0``), so
    this same scenario would take ~30 s -- a login/MFA/chat request stuck behind a log write
    for half a minute, exactly the DEC-129 "never slows a request" rule this row exists to
    uphold. The short ``pool_timeout`` means this now takes about 1 s; asserting well under
    that old 30 s bound is what proves the fix (and fails on the pre-fix code)."""
    import time

    from rag_app import metrics
    from rag_app.request_log import store as request_log_store_module

    monkeypatch.setattr(request_log_store_module, "_log_sessions", None)
    factory = request_log_store_module._log_session_factory()
    engine = factory.kw["bind"]
    held = [
        engine.connect()
        for _ in range(
            request_log_store_module._LOG_POOL_SIZE + request_log_store_module._LOG_MAX_OVERFLOW
        )
    ]
    try:
        before = metrics.REQUEST_LOG_WRITE_FAILED_TOTAL._value.get()
        start = time.perf_counter()
        request_log_store_module.record_request_safe(kind="reqlog_pool_test", result="ok")
        elapsed = time.perf_counter() - start
        after = metrics.REQUEST_LOG_WRITE_FAILED_TOTAL._value.get()
    finally:
        for conn in held:
            conn.close()

    assert elapsed < 5.0, f"record_request_safe blocked for {elapsed:.1f}s on an exhausted pool"
    assert after == before + 1

    with Session(db_engine) as session:
        rows = request_log_store.list_requests(session, kind="reqlog_pool_test", limit=10)
    assert rows == []  # the write never happened -- dropped, not delayed-then-written
