"""Log hygiene (T11.2.15, R6-5): no log record carries an e-mail address or a token.

- The emailer never logs the address or the verification link (it holds a live token).
- uvicorn's access log never shows query strings (``/auth/verify?token=…``): the
  ``AccessLogRedactor`` filter, installed by ``create_app``.
- Database errors never render bound parameters (``hide_parameters``), so a traceback of a
  failed INSERT into ``users`` does not print the e-mail.
- The whole auth flow, served by a **real uvicorn server** (its real access and error
  loggers, plus SQLAlchemy's statement log switched on), leaves no e-mail, password,
  verification token or access token in any record.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from rag_app.csrf import CSRF_COOKIE_NAME
from rag_app.logsafe import REDACTED, AccessLogRedactor, install_log_redaction, redact_query
from rag_app.sessions import SESSION_COOKIE_NAME

# --- helpers ------------------------------------------------------------------------------


class _Collect(logging.Handler):
    """Keeps every record it sees, fully rendered (message + traceback)."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []
        self.rendered: list[str] = []
        self.setFormatter(logging.Formatter("%(name)s %(levelname)s %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)
        self.rendered.append(self.format(record))


def _uvicorn_access_record(path: str) -> logging.LogRecord:
    """A record shaped exactly like uvicorn's access log line (httptools/h11 protocols)."""
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        0,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:50000", "GET", path, "1.1", 200),
        None,
    )


def _remove_redactors() -> None:
    access = logging.getLogger("uvicorn.access")
    for f in [f for f in access.filters if isinstance(f, AccessLogRedactor)]:
        access.removeFilter(f)


def _leaks(rendered: list[str], secrets: list[str]) -> list[str]:
    return [line for line in rendered for secret in secrets if secret and secret in line]


def _cookie_value(set_cookie_lines: list[str], name: str) -> str:
    """The raw value of cookie ``name`` out of a list of ``Set-Cookie`` response headers
    (there are usually two in this file: the session cookie and the CSRF one), or ``""``."""
    for line in set_cookie_lines:
        key, _, value = line.split(";", 1)[0].strip().partition("=")
        if key == name:
            return value
    return ""


def _cookie_header(set_cookie_lines: list[str], *names: str) -> str:
    """T12.5.3: a raw ``Cookie`` request-header value carrying the named cookies, the way a
    real browser (or, since T12.5.3, the only way left to authenticate at all) would send
    them back."""
    return "; ".join(f"{name}={_cookie_value(set_cookie_lines, name)}" for name in names)


# --- unit: emailer, redactor, engine ------------------------------------------------------


def test_emailer_without_smtp_logs_neither_address_nor_link(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from rag_app.emailer import send_verification_email

    monkeypatch.setenv("SMTP_HOST", "")
    token = "raw-verification-token-" + uuid.uuid4().hex
    with caplog.at_level(logging.DEBUG):
        send_verification_email("alice.leak@example.test", token)
    assert caplog.records, "the missing SMTP configuration is still reported"
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "alice.leak" not in text and "example.test" not in text
    assert token not in text and "/auth/verify" not in text


@pytest.mark.live_db_optional
def test_emailer_with_an_unreachable_smtp_host_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """T12.1.11: Mailpit's `depends_on` only waits for "started", not healthy (it has no
    healthcheck) -- a transient connection failure right after `docker compose up` must
    never turn register/resend-verification into a 500. Old code (no try/except around
    smtplib) propagated this exception straight out of send_verification_email.

    ``live_db_optional`` (DA-B-3 exemption, 15-C2; block 15-switches-be): `_send` now also
    checks the `email:pause_sends` switch (`rag_app.emailer._email_sending_paused`), which
    opens its own short-lived connection against whatever `DATABASE_URL` currently
    resolves to -- genuinely reachable when this file happens to run with the gate's
    stack/ambient `DATABASE_URL` already up (e.g. after an earlier `db-tests`-style step in
    the SAME `--full` run, DEBT-076's own precedent for this exact ambient-env-var shape),
    "down"/unreachable otherwise (plain `--fast`/CI). Either way this test's own assertion
    (SMTP unreachable -> no exception, "SMTP error" in the log) holds identically -- a
    read-only, outcome-independent check, the same shape
    `test_every_health_probe_answers_within_budget` already established for this
    exemption."""
    import socket

    from rag_app.emailer import send_verification_email

    with socket.socket() as probe:  # a guaranteed-unused loopback port, nothing listens there
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("SMTP_PORT", str(port))
    token = "raw-verification-token-" + uuid.uuid4().hex
    with caplog.at_level(logging.DEBUG):
        send_verification_email("carol.leak@example.test", token)  # must not raise
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "SMTP error" in text
    assert "carol.leak" not in text and "example.test" not in text
    assert token not in text and "/auth/verify" not in text


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/health", "/health"),
        # T12.4.5: /auth/verify is a POST (body token) now, not a GET query param -- the
        # generic query-string redactor itself still has to work on ANY route that happens
        # to carry a token in its query string (e.g. a future one, or a stray client bug),
        # so this case keeps exercising it against a synthetic path, not a route that still
        # behaves this way in production.
        ("/some-route?token=abc", f"/some-route?token={REDACTED}"),
        ("/x?a=1&b=&c", f"/x?a={REDACTED}&b={REDACTED}&{REDACTED}"),
        ("/x?", f"/x?{REDACTED}"),
    ],
)
def test_redact_query(path: str, expected: str) -> None:
    assert redact_query(path) == expected


def test_the_access_log_filter_redacts_uvicorns_record_shape() -> None:
    record = _uvicorn_access_record("/some-route?token=SECRET-TOKEN")
    assert AccessLogRedactor().filter(record) is True  # never drops the line
    message = record.getMessage()
    assert "SECRET-TOKEN" not in message
    assert f'"GET /some-route?token={REDACTED} HTTP/1.1" 200' in message


def test_the_access_log_filter_redacts_a_preformatted_line() -> None:
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 0, "GET /some-route?token=SECRET 200", None, None
    )
    AccessLogRedactor().filter(record)
    assert "SECRET" not in record.getMessage()


def test_create_app_installs_the_redactor_once() -> None:
    from rag_app.api.app import create_app

    _remove_redactors()
    create_app()
    create_app()
    install_log_redaction()
    access = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, AccessLogRedactor) for f in access.filters) == 1


def test_database_errors_never_render_bound_parameters() -> None:
    from sqlalchemy import text

    from rag_app.db.session import make_engine

    engine = make_engine("sqlite://")
    email = "bob.leak@example.test"
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (email TEXT UNIQUE)"))
        conn.execute(text("INSERT INTO users VALUES (:e)"), {"e": email})
    with pytest.raises(IntegrityError) as caught, engine.begin() as conn:
        conn.execute(text("INSERT INTO users VALUES (:e)"), {"e": email})
    assert email not in str(caught.value)
    assert "hidden" in str(caught.value)


# --- a real uvicorn server ----------------------------------------------------------------


class _Server:
    def __init__(self, app_factory: Callable[[], Any]) -> None:
        import uvicorn

        # Same order as production: uvicorn configures logging, then imports/creates the app.
        self.config = uvicorn.Config(
            app_factory, factory=True, host="127.0.0.1", port=0, lifespan="off", access_log=True
        )
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> _Server:
        self.thread.start()
        deadline = time.monotonic() + 20
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.05)
        port = self.server.servers[0].sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"
        self.last_set_cookies: list[str] = []
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=20)

    def call(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        cookie: str | None = None,
        csrf: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """T12.5.3: no Bearer -- ``cookie`` is the raw ``Cookie`` header value (built by
        ``_cookie_header`` below from ``last_set_cookies``) and ``csrf`` the matching
        ``X-CSRF-Token``, for state-changing calls."""
        # urllib, not httpx: the client itself must not add log records of its own.
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-CSRF-Token"] = csrf
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as res:  # noqa: S310 - local test server
                self.last_set_cookies = res.headers.get_all("Set-Cookie") or []
                return res.status, json.loads(res.read() or b"{}")
        except urllib.error.HTTPError as err:
            self.last_set_cookies = err.headers.get_all("Set-Cookie") or []
            return err.code, json.loads(err.read() or b"{}")


@pytest.fixture()
def captured_logs() -> Iterator[_Collect]:
    """Every logger that can print in the API process, at DEBUG, incl. SQL statements."""
    handler = _Collect()
    _remove_redactors()  # only what the app under test installs may redact
    names = ["", "uvicorn", "uvicorn.access", "uvicorn.error", "sqlalchemy.engine"]
    saved = {n: (logging.getLogger(n).level, logging.getLogger(n).handlers[:]) for n in names}
    try:
        yield handler
    finally:
        for name, (level, handlers) in saved.items():
            logger = logging.getLogger(name)
            logger.setLevel(level)
            if handler in logger.handlers:
                logger.removeHandler(handler)
            for h in handlers:
                if h not in logger.handlers:
                    logger.addHandler(h)


def _attach(handler: _Collect) -> None:
    """After uvicorn's dictConfig (it replaces handlers on its own loggers)."""
    for name in ("", "uvicorn", "uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.addHandler(handler)
    logging.getLogger("").setLevel(logging.DEBUG)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.INFO)  # statement + params log


def test_uvicorn_access_log_never_shows_a_query_string(captured_logs: _Collect) -> None:
    from rag_app.api.app import create_app

    secret = "SECRET-" + uuid.uuid4().hex
    with _Server(create_app) as server:
        _attach(captured_logs)
        status, _ = server.call("GET", f"/health?token={secret}")
        assert status == 200
        time.sleep(0.2)
    access = [r for r in captured_logs.records if r.name == "uvicorn.access"]
    assert access, "the access log line is still written"
    assert f"/health?token={REDACTED}" in "\n".join(captured_logs.rendered)
    assert not _leaks(captured_logs.rendered, [secret])


@pytest.mark.db
def test_the_whole_auth_flow_logs_no_email_or_token(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch, captured_logs: _Collect
) -> None:
    from rag_app.api import auth
    from rag_app.api.app import create_app
    from rag_app.db.models import User, UserSession

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")  # the dev path that used to log the link
    monkeypatch.setenv("REQUIRE_EMAIL_VERIFICATION", "true")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")  # T15.9.1: reach register at all

    issued: list[str] = []
    real_generate = auth.generate_verification_token

    def _recording() -> str:
        issued.append(real_generate())
        return issued[-1]

    monkeypatch.setattr(auth, "generate_verification_token", _recording)

    email = f"carol.{uuid.uuid4().hex[:8]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    session_cookies: list[str] = []
    csrf_tokens: list[str] = []
    with _Server(create_app) as server:
        _attach(captured_logs)
        credentials = {"email": email, "password": password}
        # T12.4.4: a generic 202, no session/token on register any more -- same response
        # whether the address is brand new or already registered (no 409).
        status, body = server.call("POST", "/auth/register", credentials)
        assert status == 202
        assert "access_token" not in body
        assert server.call("POST", "/auth/register", credentials)[0] == 202
        assert server.call("POST", "/auth/login", {"email": email, "password": "wrong"})[0] == 401
        assert server.call("POST", "/auth/login", credentials)[0] == 403  # not verified yet
        # T12.4.4: resend is reached by email now, not by an authenticated session (the
        # account above has none).
        status, body = server.call("POST", "/auth/resend-verification", {"email": email})
        assert status == 200 and "verification_link" not in body  # T12.1.11: never in the response
        # T12.4.5: POST with the token in the body, not a GET query param.
        assert server.call("POST", "/auth/verify", {"token": "not-a-real-token"})[0] == 400
        assert server.call("POST", "/auth/verify", {"token": issued[-1]})[0] == 200
        status, body = server.call("POST", "/auth/login", credentials)
        assert status == 200
        assert "access_token" not in body  # T12.5.3: login no longer returns a token
        cookie = _cookie_header(server.last_set_cookies, SESSION_COOKIE_NAME, CSRF_COOKIE_NAME)
        csrf = _cookie_value(server.last_set_cookies, CSRF_COOKIE_NAME)
        session_cookies.append(_cookie_value(server.last_set_cookies, SESSION_COOKIE_NAME))
        csrf_tokens.append(csrf)
        # T15.24.1: this test is about log hygiene, not MFA -- satisfy the login-MFA gate
        # directly in the DB (same test-harness convention as conftest.cookie_auth_headers)
        # so /conversations below reaches its own handler, not an earlier 403. Looks the
        # user up BY THE SESSION ROW (``UserSession.user_id``, keyed off the cookie's own
        # hash -- the SAME lookup ``rag_app.sessions.authenticate`` does), never by email:
        # this whole block runs INSIDE the log-capture window, and a plain
        # ``User.email == email`` query would log the raw address as a bind parameter
        # (``db_engine`` has no ``hide_parameters``, unlike the app's own engine) -- found
        # failing this exact test for real while drafting this fix.
        from conftest import ensure_mfa_enrolled
        from rag_app.security import hash_token
        from rag_app.sessions import set_mfa_verified

        raw_session_cookie = session_cookies[-1]
        with Session(db_engine) as mfa_session:
            session_row = mfa_session.get(UserSession, hash_token(raw_session_cookie))
            assert session_row is not None
            mfa_secret = ensure_mfa_enrolled(mfa_session, session_row.user_id)
            set_mfa_verified(mfa_session, raw_session_cookie)
            mfa_session.commit()
        assert server.call("GET", "/auth/me", cookie=cookie)[0] == 200
        assert server.call("GET", "/conversations", cookie=cookie)[0] == 200
        # Security review 2026-12-22 M1: DELETE /account now needs the current password plus
        # a one-time TOTP/recovery code.
        import pyotp

        erasure_code = pyotp.TOTP(mfa_secret).now()
        erase_body = {"current_password": password, "code": erasure_code}
        assert server.call("DELETE", "/account", erase_body, cookie=cookie, csrf=csrf)[0] == 202
        assert server.call("GET", "/auth/me", cookie=cookie)[0] == 401
        assert server.call("POST", "/auth/login", {"email": email, "password": password})[0] == 401
        time.sleep(0.2)

    # The first register (new account) and resend-verification each issue one REAL token;
    # the second register (duplicate address, DA-12bB-1 cost-parity fix) also generates one
    # now -- the same DB-write-shaped attempt the first one made, discarded by the rollback
    # on the unique-index conflict, never stored or emailed. Three calls, not two.
    assert len(issued) == 3
    assert len(session_cookies) == 1 and session_cookies[0]  # only the final login opens one
    names = {r.name for r in captured_logs.records}
    assert "uvicorn.access" in names and "sqlalchemy.engine.Engine" in names  # really captured
    local_part = email.split("@", 1)[0]
    secrets = [email, local_part, password, erasure_code, *issued, *session_cookies, *csrf_tokens]
    assert not _leaks(captured_logs.rendered, secrets)

    # the erasure scrubbed the address, so nothing is left to leak later either
    with Session(db_engine) as session:
        assert session.query(User).filter(User.email == email).count() == 0


# --- DA-G2-1: a concurrent sign-up never leaks the address ----------------------------------


@pytest.mark.db
def test_a_racing_duplicate_sign_up_still_gets_the_generic_response_and_logs_no_email(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch, captured_logs: _Collect
) -> None:
    """Two registrations of one address at once (double click): both attempt the same
    insert (DA-12bB-1, no upfront existence check any more), the unique index rejects the
    second one. On Postgres the driver's message carries ``DETAIL: Key (email)=(…) already
    exists`` — it must end as the SAME generic 202 the "already exists" branch returns
    (T12.4.4, never a different response for the racing case), never a 500 whose traceback
    prints the address (SQLite's message has no value, so this runs on the real database)."""
    from sqlalchemy import create_engine, text

    from rag_app.api.app import create_app

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")  # T15.9.1: reach register at all

    email = f"dave.{uuid.uuid4().hex[:8]}@example.test"
    password = "correct horse battery staple " + uuid.uuid4().hex[:6]
    result: dict[str, Any] = {}
    with _Server(create_app) as server:
        _attach(captured_logs)
        # The test's own statements are logged too (sqlalchemy.engine at INFO): its engine
        # hides the bound values like the app's does, so only the app is under test.
        racer_engine = create_engine(db_engine.url, hide_parameters=True)
        with racer_engine.connect() as racer:
            # The other registration: its row is inserted but not committed yet, so the API's
            # SELECT does not see it and its INSERT waits on the unique index.
            racer.begin()
            racer.execute(
                text(
                    "INSERT INTO users (id, email, password_hash, email_verified)"
                    " VALUES (:i, :e, 'x', false)"
                ),
                {"i": uuid.uuid4(), "e": email},
            )
            call = threading.Thread(
                target=lambda: result.update(
                    r=server.call("POST", "/auth/register", {"email": email, "password": password})
                )
            )
            call.start()
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:  # wait until the API's INSERT is blocked
                waiting = racer.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
                        " AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()"
                    )
                ).scalar()
                if waiting:
                    break
                time.sleep(0.05)
            racer.commit()  # the other registration wins → unique violation in the API
            call.join(timeout=30)
        racer_engine.dispose()
        time.sleep(0.2)
    from rag_app.api.auth import GENERIC_REGISTER_MESSAGE

    status, body = result["r"]
    assert status == 202 and body == {"detail": GENERIC_REGISTER_MESSAGE}
    assert email not in json.dumps(body)
    assert not _leaks(captured_logs.rendered, [email, email.split("@", 1)[0]])
    with db_engine.begin() as conn:
        assert (
            conn.execute(text("SELECT count(*) FROM users WHERE email = :e"), {"e": email}).scalar()
            == 1
        )
        conn.execute(text("DELETE FROM users WHERE email = :e"), {"e": email})


def test_postgres_logs_no_detail_lines_locally() -> None:
    """DA-G2-1: the local and gate Postgres run with log_error_verbosity=terse (no DETAIL
    line with a key value in the server log); Azure gets the same in row 40 (runbook)."""
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    for compose in ("docker-compose.yml", "compose.gate.yml"):
        assert "log_error_verbosity=terse" in (root / compose).read_text(), compose


# --- T12.1.11: the verification link never travels in any API response, dev or prod --------


@pytest.mark.db
@pytest.mark.parametrize("env", ["dev", "prod"])
def test_resend_never_returns_a_verification_link(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch, env: str
) -> None:
    """Old behaviour (pre-T12.1.11): ENV=dev with no SMTP returned ``verification_link`` in
    the body, so the UI could offer a clickable link with no email sent at all. That branch
    is gone -- the link only ever reaches the user by email (Mailpit locally); this response
    never carries it, in dev or prod, with or without SMTP configured. T12.4.4: resend is
    reached by email now, not an authenticated session."""
    from fastapi.testclient import TestClient

    from rag_app.api.app import create_app
    from rag_app.crypto import generate_user_key, wrap_key
    from rag_app.db.models import User, UserKey

    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", env)
    monkeypatch.setenv("SMTP_HOST", "")
    raw_email = f"erin.{uuid.uuid4().hex[:8]}@example.test"
    with Session(db_engine) as session:
        user = User(email=raw_email, password_hash="x")
        session.add(user)
        session.flush()
        session.add(UserKey(user_id=user.id, wrapped_key=wrap_key(generate_user_key())))
        session.commit()
    client = TestClient(create_app())
    res = client.post("/auth/resend-verification", json={"email": raw_email})
    assert res.status_code == 200
    body = res.json()
    assert "verification_link" not in body
    assert "token" not in json.dumps(body) and body["detail"]
