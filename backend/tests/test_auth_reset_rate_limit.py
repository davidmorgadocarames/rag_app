"""``POST /auth/reset`` rate limits: a per-client-IP bucket and a per-token-hash bucket
(``rag_app.api.auth.rate_limit_reset``), both checked before any token lookup, plus the
shared per-IP failure budget (``rag_app.spray_guard``) that a wrong token now feeds.

Before this change the route carried only ``require_origin``: one address could submit an
unbounded number of token guesses (each one a DB lookup), and many addresses could hammer
one token without limit.

The non-``db`` tests replace ``get_session`` with a fake whose token lookup always finds
nothing (a deterministic 400 "invalid or expired token"), so they exercise the limiter, not
the SQL. The ``db`` tests at the end run the real route against the harness database for the
paths that need a real token (successful reset, no token-existence oracle)."""

from __future__ import annotations

import datetime as dt
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from rag_app import metrics
from rag_app import ratelimit as ratelimit_module
from rag_app.api import auth
from rag_app.api.app import create_app
from rag_app.api.deps import (
    RATE_LIMIT_DEPENDENCIES,
    get_email_abuse_limiter,
    get_session,
    get_signup_tracker,
)
from rag_app.client_ip import CLIENT_IP_HEADER, sign_client_ip
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.ratelimit import RateLimiter
from rag_app.risk import SignupTracker
from rag_app.security import generate_verification_token, hash_token
from rag_app.sessions import SESSION_COOKIE_NAME

BASE_URL = "https://testserver"
CLIENT_IP_KEY = "k" * 36
PATH = "/auth/reset"
PASSWORD = "correct horse battery staple"
IP_CAP = 20
TOKEN_CAP = 5


@pytest.fixture(autouse=True)
def _no_live_database(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 429 synchronously writes a ``rate_limit_block`` audit row through its own engine
    built from ``DATABASE_URL`` (``rag_app.api.deps._record_rate_limit_block``). Non-``db``
    tests pin that URL to an unreachable address so the best-effort write fails closed
    instead of landing in whatever database happens to be up; ``db`` tests keep the harness
    URL the shared conftest already exported."""
    if request.node.get_closest_marker("db") is not None:
        return
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:x@127.0.0.1:1/x")


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("LOCKOUT_HMAC_SECRET", "l" * 48)
    monkeypatch.setenv("ENV", "dev")
    monkeypatch.setenv("SMTP_HOST", "")
    # The db tests create their account through the real register route.
    monkeypatch.setenv("AUTH_ALLOW_OPEN_SIGNUP", "true")
    # Distinct SIGNED client IPs per caller, resolved by the trusted helper (``_client_ip``).
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", CLIENT_IP_KEY)


def _fake_session() -> SimpleNamespace:
    return SimpleNamespace(
        execute=lambda *a, **k: SimpleNamespace(scalar_one_or_none=lambda: None),  # noqa: ARG005
        rollback=lambda: None,
    )


def _limiters(
    ip_cap: float = IP_CAP, token_cap: float = TOKEN_CAP
) -> tuple[RateLimiter, RateLimiter]:
    return RateLimiter(ip_cap, ip_cap / 3600), RateLimiter(token_cap, token_cap / 3600)


def _client(
    limiters: tuple[RateLimiter, RateLimiter] | None = None, *, fake_db: bool = True
) -> TestClient:
    app = create_app()
    # ONE pair shared by every request of this client (FastAPI caches a dependency per
    # request only), and never the process-wide singleton, so no other test's resets count.
    pair = limiters or _limiters()
    app.dependency_overrides[auth.get_reset_rate_limiters] = lambda: pair
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    if fake_db:
        app.dependency_overrides[get_session] = _fake_session
    return TestClient(app, base_url=BASE_URL)


def _signed(ip: str) -> dict[str, str]:
    return {CLIENT_IP_HEADER: sign_client_ip(CLIENT_IP_KEY, ip, "POST", PATH)}


def _token() -> str:
    return "guess-" + uuid.uuid4().hex


def _reset(client: TestClient, token: str, ip: str, password: str = PASSWORD) -> Any:
    return client.post(PATH, json={"token": token, "password": password}, headers=_signed(ip))


# --- wiring ---------------------------------------------------------------------------------


def test_reset_route_carries_the_rate_limit_dependency() -> None:
    """Fails on the old route, whose ``dependencies=`` held only ``require_origin``."""
    route = next(r for r in auth.router.routes if getattr(r, "path", None) == PATH)
    calls = {d.call for d in route.dependant.dependencies}
    assert auth.rate_limit_reset in calls
    assert auth.rate_limit_reset in RATE_LIMIT_DEPENDENCIES


def test_default_limiters_come_from_settings(env: None, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "_reset_rate_limiters", None)
    monkeypatch.setenv("RESET_RATE_LIMIT_IP_CAPACITY", "7")
    monkeypatch.setenv("RESET_RATE_LIMIT_TOKEN_CAPACITY", "3")
    ip_limiter, token_limiter = auth.get_reset_rate_limiters()
    assert (ip_limiter.capacity, token_limiter.capacity) == (7, 3)
    assert ip_limiter is not token_limiter
    assert auth.get_reset_rate_limiters() == (ip_limiter, token_limiter)  # one singleton


def test_settings_defaults_are_tight_and_positive() -> None:
    from rag_app.config import Settings

    fields = Settings.model_fields
    assert fields["reset_rate_limit_ip_capacity"].default == IP_CAP
    assert fields["reset_rate_limit_token_capacity"].default == TOKEN_CAP
    assert 0 < fields["reset_rate_limit_ip_refill_per_second"].default <= IP_CAP / 3600
    assert 0 < fields["reset_rate_limit_token_refill_per_second"].default <= TOKEN_CAP / 3600


# --- per-IP bucket ----------------------------------------------------------------------------


def test_under_the_limit_every_attempt_reaches_the_route(env: None) -> None:
    client = _client()
    statuses = [_reset(client, _token(), "203.0.113.1").status_code for _ in range(IP_CAP)]
    assert statuses == [400] * IP_CAP


def test_burst_over_the_ip_limit_gets_429_with_the_shared_body(env: None) -> None:
    """One address spraying DIFFERENT tokens: the per-IP bucket stops it at IP_CAP + 1, with
    the exact 429 body every other limiter returns."""
    client = _client()
    for _ in range(IP_CAP):
        assert _reset(client, _token(), "203.0.113.2").status_code == 400
    blocked = _reset(client, _token(), "203.0.113.2")
    assert blocked.status_code == 429
    assert blocked.json() == {"detail": "rate limit exceeded"}


def test_different_client_ips_have_independent_buckets(env: None) -> None:
    client = _client()
    for _ in range(IP_CAP + 1):
        _reset(client, _token(), "203.0.113.3")
    assert _reset(client, _token(), "203.0.113.3").status_code == 429
    assert _reset(client, _token(), "203.0.113.4").status_code == 400


def test_rotating_an_unsigned_or_forged_ip_header_does_not_buy_fresh_buckets(
    env: None,
) -> None:
    """The key is the trusted ``_client_ip`` result, never a raw header: rotating a forged
    ``X-SecRAG-Client-IP`` or an ``X-Forwarded-For`` value falls back to the one connection
    address, so every request still shares a single bucket."""
    client = _client()
    statuses = []
    for i in range(IP_CAP + 1):
        headers = {
            CLIENT_IP_HEADER: f"198.51.100.{i}|0|forged",
            "X-Forwarded-For": f"198.51.100.{i}",
        }
        response = client.post(
            PATH, json={"token": _token(), "password": PASSWORD}, headers=headers
        )
        statuses.append(response.status_code)
    assert statuses[:IP_CAP] == [400] * IP_CAP
    assert statuses[-1] == 429


def test_the_window_refills_after_the_refill_interval(
    env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(ratelimit_module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    client = _client(_limiters(ip_cap=2, token_cap=10))
    assert _reset(client, _token(), "203.0.113.5").status_code == 400
    assert _reset(client, _token(), "203.0.113.5").status_code == 400
    assert _reset(client, _token(), "203.0.113.5").status_code == 429
    clock[0] += 3600 / 2 - 1  # not yet one token back (2 per hour)
    assert _reset(client, _token(), "203.0.113.5").status_code == 429
    clock[0] += 2
    assert _reset(client, _token(), "203.0.113.5").status_code == 400
    assert _reset(client, _token(), "203.0.113.5").status_code == 429


# --- per-token bucket -------------------------------------------------------------------------


def test_many_ips_hammering_one_token_are_stopped_by_the_token_bucket(env: None) -> None:
    client = _client()
    token = _token()
    for i in range(TOKEN_CAP):
        assert _reset(client, token, f"203.0.113.{10 + i}").status_code == 400
    assert _reset(client, token, "203.0.113.99").status_code == 429
    # Another token from a fresh address is unaffected.
    assert _reset(client, _token(), "203.0.113.98").status_code == 400


def test_an_ip_blocked_request_does_not_spend_the_token_budget(env: None) -> None:
    client = _client(_limiters(ip_cap=2, token_cap=2))
    token = _token()
    _reset(client, _token(), "203.0.113.20")
    _reset(client, _token(), "203.0.113.20")
    for _ in range(3):
        assert _reset(client, token, "203.0.113.20").status_code == 429  # IP bucket empty
    assert _reset(client, token, "203.0.113.21").status_code == 400
    assert _reset(client, token, "203.0.113.22").status_code == 400


def test_the_raw_token_never_becomes_a_bucket_key(env: None) -> None:
    pair = _limiters()
    client = _client(pair)
    token = _token()
    _reset(client, token, "203.0.113.30")
    keys = list(pair[1]._buckets)
    assert keys == [f"reset:token:{hash_token(token)}"]
    assert not any(token in key for key in keys + list(pair[0]._buckets))


def test_a_body_without_a_string_token_is_still_ip_limited_and_still_422(env: None) -> None:
    """Valid JSON with no usable ``token`` degrades to IP-only limiting (no token bucket is
    touched) and still gets the route's own 422 while under the limit. Unparseable JSON is
    rejected by FastAPI before any dependency runs, so it never reaches the limiter or the
    database at all."""
    pair = _limiters(ip_cap=2)
    client = _client(pair)
    ip = "203.0.113.40"
    raw = {**_signed(ip), "content-type": "application/json"}
    for _ in range(3):
        assert client.post(PATH, content=b"not json", headers=raw).status_code == 422
    assert client.post(PATH, json={"token": 5}, headers=_signed(ip)).status_code == 422
    assert client.post(PATH, json={"password": PASSWORD}, headers=_signed(ip)).status_code == 422
    blocked = client.post(PATH, json={"token": 5}, headers=_signed(ip))
    assert blocked.status_code == 429
    assert not pair[1]._buckets


# --- telemetry / audit ------------------------------------------------------------------------


def test_a_block_increments_the_metric_and_records_one_audit_call(
    env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: list[tuple[Any, ...]] = []
    monkeypatch.setattr(auth, "_record_rate_limit_block", lambda *a: recorded.append(a))
    counter = metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="reset")
    before = counter._value.get()
    client = _client(_limiters(ip_cap=1))
    assert _reset(client, _token(), "203.0.113.50").status_code == 400
    assert recorded == []
    assert _reset(client, _token(), "203.0.113.50").status_code == 429
    assert counter._value.get() == before + 1
    assert recorded == [("reset", None, "203.0.113.50")]


def test_an_audit_write_failure_never_turns_the_429_into_a_500(env: None) -> None:
    """The real ``_record_rate_limit_block`` runs here against the unreachable
    ``DATABASE_URL`` pinned above: best-effort, so the caller still gets its 429."""
    client = _client(_limiters(ip_cap=1))
    _reset(client, _token(), "203.0.113.51")
    assert _reset(client, _token(), "203.0.113.51").status_code == 429


# --- spray guard ------------------------------------------------------------------------------


def test_wrong_tokens_feed_the_shared_per_ip_failure_budget(env: None) -> None:
    """With the reset buckets themselves out of the way, wrong-token failures from one
    address still run out the spray guard's per-IP budget (shared with login/MFA)."""
    from rag_app.spray_guard import SPRAY_GUARD_CAPACITY

    client = _client(_limiters(ip_cap=1000, token_cap=1000))
    cap = int(SPRAY_GUARD_CAPACITY)
    statuses = [_reset(client, _token(), "203.0.113.60").status_code for _ in range(cap)]
    assert statuses == [400] * cap
    blocked = _reset(client, _token(), "203.0.113.60")
    assert blocked.status_code == 429
    assert blocked.json() == {"detail": "too many failed attempts from this address"}
    # Another address still has its own failure budget.
    assert _reset(client, _token(), "203.0.113.61").status_code == 400


# --- real route, harness database -------------------------------------------------------------


def _register_verified(client: TestClient, db_engine: Engine) -> tuple[str, str]:
    from rag_app.db.models import User

    email = f"reset-rl-{uuid.uuid4().hex[:12]}@example.test"
    password = PASSWORD + " " + uuid.uuid4().hex[:6]
    headers = {
        CLIENT_IP_HEADER: sign_client_ip(CLIENT_IP_KEY, "192.0.2.1", "POST", "/auth/register")
    }
    response = client.post(
        "/auth/register", json={"email": email, "password": password}, headers=headers
    )
    assert response.status_code == 202, response.text
    with Session(db_engine) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        user.email_verified = True
        session.commit()
    return email, password


def _issue_reset_token(db_engine: Engine, email: str) -> str:
    from rag_app.db.models import PasswordResetToken, User

    raw_token = generate_verification_token()
    with Session(db_engine) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        session.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(minutes=30),
            )
        )
        session.commit()
    return raw_token


@pytest.fixture()
def db_env(env: None, db_engine: Engine) -> Engine:  # noqa: ARG001 - env applies via monkeypatch
    return db_engine


@pytest.mark.db
def test_a_successful_reset_under_the_limit_still_revokes_every_session(
    db_env: Engine,
) -> None:
    from rag_app.db.models import PasswordResetToken, User, UserSession

    client = _client(fake_db=False)
    email, old_password = _register_verified(client, db_env)
    login = client.post("/auth/login", json={"email": email, "password": old_password})
    assert login.status_code == 200
    assert login.cookies.get(SESSION_COOKIE_NAME)

    # A few wrong guesses from the same address first: still under every limit.
    for _ in range(3):
        assert _reset(client, _token(), "203.0.113.70").status_code == 400
    raw_token = _issue_reset_token(db_env, email)
    new_password = PASSWORD + " new " + uuid.uuid4().hex[:6]
    reset = _reset(client, raw_token, "203.0.113.70", new_password)
    assert reset.status_code == 200, reset.text

    with Session(db_env) as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert session.scalar(select(UserSession).where(UserSession.user_id == user.id)) is None
        row = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(raw_token))
        )
        assert row is not None and row.used_at is not None


@pytest.mark.db
def test_a_blocked_caller_cannot_tell_a_real_token_from_an_unknown_one(
    db_env: Engine,
) -> None:
    """Once a token's bucket is empty, a REAL unused token and an UNKNOWN one get the
    byte-identical 429 (the limiter runs before any lookup), and the blocked attempts never
    consume the real token: its owner can still use it once the window refills."""
    from rag_app.db.models import PasswordResetToken

    client = _client(_limiters(token_cap=2), fake_db=False)
    email, _ = _register_verified(client, db_env)
    real = _issue_reset_token(db_env, email)
    unknown = _token()
    weak = "short"  # rejected by the schema/policy, so the real token is never consumed

    for i in range(2):
        _reset(client, real, f"203.0.113.{80 + i}", weak)
        _reset(client, unknown, f"203.0.113.{90 + i}", weak)
    real_blocked = _reset(client, real, "203.0.113.88", PASSWORD + " ok 123")
    unknown_blocked = _reset(client, unknown, "203.0.113.98", PASSWORD + " ok 123")
    assert real_blocked.status_code == unknown_blocked.status_code == 429
    assert real_blocked.content == unknown_blocked.content
    assert dict(real_blocked.headers).keys() == dict(unknown_blocked.headers).keys()

    with Session(db_env) as session:
        row = session.scalar(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(real))
        )
        assert row is not None and row.used_at is None
