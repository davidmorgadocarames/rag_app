"""DEBT-089(1) fix (gaps-sec, 2026-12-15): `POST /auth/verify` gets the same `rate_limit_email`
dependency `/auth/resend-verification`/`/auth/forgot-password` already carry -- previously only
`require_origin` guarded it, so the (unthrottled) DB lookup `_consume_email_verification_token`
runs could be hammered freely (the 256-bit token itself is not guessable, but the lookup cost
was).

DA-gaps-sec-1 fix (2026-12-16): `VerifyEmailRequest` has no `email` field, so `rate_limit_email`
now keys the recipient/recipient-IP buckets by the submitted `token` instead of a shared literal
-- see `test_auth_verify_rate_limits_do_not_collapse_different_callers_into_one_bucket` below for
the exact lockout scenario this closes, and the DA finding in the gaps-sec block review.

F111 fix (lifespan-db-fix, 2026-12-16): `/auth/verify`'s `rate_limit_email` dependency is the
FIRST real 429 this file drives -- same as `test_wake.py`'s/`test_csp_report.py`'s own routes,
the 429 path synchronously calls `_record_rate_limit_block` (`rag_app.api.deps`), which opens
its OWN engine via `make_engine()` (`rag_app.db.session`), reading `DATABASE_URL` straight from
the environment (`JobSettings`) -- NOT affected by this file's `get_session`/
`get_email_abuse_limiter` dependency overrides, which only replace what FastAPI's own DI
resolves. See `_no_live_database` below for why every test here pins that URL to a
deliberately unreachable address.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_session
from rag_app.client_ip import CLIENT_IP_HEADER, sign_client_ip
from rag_app.email_abuse import (
    _IP_CAPACITY,
    _RECIPIENT_CAPACITY,
    _RECIPIENT_IP_CAPACITY,
    EmailAbuseLimiter,
)

BASE_URL = "https://testserver"
CLIENT_IP_KEY = "k" * 36
PATH = "/auth/verify"


@pytest.fixture(autouse=True)
def _no_live_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """F111 (DEBT-104 fix, same shape `test_wake.py`'s/`test_csp_report.py`'s own
    `_no_live_database`): `test_auth_verify_is_rate_limited_per_ip`/
    `test_auth_verify_single_attacker_varying_the_token_is_still_rate_limited` below each
    drive their bucket to a real 429, which calls `_record_rate_limit_block`
    (`rag_app.api.deps`) -- it opens a REAL engine from `DATABASE_URL` at call time, with no
    marker/fixture enforcing isolation the way `@pytest.mark.db` tests get
    (`backend/tests/conftest.py`'s `_db_tests_use_the_harness_database` explicitly SKIPS
    non-`db` tests). Plain `pytest` (this file's own gate step, no `db` marker) never sets
    `DATABASE_URL` on its own, but when it runs as ONE step inside a single
    `scripts/gate.sh --only ...` invocation that ALSO brings up the real gate stack for an
    EARLIER step (`db-tests`, `security-suite`, ...), that stack's own `DATABASE_URL` stays
    exported globally for every LATER step too -- so this file's 429 would silently SUCCEED
    instead of failing closed, writing a real `rate_limit_block` audit row into the SHARED
    `secrag_gate` database and tripping the DA-B-3 guard (reproduced for real: F111). A
    deliberately unreachable, well-formed URL (never an unset/deleted env var, which would
    fall back to `Settings.database_url`'s own dev-Postgres default and could just as easily
    write into a DEVELOPER'S REAL local database instead) restores this file's "no DB needed"
    guarantee regardless of what else happens to be up when it runs."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:x@127.0.0.1:1/x")


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")
    # DA-gaps-sec-1 tests below need distinct SIGNED client IPs per caller (same pattern as
    # test_register_client_ip.py) -- without this, every TestClient call falls back to one
    # shared connection address, which would mask the per-IP buckets those tests exercise.
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", CLIENT_IP_KEY)


def _fake_session() -> SimpleNamespace:
    """These tests only exercise the rate-limit DEPENDENCY, never
    `_consume_email_verification_token`'s own SQL -- a fake `session.execute(...).scalar()`
    that always returns `None` (no matching token row) keeps every call a deterministic,
    business-logic 400, with no real DB/`TEST_DATABASE_URL` needed (same pattern
    `test_api.py` uses for `get_session` overrides elsewhere)."""
    return SimpleNamespace(
        execute=lambda *a, **k: SimpleNamespace(scalar=lambda: None),  # noqa: ARG005
        rollback=lambda: None,
    )


def _client(env: None) -> TestClient:  # noqa: ARG001 - env applies via monkeypatch
    app = create_app()
    # ONE instance shared across every request this client makes (FastAPI's dependency
    # cache is per-request only) -- overriding with the bare class would hand each request
    # its own FRESH limiter at full capacity, so the bucket could never actually deplete
    # across the sequential calls `test_auth_verify_is_rate_limited_per_ip` below relies on.
    limiter = EmailAbuseLimiter()
    app.dependency_overrides[get_email_abuse_limiter] = lambda: limiter
    app.dependency_overrides[get_session] = _fake_session
    return TestClient(app, base_url=BASE_URL)


def _verify(client: TestClient, token: str, ip: str) -> int:
    headers = {CLIENT_IP_HEADER: sign_client_ip(CLIENT_IP_KEY, ip, "POST", PATH)}
    return client.post(PATH, json={"token": token}, headers=headers).status_code


def test_auth_verify_has_no_rate_limit_dependency_fails_on_old_code() -> None:
    """Fails on the pre-fix route: before this fix, `verify_email`'s own `dependencies=`
    list carried only `require_origin` -- this inspects the route's declared dependencies
    directly (no DB, no HTTP call) and would fail if `rate_limit_email`'s dependency
    (`RATE_LIMIT_DEPENDENCIES`, see `rag_app.api.deps`) were ever removed again."""
    from rag_app.api import auth
    from rag_app.api.deps import RATE_LIMIT_DEPENDENCIES

    route = next(r for r in auth.router.routes if getattr(r, "path", None) == "/auth/verify")
    dependency_callables = {d.call for d in route.dependant.dependencies}
    assert (
        dependency_callables & RATE_LIMIT_DEPENDENCIES
    ), "POST /auth/verify has no rate-limit dependency -- DEBT-089(1) regression"


def test_auth_verify_is_rate_limited_per_ip(env: None) -> None:
    """A caller spamming the SAME invalid token from the SAME IP gets 429 once the
    per-(recipient, ip) bucket -- the smallest of the four `EmailAbuseLimiter` buckets -- is
    exhausted, never an unbounded number of DB lookups. Unaffected by the DA-gaps-sec-1 fix:
    same token every call -> same digest every call, same as the old shared-"unknown" key."""
    client = _client(env)
    ip = "203.0.113.99"
    statuses = [_verify(client, "x" * 32, ip) for _ in range(int(_RECIPIENT_IP_CAPACITY) + 1)]
    # Every request before the bucket empties is a business-logic 400 (invalid token) --
    # the rate limiter never interferes with a legitimate caller under the cap.
    assert statuses[: int(_RECIPIENT_IP_CAPACITY)] == [400] * int(_RECIPIENT_IP_CAPACITY)
    assert statuses[-1] == 429


def test_auth_verify_rate_limits_do_not_collapse_different_callers_into_one_bucket(
    env: None,
) -> None:
    """DA-gaps-sec-1: fails on old code. `VerifyEmailRequest` has no `email` field, so every
    caller's recipient identity used to collapse to the SAME literal `"unknown"` key -- the
    pure-recipient backstop bucket (`_RECIPIENT_CAPACITY` = 20/hour, no IP in its key) then
    became one cap SHARED by every caller app-wide, not per account. This reproduces the exact
    scenario: `_RECIPIENT_CAPACITY` unrelated legitimate callers, each its own IP and its own
    never-reused token (so neither the per-IP nor the per-(recipient, ip) bucket is involved),
    then checks a 21st, brand-new caller is NOT locked out by the others' traffic. On old code
    the 21st call gets 429 purely because of the first 20 unrelated callers; with the fix, each
    token hashes to its own digest, so the 21st caller's recipient bucket is untouched."""
    client = _client(env)
    for i in range(int(_RECIPIENT_CAPACITY)):
        status = _verify(client, f"legit-token-{i}-" + "a" * 20, f"203.0.113.{i + 1}")
        assert status == 400, f"call {i} unexpectedly blocked: {status}"

    new_caller_status = _verify(client, "brand-new-token-" + "b" * 20, "203.0.113.200")
    assert new_caller_status == 400, (
        "a caller nobody has ever seen before was rate-limited by OTHER callers' verify "
        f"traffic (status={new_caller_status}) -- the recipient bucket is still shared"
    )


def test_auth_verify_single_attacker_varying_the_token_is_still_rate_limited(
    env: None,
) -> None:
    """The DA-gaps-sec-1 fix must not let one attacker dodge throttling by varying the token
    on every request: the plain per-IP bucket (`_IP_CAPACITY` = 20/hour, keyed only on the
    real IP, no recipient identity at all) still caps this caller regardless of which token it
    sends."""
    client = _client(env)
    ip = "203.0.113.77"
    statuses = [
        _verify(client, f"attack-{i}-" + "c" * 20, ip) for i in range(int(_IP_CAPACITY) + 1)
    ]
    assert statuses[: int(_IP_CAPACITY)] == [400] * int(_IP_CAPACITY)
    assert statuses[-1] == 429
