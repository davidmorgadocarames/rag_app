"""DEBT-089(1) fix (gaps-sec, 2026-12-15): `POST /auth/verify` gets the same `rate_limit_email`
dependency `/auth/resend-verification`/`/auth/forgot-password` already carry -- previously only
`require_origin` guarded it, so the (unthrottled) DB lookup `_consume_email_verification_token`
runs could be hammered freely (the 256-bit token itself is not guessable, but the lookup cost
was). `VerifyEmailRequest` has no `email` field, so every caller's per-recipient bucket
collapses to one shared key (`rate_limit_email`'s own documented "missing body field" fallback)
-- the per-IP and per-(IP, that shared key) buckets still throttle one caller's own volume.
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter
from rag_app.email_abuse import _RECIPIENT_IP_CAPACITY, EmailAbuseLimiter

BASE_URL = "https://testserver"


@pytest.fixture()
def env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("JWT_SECRET", "t" * 48)
    monkeypatch.setenv("CSRF_SECRET", "c" * 48)
    monkeypatch.setenv("ENV", "dev")


def _client(env: None) -> TestClient:  # noqa: ARG001 - env applies via monkeypatch
    app = create_app()
    # ONE instance shared across every request this client makes (FastAPI's dependency
    # cache is per-request only) -- overriding with the bare class would hand each request
    # its own FRESH limiter at full capacity, so the bucket could never actually deplete
    # across the sequential calls `test_auth_verify_is_rate_limited_per_ip` below relies on.
    limiter = EmailAbuseLimiter()
    app.dependency_overrides[get_email_abuse_limiter] = lambda: limiter
    return TestClient(app, base_url=BASE_URL)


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


@pytest.mark.db
def test_auth_verify_is_rate_limited_per_ip(env: None) -> None:
    """A caller spamming invalid tokens from the SAME IP gets 429 once the (shared, since
    there is no `email` field on this body) per-(recipient, ip) bucket -- the smallest of the
    four `EmailAbuseLimiter` buckets -- is exhausted, never an unbounded number of DB
    lookups."""
    client = _client(env)
    responses = [
        client.post("/auth/verify", json={"token": "x" * 32})
        for _ in range(int(_RECIPIENT_IP_CAPACITY) + 1)
    ]
    statuses = [r.status_code for r in responses]
    # Every request before the bucket empties is a business-logic 400 (invalid token) --
    # the rate limiter never interferes with a legitimate caller under the cap.
    assert statuses[: int(_RECIPIENT_IP_CAPACITY)] == [400] * int(_RECIPIENT_IP_CAPACITY)
    assert statuses[-1] == 429
