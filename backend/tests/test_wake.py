"""``GET /wake`` (T13.13.2, DEBT-061; DEC-050/T13.J4-fix narrowed its scope): unauthenticated,
rate-limited per IP through its OWN tight bucket, always a plain 204, and -- since DEC-050 --
NEVER triggers the Ollama warm-up any more (that only happens after a successful login or an
authenticated /chat page load; see test_auth.py / test_conversations.py and test_warmup.py).

No DB needed on the route's own hot path (in-memory rate limiter, no session/account
lookup) -- plain ``pytest`` step, like ``test_security_headers.py`` (T12.2.4's own gate).
**``rate_limit_wake_narrow`` (``rag_app.api.deps``) adds a ``BackgroundTask`` that DOES open
its own engine** (``_record_rate_limit_block`` -> ``make_engine()``, from ``DATABASE_URL`` at
call time) to write the ``rate_limit_block``/``wake`` audit event -- see ``_no_live_database``
below for why every test here pins that URL to a deliberately unreachable address rather
than relying on it being unset/absent (15-C-fix4, DA-15-C-fix3-1: the exact same gap
``1df2ada`` fixed for ``test_csp_report.py``).

**15-C-fix4's own follow-up finding, found while writing this fix's proof test:** unlike
``test_csp_report.py``'s ``_record_csp_report_events`` (queued on every accepted report,
the SUCCESS path), ``_record_rate_limit_block`` is queued immediately before the
dependency RAISES ``HTTPException`` -- and FastAPI's ``http_exception_handler`` builds a
brand-new ``Response`` for that path without ever carrying over the request's queued
``BackgroundTasks`` (confirmed with a minimal, app-independent repro against the pinned
``fastapi==0.142.2``: a background task queued right before a dependency-raised
``HTTPException`` never runs, through a real ``TestClient`` or in production). So neither
``test_wake_rate_limited_per_ip_through_its_own_bucket`` nor
``test_wake_rate_limit_hit_increments_the_wake_route_group`` below actually execute
``_record_rate_limit_block`` at all today -- for ANY of ``rag_app.api.deps``'s 7 call
sites, not just this one. The fixture below is still the right, defensive fix (same shape
as the sibling, zero risk, and correct the moment that framework gap closes or a direct
call bypasses it), but the proof test exercises the function directly rather than through
a 429 it cannot actually reach -- see
``test_the_rate_limit_block_write_cannot_reach_a_live_database``."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from rag_app import metrics, warmup
from rag_app.api import deps as deps_module
from rag_app.api.app import create_app
from rag_app.api.deps import get_wake_rate_limiter
from rag_app.config import get_settings
from rag_app.features import iter_routes
from rag_app.ratelimit import RateLimiter


@pytest.fixture(autouse=True)
def _reset_wake_rate_limiter() -> None:
    """DEC-050's own bucket is deliberately tiny (default capacity 1) and a process-wide
    singleton (same lazy pattern as ``get_rate_limiter``) -- without a reset, whichever test
    in this module runs first against the REAL (non-overridden) limiter would permanently
    exhaust the one token for every later test in the same session."""
    deps_module._wake_rate_limiter = None


@pytest.fixture(autouse=True)
def _no_live_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """15-C-fix4 (DA-15-C-fix3-1, the SAME shape ``1df2ada`` fixed for
    ``test_csp_report.py``'s own ``_no_live_database``): ``rate_limit_wake_narrow``'s
    ``BackgroundTask`` (``_record_rate_limit_block``) opens a REAL engine from
    ``DATABASE_URL`` at call time, with no marker/fixture enforcing isolation the way
    ``@pytest.mark.db`` tests get (``backend/tests/conftest.py``'s
    ``_db_tests_use_the_harness_database`` explicitly SKIPS non-``db`` tests). Plain
    ``pytest`` (this file's own gate step, no ``db`` marker) never sets ``DATABASE_URL`` on
    its own, but when it runs as ONE step inside a single `scripts/gate.sh --only ...`
    invocation that ALSO brings up the real gate stack for an EARLIER step (`db-tests`,
    `security-suite`, ...), that stack's own `DATABASE_URL` stays exported globally for every
    LATER step too. Today, ``_record_rate_limit_block`` never actually runs through a real
    429 here (see the module docstring's 15-C-fix4 follow-up finding -- FastAPI drops the
    queued ``BackgroundTask`` when the dependency raises ``HTTPException``), so this fixture
    is currently a defensive no-op for the two 429 tests below; it is NOT a no-op for a
    direct call to ``_record_rate_limit_block`` (``test_the_rate_limit_block_write_cannot_
    reach_a_live_database`` below) or for whatever future fix closes that framework gap. A
    deliberately unreachable, well-formed URL (never an unset/deleted env var, which would
    fall back to ``Settings.database_url``'s own dev-Postgres default and could just as
    easily write into a DEVELOPER'S REAL local database instead) restores this file's "no
    DB needed" guarantee regardless of what else happens to be up when it runs."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:x@127.0.0.1:1/x")


def _client() -> TestClient:
    return TestClient(create_app())


def test_wake_is_unauthenticated_and_returns_204_with_no_body() -> None:
    response = _client().get("/wake")
    assert response.status_code == 204
    assert response.content == b""


def test_wake_never_triggers_the_ollama_warm_up(monkeypatch) -> None:
    """DEC-050 (DA-13-J3J4-5): the whole point of this fix -- an unauthenticated /wake call
    must never reach ``rag_app.warmup.trigger_warm_up`` any more. Negative control: red on
    the pre-fix code, which called it unconditionally."""
    calls: list[object] = []
    monkeypatch.setattr(warmup, "trigger_warm_up", lambda *a: calls.append(a) or True)
    response = _client().get("/wake")
    assert response.status_code == 204
    assert calls == [], "an unauthenticated /wake call must never trigger the Ollama warm-up"


def test_wake_rate_limited_per_ip_through_its_own_bucket(monkeypatch) -> None:
    app = create_app()
    monkeypatch.setattr(warmup, "trigger_warm_up", lambda *a: True)
    # The SAME instance on every call (see test_csp_report.py's identical pattern): a fresh
    # one per request would never let a bucket actually empty across requests. Overriding
    # `get_wake_rate_limiter` (DEC-050's own dedicated dependency) -- never the generic
    # `get_rate_limiter`, which /wake no longer depends on at all.
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_wake_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    first = client.get("/wake")
    second = client.get("/wake")
    assert first.status_code == 204
    assert second.status_code == 429


def test_wake_rate_limit_hit_increments_the_wake_route_group(monkeypatch) -> None:
    app = create_app()
    monkeypatch.setattr(warmup, "trigger_warm_up", lambda *a: True)
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_wake_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    before = metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="wake")._value.get()
    client.get("/wake")
    second = client.get("/wake")
    assert second.status_code == 429
    after = metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="wake")._value.get()
    assert after == before + 1


def test_database_url_is_pinned_unreachable_for_every_test_in_this_file() -> None:
    """15-C-fix4: ``_no_live_database`` (autouse) must win over whatever ``DATABASE_URL`` an
    EARLIER `scripts/gate.sh` step in the SAME `--only` invocation (e.g. `db-tests`, which
    brings up the real gate stack before this file's own `pytest` step runs) already
    exported into this process's environment. Fails outright without that fixture -- a
    normal standalone run leaves it unset, a gate run leaves it pointing at the REAL
    `secrag_gate` database, neither matches this exact, deliberately-unreachable literal
    (same proof as ``test_csp_report.py``'s own test of this name)."""
    import os

    assert os.environ.get("DATABASE_URL") == "postgresql+psycopg://x:x@127.0.0.1:1/x"


def test_the_rate_limit_block_write_cannot_reach_a_live_database(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """15-C-fix4: proves ``_no_live_database`` is actually enforced, not just documented --
    a DIRECT call to ``_record_rate_limit_block`` (same pattern as
    ``security/test_client_ip.py``'s direct dependency calls), not through a 429 it cannot
    actually reach today (see the module docstring's 15-C-fix4 follow-up finding: FastAPI
    discards a dependency's queued ``BackgroundTask`` when it raises ``HTTPException``, so
    no real ``TestClient`` request currently drives this function at all). Asserts the
    write genuinely fails closed (logs "rate-limit audit write failed...", never raises,
    never reaches a real database) regardless of whatever real, reachable ``DATABASE_URL``
    an EARLIER `scripts/gate.sh` step in the SAME invocation left exported in this
    process's environment. Fails on the pre-fix code (no such fixture existed in this
    file, so whatever ambient `DATABASE_URL` the gate run happened to export would have
    been used verbatim -- exactly the real failure DA-15-C-fix3-1 flagged)."""
    from rag_app.api.deps import RATE_LIMIT_BLOCK_ACTION_WAKE, _record_rate_limit_block

    with caplog.at_level(logging.ERROR, logger="rag_app.api.deps"):
        _record_rate_limit_block(RATE_LIMIT_BLOCK_ACTION_WAKE, None, "198.51.100.1")
    assert "rate-limit audit write failed" in caplog.text


def test_wake_default_bucket_is_far_tighter_than_the_generic_one() -> None:
    """DEC-050's own Done-when: /wake's bucket (default 1 req/60s) must not be the generic
    60-capacity/1-per-second bucket every other unauthenticated route uses."""
    settings = get_settings()
    assert settings.wake_rate_limit_capacity <= 1
    assert settings.wake_rate_limit_refill_per_second <= 1.0 / 60.0
    assert (settings.wake_rate_limit_capacity, settings.wake_rate_limit_refill_per_second) != (
        settings.rate_limit_capacity,
        settings.rate_limit_refill_per_second,
    )


def test_wake_is_registered_tagged_stack() -> None:
    app = create_app()
    matches = [r for r in iter_routes(app) if getattr(r, "path", None) == "/wake"]
    assert matches, "GET /wake must be registered on the app"
    assert "stack" in (matches[0].tags or [])
