"""``GET /wake`` (T13.13.2, DEBT-061; DEC-050/T13.J4-fix narrowed its scope): unauthenticated,
rate-limited per IP through its OWN tight bucket, always a plain 204, and -- since DEC-050 --
NEVER triggers the Ollama warm-up any more (that only happens after a successful login or an
authenticated /chat page load; see test_auth.py / test_conversations.py and test_warmup.py).

No DB needed on the route's own hot path (in-memory rate limiter, no session/account
lookup) -- plain ``pytest`` step, like ``test_security_headers.py`` (T12.2.4's own gate).
**``rate_limit_wake_narrow`` (``rag_app.api.deps``) calls ``_record_rate_limit_block``
SYNCHRONOUSLY** (``make_engine()``, from ``DATABASE_URL`` at call time) to write the
``rate_limit_block``/``wake`` audit event -- see ``_no_live_database`` below for why every
test here pins that URL to a deliberately unreachable address rather than relying on it
being unset/absent (15-C-fix4, DA-15-C-fix3-1: the exact same gap ``1df2ada`` fixed for
``test_csp_report.py``).

**15-C-fix4's own follow-up finding, corrected by 15-C-fix5:** 15-C-fix4 found that
``_record_rate_limit_block`` was queued via ``background_tasks.add_task(...)`` immediately
before the dependency RAISED ``HTTPException``, and FastAPI's exception handling builds a
brand-new ``Response`` for that path without ever carrying over the request's queued
``BackgroundTasks`` -- so it never actually ran through any real request. DA-15-C-fix4-1
then flagged that this contradicted ``8b729dc``'s own claim of real ``target='wake'``
audit rows in a real ``--full`` run; independently reproduced against a real ``uvicorn``
worker (not ``TestClient``) with a throwaway local Postgres (15-C-fix5): a real ``GET
/wake`` 429 wrote ZERO rows, confirming ``8b729dc``'s root-cause attribution was itself
unverified (the real cause of that run's ``audit_anomaly`` firing was ``test_csp_report.
py``'s OWN pre-``1df2ada`` DB-isolation bug, not any real ``wake`` block -- see the ADR's
15-C-fix5 section). **Fix:** every one of ``rag_app.api.deps``'s 7 ``_record_rate_limit_
block`` call sites (6 in ``deps.py`` + 1 in ``admin.py``) now calls the helper DIRECTLY,
synchronously, before raising -- never via ``add_task`` -- with an in-memory per-key
cooldown so a sustained flood past an already-exhausted bucket writes at most one row per
cooldown window, not one per request. ``test_wake_rate_limited_per_ip_through_its_own_
bucket``'s second request (the 429) now genuinely drives this path; see
``test_the_rate_limit_block_fails_closed_through_a_real_429`` for the fail-closed proof
through a REAL request rather than a direct call."""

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
def _reset_rate_limit_block_audit_cooldown() -> None:
    """15-C-fix5: ``_record_rate_limit_block``'s in-memory coalescing cache is a
    process-wide singleton keyed by action/user/IP -- without a reset, an earlier test's
    block (here or in another file sharing TestClient's default loopback IP) could still be
    inside the cooldown window and silently skip THIS file's own write attempt, making the
    fail-closed proof below flaky depending on test order."""
    deps_module._rate_limit_block_audit_last_write.clear()


@pytest.fixture(autouse=True)
def _no_live_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """15-C-fix4 (DA-15-C-fix3-1, the SAME shape ``1df2ada`` fixed for
    ``test_csp_report.py``'s own ``_no_live_database``): ``rate_limit_wake_narrow``'s call
    to ``_record_rate_limit_block`` opens a REAL engine from ``DATABASE_URL`` at call time,
    with no marker/fixture enforcing isolation the way ``@pytest.mark.db`` tests get
    (``backend/tests/conftest.py``'s ``_db_tests_use_the_harness_database`` explicitly
    SKIPS non-``db`` tests). Plain ``pytest`` (this file's own gate step, no ``db`` marker)
    never sets ``DATABASE_URL`` on its own, but when it runs as ONE step inside a single
    `scripts/gate.sh --only ...` invocation that ALSO brings up the real gate stack for an
    EARLIER step (`db-tests`, `security-suite`, ...), that stack's own `DATABASE_URL` stays
    exported globally for every LATER step too. **15-C-fix5: this path is now genuinely
    reachable through a real 429** (see the module docstring), so this fixture is no longer
    a defensive no-op for the two 429 tests below -- it is the thing that makes the write
    fail closed instead of writing into whatever real database happens to be exported. A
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


def test_the_rate_limit_block_fails_closed_through_a_real_429(
    caplog: pytest.LogCaptureFixture, monkeypatch
) -> None:
    """15-C-fix5: proves ``_no_live_database`` is actually enforced, not just documented --
    through a REAL ``GET /wake`` 429 (``rate_limit_wake_narrow`` now calls
    ``_record_rate_limit_block`` synchronously, before 15-C-fix5 this path was dead code --
    see the module docstring), not a direct call bypassing the route entirely. Asserts the
    429 itself still comes back (fail-closed: a DB-write failure must never become a 500)
    AND that the write genuinely attempted and failed (logs "rate-limit audit write
    failed...") rather than being silently coalesced away. Fails on the pre-fix code (no
    such fixture existed, so an ambient real ``DATABASE_URL`` would have been used
    verbatim -- DA-15-C-fix3-1) and would also fail if the dependency still queued a
    dropped ``BackgroundTask`` instead of calling the helper directly (no log line at all)."""
    app = create_app()
    monkeypatch.setattr(warmup, "trigger_warm_up", lambda *a: True)
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_wake_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    client.get("/wake")
    with caplog.at_level(logging.ERROR, logger="rag_app.api.deps"):
        second = client.get("/wake")
    assert second.status_code == 429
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
