"""FastAPI dependencies (injectable so endpoints are testable without a live stack)."""

from __future__ import annotations

import datetime as dt
import logging
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Coroutine, Iterator
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from rag_app import audit, metrics
from rag_app.client_ip import CLIENT_IP_HEADER, classify_client_ip_header
from rag_app.config import get_settings
from rag_app.db.session import make_engine, make_session_factory
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.metrics_backend import MetricsBackend
from rag_app.metrics_backend import get_metrics_backend as _get_metrics_backend
from rag_app.ratelimit import RateLimiter
from rag_app.risk import SignupTracker
from rag_app.switches.store import active_blocked_ip_hmacs, is_chat_paused_for

logger = logging.getLogger("rag_app.api.deps")

_session_factory = None
_rate_limiter: RateLimiter | None = None
_signup_tracker = SignupTracker()
_email_abuse_limiter: EmailAbuseLimiter | None = None

# T12.5.2 (route walker): every dependency callable below that enforces a rate limit adds
# ITSELF here, right after its own definition -- the walker (backend/tests/security/
# test_route_walker.py) checks a route's full recursive dependency tree for membership
# here, rather than guessing from a function name (``rate_limit_email``/``rate_limit_account``
# are FACTORIES, so the actual per-route dependency is a fresh closure each call; only the
# closure itself, once added here, is recognisable). ``rag_app.api.admin._rate_limit_mfa``
# adds itself here too (imported from this module).
RATE_LIMIT_DEPENDENCIES: set[Callable[..., Any]] = set()


def get_session_factory() -> Callable[[], Session]:
    """The one process-wide session factory, built on first use (same lazy singleton as
    every other ``get_*`` dependency here). ``get_session`` is the ordinary per-request
    dependency; T13.4.1's admin SSE stream calls this directly instead -- a long-lived
    generator cannot hold ONE request-scoped session open for its whole lifetime (it opens
    a short-lived one per tick), so it needs the factory itself, not the `Depends`-wrapped
    generator."""
    global _session_factory
    if _session_factory is None:
        _session_factory = make_session_factory()
    return _session_factory


def get_session() -> Iterator[Session]:
    factory = get_session_factory()
    with factory() as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


def get_rate_limiter() -> RateLimiter:
    global _rate_limiter
    if _rate_limiter is None:
        settings = get_settings()
        _rate_limiter = RateLimiter(
            settings.rate_limit_capacity, settings.rate_limit_refill_per_second
        )
    return _rate_limiter


def get_metrics_backend() -> MetricsBackend:
    """T13.1.3: a thin re-export through ``rag_app.api.deps`` so tests can override it the
    SAME way as every other ``get_*`` dependency here (``app.dependency_overrides``), rather
    than monkeypatching ``rag_app.metrics_backend`` directly."""
    return _get_metrics_backend()


MetricsBackendDep = Annotated[MetricsBackend, Depends(get_metrics_backend)]


def get_signup_tracker() -> SignupTracker:
    return _signup_tracker


SignupTrackerDep = Annotated[SignupTracker, Depends(get_signup_tracker)]


def get_email_abuse_limiter() -> EmailAbuseLimiter:
    global _email_abuse_limiter
    if _email_abuse_limiter is None:
        _email_abuse_limiter = EmailAbuseLimiter()
    return _email_abuse_limiter


def _connection_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _client_ip(request: Request) -> str:
    """T12.1.6 / T12.3.0a: once ``CLIENT_IP_HMAC_KEYS`` is set, trust only a fresh,
    correctly-signed ``X-SecRAG-Client-IP`` (the BFF derives it from ``X-Forwarded-For``); a
    missing, forged or stale (outside ``SIGNATURE_WINDOW_SECONDS``) signature falls back to
    the raw connection address and records which of the three happened -- a log line (the
    result label only, never the IP) plus the ``client_ip_signature_total{result=...}``
    counter. An unconfigured key (the feature not adopted yet, 12a-C/D) is the normal path
    today and emits nothing."""
    keys = [k for k in get_settings().client_ip_hmac_keys.split(",") if k.strip()]
    if not keys:
        return _connection_ip(request)
    header = request.headers.get(CLIENT_IP_HEADER)
    if not header:
        metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result="fallback").inc()
        logger.warning("client IP signature fallback; using the connection address")
        return _connection_ip(request)
    client_ip, result = classify_client_ip_header(header, keys, request.method, request.url.path)
    metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result=result).inc()
    if result == "verified" and client_ip is not None:
        return client_ip
    logger.warning("client IP signature %s; using the connection address", result)
    return _connection_ip(request)


# --- DEBT-104: accounts:block_ip:* enforcement, checked on EVERY route (rag_app.api.app's --
# global middleware), unlike every other switch (read straight off the DB inside whichever
# route already needed a session open for other reasons). A DB hit on literally every request
# -- including every health probe (exempt by path instead) and every 404 -- would be a real
# regression (it would also violate this test suite's own global rule that a non-`db` test
# never reaches a live database, `backend/tests/conftest.py`'s
# `_non_db_tests_never_reach_a_live_database`), so this is the one switch category with its
# own small in-process cache, refreshed ONLY in response to an actual change -- never
# per-request, never on a timer:
#
# - "on switch change": the write routes (`rag_app.api.admin_requests`/`admin_switches`)
#   call `refresh_block_ip_cache` with the SAME session they just committed on, right after
#   the commit -- no extra connection, immediate effect, no polling needed because nothing
#   else ever writes this category.
# - "on expiry": an entry's own `expires_at` is compared against ``now`` at LOOKUP time
#   (`request_ip_is_blocked` below) -- expiry needs no cache refresh to take effect either.
# - at process start, `load_block_ip_cache_at_startup` (called once from
#   `rag_app.api.app.lifespan`, AFTER `startup_checks` has already proven the DB reachable)
#   loads whatever was already blocked before this process existed -- a `TestClient` used
#   without ``with`` never runs the lifespan (same note `test_security_headers.py` already
#   relies on), so a plain unit test's cache simply stays empty/unset, exactly the "fail
#   open, never touch the DB" state every non-`db` test needs.
#
# A failure at either of the two real-DB call sites above (a transient outage) logs and
# leaves the cache exactly as it was -- consistent with `_record_rate_limit_block`'s own
# best-effort trade above: a problem reading this one, non-authentication gate must never
# turn into every request failing closed.
_block_ip_cache: dict[str, dt.datetime | None] | None = None
_block_ip_cache_lock = threading.Lock()


def refresh_block_ip_cache(session: Session) -> None:
    """Recomputes the cache from ``session`` (the caller's own, already-open/committed
    session -- see the module comment above). Called by every route that writes an
    ``accounts:block_ip:*`` switch, right after its own commit."""
    global _block_ip_cache
    try:
        hmacs = active_blocked_ip_hmacs(session)
    except Exception:  # noqa: BLE001 - best-effort refresh, never fails the caller's response
        logger.warning("block-ip cache refresh failed; keeping the last known block list")
        return
    with _block_ip_cache_lock:
        _block_ip_cache = hmacs


def load_block_ip_cache_at_startup() -> None:
    """Called once from ``rag_app.api.app.lifespan``, after ``startup_checks`` already
    proved the DB reachable -- loads whatever was blocked before this process started.
    Never raises: a failure here is logged and leaves the cache unset (fail open), the same
    trade every other lifespan feature task already makes (one feature's start-up problem
    must not take the whole API down)."""
    try:
        factory = get_session_factory()
        with factory() as session:
            refresh_block_ip_cache(session)
    except Exception:  # noqa: BLE001 - never abort start-up over this one cache load
        logger.exception("block-ip cache load at startup failed")


def current_client_ip_hmac(request: Request) -> str:
    """The SAME ``ip_hmac`` a "block IP" admin action would build for the CALLER's own
    current connection -- resolves the client IP the SAME way every rate limiter here
    already does (``_client_ip``, see its own docstring) and HMACs it the SAME way
    ``rag_app.switches.store.accounts_block_ip_id`` does. Security review 2026-12-22 M2:
    lets a route compare a block target's ``ip_hmac`` against the ACTING admin's own, so an
    admin can never block the IP they are themselves acting from (which would lock them
    out, with no in-API recovery)."""
    return audit.ip_hmac(get_settings().lockout_hmac_secret, _client_ip(request))


def request_ip_is_blocked(request: Request) -> bool:
    """The enforcement middleware's (``rag_app.api.app``) one check -- pure cache read, NO
    DB access (see the module comment above). Resolves the client IP the SAME way every
    rate limiter here already does (``_client_ip`` -- trusted only once freshly, correctly
    HMAC-signed by the BFF; a spoofed ``X-Forwarded-For`` from an untrusted hop never
    reaches this far, see ``_client_ip``'s own docstring), HMACs it the SAME way the
    "block IP" admin action built the switch id
    (``rag_app.switches.store.accounts_block_ip_id``), and checks it against the cache --
    expiry-aware at lookup time (an entry's own ``expires_at`` is compared against ``now``
    here, so an expiry needs no cache refresh to take effect)."""
    ip_hmac_value = current_client_ip_hmac(request)
    with _block_ip_cache_lock:
        cache = _block_ip_cache
    if cache is None or ip_hmac_value not in cache:
        return False
    expires_at = cache[ip_hmac_value]
    return expires_at is None or expires_at > dt.datetime.now(dt.UTC)


# 15-C-fix3: the ``rate_limit_block`` action string `rate_limit_wake_narrow` passes to
# `_record_rate_limit_block` below -- named here (not just inline) so
# `rag_app.api.admin`'s audit_anomaly aggregate can exclude it by reference instead of
# duplicating the literal (see that module's own comment for why). 15-C-fix5: this
# exclusion is now load-bearing for real (see the fix5 note below), not just defensive.
RATE_LIMIT_BLOCK_ACTION_WAKE = "wake"

# 15-C-fix5 (DA-15-C-fix4-1): every one of the 7 call sites below used to queue
# `_record_rate_limit_block` via `background_tasks.add_task(...)` immediately before
# raising `HTTPException(429, ...)`. FastAPI's exception handling builds a brand-new
# `Response` for a dependency-raised `HTTPException` without ever reattaching that
# request's `BackgroundTasks` (confirmed against a real `uvicorn` worker, not just
# `TestClient`: a real `GET /wake` 429 and a real flooded `/csp-report` 429 both produced
# ZERO `audit_events` rows against a throwaway local Postgres) -- so the event this ADR
# and 8b729dc's own (unverified, see the ADR's 15-C-fix5 section) wake-exclusion reasoned
# about never actually fired on its only wired path. Fix: every call site now calls this
# helper DIRECTLY (synchronously, before raising), never through `add_task`. To keep the
# 429 path cheap and fail-closed under a flood of requests against an already-exhausted
# bucket (the realistic shape once a limiter starts blocking -- every further request
# would otherwise open a fresh DB engine), a short in-memory cooldown coalesces repeat
# writes for the SAME (action, user_id, client_ip) key: at most one real DB write per key
# per `_RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS`, however many requests arrive in that
# window. The audit trail becomes "at least one row per sustained block episode", not
# "one row per blocked request" -- a deliberate, documented trade (DEBT candidate if a
# future consumer needs exact per-request counts; `metrics.RATE_LIMIT_HITS_TOTAL` already
# gives the exact count via Prometheus, uncoalesced, for that need).
_RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS = 5.0
# DA-15-C-fix5-1 / DA-15-C-fix6-1 (15-C-fix7): an attacker (or just organic traffic) rotating
# `(action, user_id, client_ip)` keys would otherwise grow this dict forever (process
# lifetime, no eviction) -- a slow memory-DoS vector, same shape as the pre-existing
# `RateLimiter._buckets` (`ratelimit.py`). Bounded with a HARD cap, amortised O(1) per call:
# the map is an `OrderedDict` kept in last-write order (every write moves its key to the
# end, so the FRONT is always the single least-recently-written entry); `_prune_...` below
# pops expired entries only from the front, and once popping stops (the front entry is not
# yet expired) it also evicts that one front entry if the map is still at the cap, giving a
# true `len(map) <= _RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS` bound at all times, not just "usually".
# Residual limit, same class as `RateLimiter._buckets`, documented in the ADR (15-C-fix5/
# fix6/fix7 sections): the ONE key evicted purely to enforce the hard cap (not because its
# cooldown expired) pays one extra audit row on its very next 429 instead of continuing to
# coalesce for the rest of its original window -- never a SKIPPED row, just one written
# slightly earlier than the cooldown would otherwise have allowed. This is a per-replica,
# in-memory structure too (each Azure replica keeps its own independent map).
_RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS = 1000
_rate_limit_block_audit_lock = threading.Lock()
_rate_limit_block_audit_last_write: OrderedDict[str, float] = OrderedDict()


def _prune_rate_limit_block_audit_last_write(now: float) -> None:
    """Called under ``_rate_limit_block_audit_lock``, right before a new key is written.
    Amortised O(1): ``_rate_limit_block_audit_last_write`` is kept in last-write order (every
    write below moves its key to the end), so the FRONT of the map is always the single
    oldest (least recently written) entry -- once it is not expired, nothing behind it can be
    either, so the while-loop below never scans the whole map. Each ``popitem(last=False)``
    removes one entry that was inserted exactly once, so the total number of pops across the
    process' lifetime can never exceed the total number of inserts -- O(1) amortised per
    call, not O(n) per call under a sustained flood (DA-15-C-fix6-1).

    Hard bound: after sweeping every already-expired front entry, if the map is STILL at or
    over the cap (a single-window flood of more than the cap's worth of distinct keys, none
    expired yet), evict the one remaining oldest entry anyway -- a true
    ``len(map) <= _RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS`` at all times, never "briefly above it".
    That evicted key's own cooldown is simply forgotten early; its next 429 writes one extra
    audit row instead of coalescing for the rest of its original window -- acceptable and
    documented, never a skipped row for anyone."""
    m = _rate_limit_block_audit_last_write
    while m:
        oldest_key = next(iter(m))
        if now - m[oldest_key] < _RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS:
            break
        m.popitem(last=False)
    if len(m) >= _RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS:
        m.popitem(last=False)


def _record_rate_limit_block(action: str, user_id: uuid.UUID | None, client_ip: str) -> None:
    """T15.3.2/15-C-fix5: a ``rate_limit_block`` audit event, written SYNCHRONOUSLY by the
    caller right before it raises its own 429 (never via ``BackgroundTasks`` -- see the
    comment above this function for why that never worked) -- same "own short-lived
    engine, never raises" contract as ``rag_app.purger.run_one_in_background``. Coalesced
    per ``(action, user_id, client_ip)`` key (module-level cooldown, see above) so a
    sustained flood past an already-exhausted bucket writes at most one row per cooldown
    window, never one per request; an audit-write failure is always best-effort (logged,
    swallowed) and must never turn the caller's 429 into a 500."""
    key = f"{action}:{user_id}:{client_ip}"
    now = time.monotonic()
    with _rate_limit_block_audit_lock:
        last = _rate_limit_block_audit_last_write.get(key)
        if last is not None and now - last < _RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS:
            return
        _prune_rate_limit_block_audit_last_write(now)
        # Explicit pop + re-insert (not a plain `m[key] = now`): `OrderedDict.__setitem__`
        # on an ALREADY-PRESENT key updates the value in place but does NOT move it to the
        # end -- the prune loop above relies on the front of the map always being the
        # single oldest (least recently written) entry, which only holds if every write,
        # including a re-write of an existing-but-expired key, lands at the end.
        _rate_limit_block_audit_last_write.pop(key, None)
        _rate_limit_block_audit_last_write[key] = now
    engine = None
    try:
        from sqlalchemy.orm import Session as _Session

        # 15-C-fix5: `make_engine()` itself is now INSIDE the try -- this call is on the
        # live, synchronous 429 path (it never was before this fix, when it only ran via a
        # dropped `BackgroundTask`), and an engine-creation failure (bad URL, DB outage)
        # must degrade exactly like a write failure, never propagate and turn the 429 into
        # a 500 (caught for real by this module's own failure-injection test).
        engine = make_engine()
        with _Session(engine) as session:
            audit.record_event(
                session,
                audit.EVENT_RATE_LIMIT_BLOCK,
                user_id=user_id,
                target=action,
                result="blocked",
                ip_hmac_value=audit.ip_hmac(get_settings().lockout_hmac_secret, client_ip),
            )
            session.commit()
    except Exception:  # noqa: BLE001 - best-effort audit write, never fails the 429 itself
        logger.exception("rate-limit audit write failed for action=%s", action)
    finally:
        if engine is not None:
            engine.dispose()


def rate_limit_chat(
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """Keyed by user + real IP (T12.1.6): the authenticated user's id (set by
    ``get_current_user`` on ``request.state.user_id`` -- it always runs before this
    dependency on every chat route) plus the client IP, so one Azure-internal address never
    buckets every user together once the BFF is in front."""
    cost = get_settings().rate_limit_chat_cost
    user_id = getattr(request.state, "user_id", None)
    key = f"chat:{user_id}:{_client_ip(request)}" if user_id else f"chat:{_client_ip(request)}"
    if not limiter.allow(key, cost=cost):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="chat").inc()
        _record_rate_limit_block("chat", user_id, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(rate_limit_chat)


def require_chat_not_paused(request: Request, session: SessionDep) -> None:
    """T15.14.1 (block 15-switches-wire): the Chat emergency switch's real request-path
    enforcement -- refuses a chat turn while ``chat:pause_all`` (every user) or this
    caller's own ``chat:pause_user:<id>`` is engaged (``rag_app.switches.store.
    is_chat_paused_for``). Added to every real chat entry point: ``POST /chat/stream``
    (``rag_app.api.conversations``) and the dormant ``POST /stream/v2/chat``
    (``rag_app.api.features.stream_v2``, mounted only in the preview-all shape, T15.10.1) --
    an already-open session is checked on its very next chat call too, same as
    ``rag_app.api.auth.get_current_user``'s per-request suspend check, there is no
    login-time short-circuit for chat.

    Same ordering reliance as ``rate_limit_chat`` right above: ``request.state.user_id`` is
    set by ``get_current_user``, which a route's own ``require_permission``/``CurrentUserDep``
    sub-dependency always resolves BEFORE this one (declared later in the route's own
    ``dependencies=`` list) -- never read here directly from ``CurrentUserDep`` itself, which
    would need importing ``rag_app.api.auth`` from this module (a cycle: ``auth`` already
    imports ``SessionDep`` etc. from here).

    FAILS CLOSED (security control, unlike the non-security ``email:pause_sends`` check,
    which fails open): a store read error propagates as a plain 500, never silently lets a
    paused chat turn through."""
    user_id = getattr(request.state, "user_id", None)
    if is_chat_paused_for(session, user_id):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "chat is paused")


def rate_limit_account(action: str) -> Callable[..., None]:
    """T12.5.2 (route walker): a generic per-account rate limit for an authenticated route
    that has no more specific bucket of its own (chat has ``rate_limit_chat``, MFA guessing
    has ``rag_app.api.admin._rate_limit_mfa``, email actions have ``rate_limit_email``).
    Keyed the same way as ``rate_limit_chat`` -- the authenticated user id (set by
    ``get_current_user`` on ``request.state.user_id``, which always runs first on every
    route this guards) plus the real client IP -- reusing the SAME shared token bucket
    (``get_rate_limiter``); ``action`` only separates one route's bucket from another's."""

    def _dependency(
        request: Request,
        limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        user_id = getattr(request.state, "user_id", None)
        key = f"{action}:{user_id}:{_client_ip(request)}"
        if not limiter.allow(key, cost=1.0):
            metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="account").inc()
            _record_rate_limit_block(action, user_id, _client_ip(request))
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")

    RATE_LIMIT_DEPENDENCIES.add(_dependency)
    return _dependency


def rate_limit_csp_report(
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """``/csp-report`` (T12.2.2, E5): no account to key by (unauthenticated, no session) --
    the real client IP (T12.1.6) alone, so one noisy/hostile reporter cannot drown out
    everyone else's genuine reports either."""
    if not limiter.allow(f"csp-report:{_client_ip(request)}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="csp_report").inc()
        _record_rate_limit_block("csp_report", None, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(rate_limit_csp_report)


def rate_limit_sso(
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """``/auth/sso/login`` and ``/auth/sso/callback`` (optional SSO, dormant/X13): no
    account to key by (unauthenticated, no session yet) -- the real client IP alone, same
    shape as ``rate_limit_csp_report`` above."""
    if not limiter.allow(f"sso:{_client_ip(request)}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="sso").inc()
        _record_rate_limit_block("sso", None, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(rate_limit_sso)


_wake_rate_limiter: RateLimiter | None = None


def get_wake_rate_limiter() -> RateLimiter:
    """DEC-050 (T13.J4-fix, DA-13-J3J4-5): ``GET /wake``'s OWN bucket -- a separate
    ``RateLimiter`` instance, not just a different key on the shared one
    (``get_rate_limiter``), because capacity/refill are INSTANCE-level, applied to every
    key on that instance alike. Default 1 request / 60s per key
    (``wake_rate_limit_capacity``/``wake_rate_limit_refill_per_second``) -- far tighter than
    the generic 60-capacity/1-per-second bucket every other unauthenticated route uses,
    which a single actor sustaining ~1 req/s could exploit forever. Now that `/wake` only
    ever proves "the backend process answered" (DEC-050 -- it no longer triggers the Ollama
    warm-up at all), a tight bucket costs genuine callers nothing: one ping per page load is
    already far below this limit."""
    global _wake_rate_limiter
    if _wake_rate_limiter is None:
        settings = get_settings()
        _wake_rate_limiter = RateLimiter(
            settings.wake_rate_limit_capacity, settings.wake_rate_limit_refill_per_second
        )
    return _wake_rate_limiter


def rate_limit_wake_narrow(
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_wake_rate_limiter)],
) -> None:
    """``GET /wake`` (DEC-050, T13.J4-fix): same shape as ``rate_limit_csp_report`` -- no
    account to key by (unauthenticated by design, no session), the real client IP alone --
    but through :func:`get_wake_rate_limiter`'s own much tighter bucket instead of the
    shared one every other unauthenticated route uses."""
    if not limiter.allow(f"wake:{_client_ip(request)}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="wake").inc()
        _record_rate_limit_block(RATE_LIMIT_BLOCK_ACTION_WAKE, None, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(rate_limit_wake_narrow)


async def rate_limit_login(
    request: Request,
    limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
) -> None:
    """Keyed by account + real IP (T12.1.6): the submitted email (read from the raw body here
    -- NOT a typed ``LoginRequest`` parameter, which would make FastAPI treat this as a
    SECOND body field and embed the JSON contract) plus the client IP. A malformed body
    degrades to IP-only limiting; the endpoint's own body validation still 422s it."""
    email = "unknown"
    try:
        payload = await request.json()
        if isinstance(payload, dict) and isinstance(payload.get("email"), str):
            email = payload["email"]
    except Exception:  # noqa: BLE001 - not JSON / no body: the endpoint's own 422 covers it
        pass
    if not limiter.allow(f"login:{email}:{_client_ip(request)}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="login").inc()
        # T15.3.2: never the submitted email itself (target) -- same enumeration-safe
        # collapse as the rest of the login path; the event alone is the signal.
        _record_rate_limit_block("login", None, _client_ip(request))
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")


RATE_LIMIT_DEPENDENCIES.add(rate_limit_login)


def rate_limit_email(action: str) -> Callable[..., Coroutine[Any, Any, None]]:
    """T12.4.8: a dependency factory (one call site per action -- ``register``,
    ``resend-verification``, ``forgot-password``, ``verify``) wrapping
    ``rag_app.email_abuse.EmailAbuseLimiter.allow`` (X10, atomic per bucket). The submitted
    email is read from the raw body (same reasoning as ``rate_limit_login``: a typed body
    parameter here would duplicate the route's own Pydantic model).

    **DA-gaps-sec-1 fix (2026-12-16).** A body with no ``email`` field (``VerifyEmailRequest``,
    used by ``/auth/verify``) used to collapse every caller's recipient/recipient-IP identity
    to the literal string ``"unknown"`` -- NOT the documented "degrades to IP+global limiting
    only": the recipient and recipient-IP buckets still engaged, just keyed identically for
    every caller, turning the pure-recipient bucket into one shared, route-wide 20/hour cap
    across EVERY caller's verify clicks, not per account (see the gaps-sec block's DA
    finding for the exact lockout scenario). A body with a ``token``
    field instead now keys on that token -- each verification token belongs to exactly one
    account, so this restores "per account" semantics without ever storing/logging the raw
    token: ``EmailAbuseLimiter.allow`` immediately HMACs whatever string it is given with its
    own per-process salt (``_recipient_digest``) and never keeps the input itself. Only a
    truly malformed/missing body (fails the route's own 422 anyway) still falls back to the
    shared ``"unknown"`` key."""

    async def _dependency(
        request: Request,
        limiter: Annotated[EmailAbuseLimiter, Depends(get_email_abuse_limiter)],
    ) -> None:
        identity = "unknown"
        try:
            payload = await request.json()
            if isinstance(payload, dict):
                if isinstance(payload.get("email"), str):
                    identity = payload["email"]
                elif isinstance(payload.get("token"), str):
                    identity = payload["token"]
        except Exception:  # noqa: BLE001 - not JSON / no body: the endpoint's own 422 covers it
            pass
        if not limiter.allow(action, _client_ip(request), identity):
            metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="email").inc()
            _record_rate_limit_block(action, None, _client_ip(request))
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")

    RATE_LIMIT_DEPENDENCIES.add(_dependency)
    return _dependency
