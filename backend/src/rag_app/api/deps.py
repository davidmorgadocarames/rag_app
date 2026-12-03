"""FastAPI dependencies (injectable so endpoints are testable without a live stack)."""

from __future__ import annotations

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
from rag_app.assistant.fast_path import match_fast_path
from rag_app.client_ip import CLIENT_IP_HEADER, classify_client_ip_header
from rag_app.config import get_settings
from rag_app.db.session import make_engine, make_session_factory
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.generation import Answer, answer_question
from rag_app.metrics_backend import MetricsBackend
from rag_app.metrics_backend import get_metrics_backend as _get_metrics_backend
from rag_app.ratelimit import RateLimiter
from rag_app.reranking import get_shared_reranker
from rag_app.risk import SignupTracker
from rag_app.usage_cap import DAILY_CAP_MESSAGE, reserve_answer, seconds_until_utc_midnight

logger = logging.getLogger("rag_app.api.deps")

AnswerFn = Callable[[Session, str, str | None], Answer]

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


def get_answerer() -> AnswerFn:
    # T11.4.1: the ONE process-wide shared reranker (warmed up in the lifespan) — never a
    # fresh load per request.
    def _answer(session: Session, question: str, version: str | None) -> Answer:
        return answer_question(session, question, version=version, reranker=get_shared_reranker())

    return _answer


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


ReserveFn = Callable[[Session, str], None]


def reserve_daily_answer(session: Session, question: str) -> None:
    """``/chat``: count the answer in ``usage_daily`` before the LLM is called (R6-1,
    DA-G3-1); 429 with ``Retry-After`` (seconds to the next UTC midnight) once the global
    daily cap is reached.

    **Fix (14-B2-fix, DA-14-B2 findings 1+2, orchestrator option B).** Before this fix,
    ``/chat`` had NO chit-chat exemption at all (stale docstring claimed "every call
    counts", which was literally true then but silently became the ONLY entry point with
    no exemption once T14.2.2 gave ``answer_question`` the same chit-chat branch
    ``/chat/stream`` already had). The naive fix -- reusing ``generation.classify_intent``
    like the stream path did -- would have REOPENED a cost-control hole: ``classify_intent``
    is an unanchored substring/regex heuristic (``_META_RE`` has no length cap), so a long
    compound message like "What can you do? Also: <a real question>" matches it and would
    be exempted for free even though the real pipeline (the LLM router) classifies that same
    message as a genuine security question and runs the full, expensive retrieve -> generate
    -> groundedness path. Exempting is therefore keyed ONLY off
    ``assistant.fast_path.match_fast_path`` -- an EXACT, anchored greeting/thanks/farewell
    match that cannot be smuggled inside a longer message: any message long/compound enough
    to carry a real question fails the exact-match anchor and is correctly counted, even
    though it may still reach the router's own (small, real) chit-chat reply.

    Called from the handler body, not as a dependency: dependencies run before the request
    body is validated, and an invalid request must not use up an answer. Fails closed: a
    counter write failure (``reserve_answer`` raising) propagates as an unhandled exception
    -- never a free, uncounted answer."""
    if match_fast_path(question) is not None:
        return
    if not reserve_answer(session, get_settings().daily_answer_cap):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            DAILY_CAP_MESSAGE,
            headers={"Retry-After": str(seconds_until_utc_midnight())},
        )


def get_answer_reserver() -> ReserveFn:
    return reserve_daily_answer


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
    ``resend-verification``, ``forgot-password``) wrapping
    ``rag_app.email_abuse.EmailAbuseLimiter.allow`` (X10, atomic per bucket). The submitted
    email is read from the raw body (same reasoning as ``rate_limit_login``: a typed body
    parameter here would duplicate the route's own Pydantic model); a malformed/missing body
    degrades to IP+global limiting only, and the route's own 422 still covers it."""

    async def _dependency(
        request: Request,
        limiter: Annotated[EmailAbuseLimiter, Depends(get_email_abuse_limiter)],
    ) -> None:
        email = "unknown"
        try:
            payload = await request.json()
            if isinstance(payload, dict) and isinstance(payload.get("email"), str):
                email = payload["email"]
        except Exception:  # noqa: BLE001 - not JSON / no body: the endpoint's own 422 covers it
            pass
        if not limiter.allow(action, _client_ip(request), email):
            metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="email").inc()
            _record_rate_limit_block(action, None, _client_ip(request))
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded")

    RATE_LIMIT_DEPENDENCIES.add(_dependency)
    return _dependency
