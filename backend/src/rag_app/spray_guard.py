"""Per-IP spraying guard (T15.11.1, 12-attack review req C1).

The existing login/MFA guessing limits in this codebase (``rag_app.api.deps.
rate_limit_login``, keyed by ``email:ip``; ``rag_app.api.admin._rate_limit_mfa``, keyed by
``user_id``; ``rag_app.lockout``/``rag_app.mfa``'s per-account lockout counters, keyed by
email/``user_id``) all bucket by the TARGET ACCOUNT. An attacker who spreads guesses across
MANY DIFFERENT accounts from the SAME IP never exhausts any single one of those buckets --
each new target starts with a fresh budget. This module buckets by the real client IP
ALONE, counting only FAILED attempts (never successful ones -- a legitimate shared-IP
office or NAT must never be blocked by its own ordinary traffic): a spraying run across
accounts burns through this ONE shared, IP-keyed budget regardless of which account it is
currently guessing, so it still runs out even though no single account's own counter ever
crosses its threshold.

In-memory token bucket (``rag_app.ratelimit.RateLimiter``, the same primitive
``rate_limit_login``/``rate_limit_chat`` already use) -- same precedent as
``rag_app.risk.SignupTracker``: a security SIGNAL layered on top of the per-account
controls, not a replacement for them. Losing the bucket on a process restart only resets
the window; it never weakens the account-level lockout/rate-limit, which is the primary
control."""

from __future__ import annotations

from fastapi import HTTPException, Request, status

from rag_app import metrics
from rag_app.api.deps import _client_ip, _record_rate_limit_block
from rag_app.ratelimit import RateLimiter

# Deliberately much tighter than the generic per-route buckets (60 capacity / 1 per second)
# but generous enough that a real, single account's own handful of retries never trips it:
# a spraying run has to touch several DIFFERENT accounts' worth of failures from the same
# address before this budget runs out.
SPRAY_GUARD_CAPACITY = 20.0
SPRAY_GUARD_REFILL_PER_SECOND = 1.0 / 20.0  # 1 recovered token every 20s

_spray_limiter: RateLimiter | None = None


def get_spray_limiter() -> RateLimiter:
    """Lazy singleton, same pattern as ``rag_app.api.deps.get_rate_limiter`` -- a SEPARATE
    instance from the generic shared bucket (capacity/refill are per-instance, applied to
    every key alike; this guard's much tighter budget must never be diluted by every other
    route sharing the same instance)."""
    global _spray_limiter
    if _spray_limiter is None:
        _spray_limiter = RateLimiter(SPRAY_GUARD_CAPACITY, SPRAY_GUARD_REFILL_PER_SECOND)
    return _spray_limiter


def record_spray_failure(request: Request, action: str) -> None:
    """Call from a FAILING login/MFA-verification code path only (never on success --
    counting successes here would just reproduce the generic per-route request limiter,
    and would wrongly penalise a busy, legitimate shared-IP caller). Consumes one token
    from the real client IP's OWN bucket, across every account it has tried under
    ``action`` so far; raises 429 once that shared budget is exhausted, regardless of which
    account this particular failure was against.

    ``action`` only labels the metric/audit row (``"login"``/``"mfa"``) -- the bucket key
    below is the client IP alone, deliberately NOT namespaced by ``action``, so a spraying
    run that mixes login guesses and MFA guesses from the same address still shares one
    budget (the realistic shape: a single compromised/malicious source, not two unrelated
    ones that happen to share a label)."""
    limiter = get_spray_limiter()
    ip = _client_ip(request)
    if not limiter.allow(f"spray:{ip}", cost=1.0):
        metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="spray").inc()
        _record_rate_limit_block(f"spray_{action}", None, ip)
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too many failed attempts from this address",
        )
