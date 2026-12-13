"""Unit tests for the token-bucket rate limiter (deterministic via explicit now)."""

from __future__ import annotations

from rag_app.ratelimit import RateLimiter, TokenBucket


def test_bucket_consume_then_exhaust() -> None:
    bucket = TokenBucket(capacity=10, refill_per_second=1, tokens=10, updated_at=0.0)
    assert bucket.consume(6, now=0.0) is True  # 10 -> 4
    assert bucket.consume(6, now=0.0) is False  # only 4 left


def test_bucket_refills_over_time() -> None:
    bucket = TokenBucket(capacity=10, refill_per_second=1, tokens=0, updated_at=0.0)
    assert bucket.consume(5, now=3.0) is False  # only 3 refilled
    assert bucket.consume(5, now=5.0) is True  # 5 refilled


def test_bucket_caps_at_capacity() -> None:
    bucket = TokenBucket(capacity=10, refill_per_second=1, tokens=0, updated_at=0.0)
    assert bucket.consume(10, now=1000.0) is True  # refill capped at capacity


def test_rate_limiter_is_per_key() -> None:
    limiter = RateLimiter(capacity=2, refill_per_second=0)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # key "a" exhausted
    assert limiter.allow("b", 1, now=0) is True  # separate key unaffected


# --- T15.21.8 (block guardrail-fix-2, guardrail-confirm X2): eviction ---------------------


def test_rate_limiter_bounds_memory_under_unbounded_key_rotation() -> None:
    """Fails on pre-guardrail-fix-2 code: `_buckets` grew one entry per distinct key
    forever. An attacker rotating identities (IP/email) must not grow memory without
    bound."""
    limiter = RateLimiter(capacity=1, refill_per_second=0, max_buckets=50)
    for i in range(1000):
        limiter.allow(f"key-{i}", 1, now=float(i))
    assert len(limiter._buckets) <= 50


def test_rate_limiter_lru_eviction_keeps_the_most_recently_used_key() -> None:
    """Over the cap, the LEAST recently touched key is evicted first -- re-touching a key
    moves it to the back of the eviction order."""
    limiter = RateLimiter(capacity=5, refill_per_second=0, max_buckets=2)
    limiter.allow("a", 1, now=0)
    limiter.allow("b", 1, now=0)
    limiter.allow("a", 1, now=0)  # "a" touched again -> "b" is now the LRU victim
    limiter.allow("c", 1, now=0)  # over capacity -> evicts "b", never "a" or "c"
    assert set(limiter._buckets.keys()) == {"a", "c"}


def test_rate_limiter_evicts_an_idle_bucket_once_it_would_truly_be_full_again() -> None:
    """An exhausted bucket for key "a" IS dropped and recreated fresh (full capacity again)
    once it has been idle long enough that true refill math already says it would be back at
    full capacity anyway (`idle_ttl_seconds` here, 10s, is well past the 2s a `capacity=2,
    refill_per_second=1` bucket needs to fully refill from empty) -- proving idle entries are
    actually evicted, not merely capped, in the case where doing so cannot change the
    allow/deny outcome."""
    limiter = RateLimiter(capacity=2, refill_per_second=1, idle_ttl_seconds=10)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # exhausted
    assert limiter.allow("a", 1, now=11) is True  # idle 11s > ttl 10s AND > 2s to refill fully
    assert limiter.allow("a", 1, now=11) is True
    assert limiter.allow("a", 1, now=11) is False


def test_rate_limiter_idle_eviction_never_grants_more_tokens_than_true_refill_math_allows() -> (
    None
):
    """DA-guardrail-fix-2-2 repro. Fails on pre-fix code: a `refill_per_second=0` bucket can
    NEVER naturally recover once exhausted -- true refill math says it stays at 0 tokens
    forever -- yet the pre-fix `_evict_idle` dropped it unconditionally once `idle_ttl_seconds`
    had elapsed, so the next request recreated it at full `capacity` regardless. That is an
    outright bypass: an attacker who exhausts the budget just has to go idle for
    `idle_ttl_seconds` (here, far longer than that even) to get a full budget back, instead of
    actually waiting out a refill that never happens."""
    limiter = RateLimiter(capacity=2, refill_per_second=0, idle_ttl_seconds=10)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # exhausted, no refill at all
    # Idle for WAY past idle_ttl_seconds -- true refill math still says 0 tokens.
    assert limiter.allow("a", 1, now=100_000) is False


def test_rate_limiter_idle_eviction_never_grants_more_than_the_true_partial_refill() -> None:
    """Same DA-guardrail-fix-2-2 repro with a slow (non-zero) refill rate that has not fully
    recovered by the time `idle_ttl_seconds` elapses: `capacity=10, refill_per_second=1`
    needs 10s to refill from empty, but `idle_ttl_seconds=3` elapses well before that. True
    refill math at `now=5` (5s idle) grants exactly 5 tokens, never the full 10."""
    limiter = RateLimiter(capacity=10, refill_per_second=1, idle_ttl_seconds=3)
    assert limiter.allow("a", 10, now=0) is True  # exhaust from full
    assert limiter.allow("a", 6, now=5) is False  # true refill math: only 5 available
    assert limiter.allow("a", 5, now=5) is True  # exactly the true partial refill


def test_rate_limiter_idle_eviction_never_touches_a_bucket_within_the_ttl() -> None:
    """Behaviour of existing limits is unchanged: a key accessed again WITHIN the TTL keeps
    its own (possibly exhausted) bucket state -- it is never reset early."""
    limiter = RateLimiter(capacity=2, refill_per_second=0, idle_ttl_seconds=10)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # exhausted
    assert limiter.allow("a", 1, now=5) is False  # still within the ttl -- still exhausted
