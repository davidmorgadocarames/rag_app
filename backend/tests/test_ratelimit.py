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


def test_rate_limiter_evicts_an_idle_bucket_after_the_ttl() -> None:
    """Fails on pre-guardrail-fix-2 code: an exhausted bucket for key "a" never recovered
    full capacity early just because it sat idle -- it only refilled gradually via
    `refill_per_second`. Past `idle_ttl_seconds` with NO refill configured, the bucket is
    dropped and recreated fresh (full capacity again) on next access, same as a brand-new
    key -- proving idle entries are actually evicted, not merely capped."""
    limiter = RateLimiter(capacity=2, refill_per_second=0, idle_ttl_seconds=10)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # exhausted, no refill at all
    assert limiter.allow("a", 1, now=11) is True  # idle > ttl -> fresh bucket, full again
    assert limiter.allow("a", 1, now=11) is True
    assert limiter.allow("a", 1, now=11) is False


def test_rate_limiter_idle_eviction_never_touches_a_bucket_within_the_ttl() -> None:
    """Behaviour of existing limits is unchanged: a key accessed again WITHIN the TTL keeps
    its own (possibly exhausted) bucket state -- it is never reset early."""
    limiter = RateLimiter(capacity=2, refill_per_second=0, idle_ttl_seconds=10)
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is True
    assert limiter.allow("a", 1, now=0) is False  # exhausted
    assert limiter.allow("a", 1, now=5) is False  # still within the ttl -- still exhausted
