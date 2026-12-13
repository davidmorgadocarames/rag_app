"""Token-bucket rate limiting.

The bucket logic is pure and deterministic (``consume`` takes ``now``) so it is easy to
unit-test. The in-memory ``RateLimiter`` is fine for a single instance; a multi-instance
deployment would back this with Redis. Cost-aware: a request can consume more than one
token (an expensive LLM call costs more), which defends against Denial-of-Wallet.

**Eviction (T15.21.8, block guardrail-fix-2, guardrail-confirm X2):** before this block,
``_buckets`` grew one entry per distinct key FOREVER -- an attacker rotating IPs/emails
(every limiter here is keyed by one of those, see ``api/deps.py``/``email_abuse.py``/
``spray_guard.py``) could grow this dict without bound. ``_buckets`` is now an
``OrderedDict`` kept in least-recently-used order (``move_to_end`` on every touch): idle
buckets (untouched for ``idle_ttl_seconds``, using the SAME caller-supplied/deterministic
``now`` every ``consume`` already takes -- never the wall clock) are dropped from the FRONT
on every call, and a hard ``max_buckets`` cap evicts the (still) least-recently-used entries
if idle eviction alone was not enough.

**DA-guardrail-fix-2-2 (fix round 1):** an idle bucket is only actually dropped once true
refill math (``tokens + idle_elapsed * refill_per_second``) says it would ALREADY be back at
full ``capacity`` by now -- never merely because ``idle_ttl_seconds`` elapsed. The original
claim that "idle eviction never changes the OUTCOME under normal load" held only as long as
``idle_ttl_seconds >= capacity / refill_per_second`` for every limiter, an invariant nothing
enforced; a slow- or zero-refill limiter going idle past the TTL would come back with MORE
tokens than it would ever have earned for real (an attacker could bypass an exhausted budget
by simply going idle, instead of waiting out the real refill). A bucket that is not yet
provably full is left in place, stale, until its own next ``consume()`` call applies the same
true-elapsed refill math for real -- so the allow/deny OUTCOME genuinely never changes,
unconditionally, not just under a precondition nothing checks.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

# Generous enough that no existing caller (chat/login/wake/CSP/MFA/email/spray limiters,
# `api/deps.py`/`email_abuse.py`/`spray_guard.py`/`api/admin.py`) ever hits either bound
# under normal traffic -- both exist to BOUND memory under key rotation, not to change any
# existing limiter's allow/deny behaviour.
DEFAULT_MAX_BUCKETS = 50_000
DEFAULT_IDLE_TTL_SECONDS = 3600.0


@dataclass
class TokenBucket:
    capacity: float
    refill_per_second: float
    tokens: float
    updated_at: float

    def consume(self, amount: float, now: float) -> bool:
        elapsed = max(0.0, now - self.updated_at)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_second)
        self.updated_at = now
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False


class RateLimiter:
    """In-memory registry of token buckets keyed by an identity (IP or user id)."""

    def __init__(
        self,
        capacity: float,
        refill_per_second: float,
        *,
        max_buckets: int = DEFAULT_MAX_BUCKETS,
        idle_ttl_seconds: float = DEFAULT_IDLE_TTL_SECONDS,
    ) -> None:
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.max_buckets = max_buckets
        self.idle_ttl_seconds = idle_ttl_seconds
        self._buckets: OrderedDict[str, TokenBucket] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0, now: float | None = None) -> bool:
        moment = time.monotonic() if now is None else now
        with self._lock:
            # Idle eviction FIRST, on the buckets as they stood before this call touches
            # `key` -- `_buckets` is kept in least-recently-used order, so the front is
            # always the most idle entry; stop at the first one still within the TTL (every
            # entry behind it was touched more recently, so none of them can be idle-expired
            # either). If `key` itself is the one evicted here (it was idle too), it is
            # recreated fresh right below, same as a brand-new key.
            self._evict_idle(moment)
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(
                    capacity=self.capacity,
                    refill_per_second=self.refill_per_second,
                    tokens=self.capacity,
                    updated_at=moment,
                )
            else:
                self._buckets.move_to_end(key)
            self._buckets[key] = bucket
            self._evict_over_capacity()
            return bucket.consume(cost, moment)

    def _evict_idle(self, moment: float) -> None:
        while self._buckets:
            oldest_key, oldest_bucket = next(iter(self._buckets.items()))
            idle_elapsed = moment - oldest_bucket.updated_at
            if idle_elapsed <= self.idle_ttl_seconds:
                break
            # DA-guardrail-fix-2-2 (medium): only drop the bucket (letting the key's next
            # request recreate it at full capacity) once true refill math says it would
            # ALREADY be at full capacity by now -- dropping it any earlier would hand out
            # more tokens than continuously tracking it ever would (a zero- or slow-refill
            # bucket must keep decaying for real, not get a free top-up just by going idle
            # past the TTL; `refill_per_second == 0` falls out of the same formula: it can
            # never reach `capacity` unless it was never below it, so it is simply never
            # evicted). The LRU order guarantees every later entry is idle for LESS time, so
            # if the oldest one is not yet provably full, none behind it can be either.
            refilled = oldest_bucket.tokens + idle_elapsed * oldest_bucket.refill_per_second
            if refilled < oldest_bucket.capacity:
                break
            del self._buckets[oldest_key]

    def _evict_over_capacity(self) -> None:
        while len(self._buckets) > self.max_buckets:
            self._buckets.popitem(last=False)
