"""Per-account, per-channel token bucket for document-generation requests (T17.3b.6, block
docgen-bucket). Dormant/X13 -- the only planned callers, `17-doc-gen`'s enqueue path and
`17-mcp-docgen`'s MCP tool, are not built yet; this module has no `stage` of its own (same as
`rag_app.usage_cap`/`rag_app.token_budget`, both plain-Python service modules a route calls --
nothing here is a FastAPI route/lifespan task for `rag_app.stage.is_mounted` to gate). The
admin HTTP surface that edits a bucket's limits (`rag_app.api.admin_doc_bucket`) IS a route and
is registered `stage="dormant"` there.

**Two independent buckets per account** -- `channel="web"` and `channel="mcp"` are two
different rows (composite primary key `(user_id, channel)`); a stolen MCP personal access
token can drain only the MCP bucket, never the web one, and vice versa.

**Atomicity (no race, X10-shaped).** `consume()` is ONE SQL statement -- the same
``INSERT ... ON CONFLICT ... DO UPDATE ... WHERE ... RETURNING`` template as
`rag_app.usage_cap.reserve_answer`/`rag_app.alerts.events.record_security_event`. Postgres
takes the row lock for the UPDATE and re-evaluates the ``WHERE`` clause against the row's
LATEST committed version, so two concurrent requests against a bucket with exactly one token
left can never both succeed -- the second always sees the first's decrement. There is no
separate SELECT-then-UPDATE anywhere in the hot path.

**Lazy refill, no cron.** Each row stores `refill_anchor` (a timestamp) instead of a
last-refilled-at-exact-moment counter: every read/write computes
``whole_intervals = floor((now - refill_anchor) / refill_seconds)``, clamps
``tokens + whole_intervals`` to `capacity`, and (on a write) advances `refill_anchor` by
exactly ``whole_intervals * refill_seconds`` seconds -- never by the full elapsed time, so a
fractional interval already "in progress" is never lost. Nothing ever runs on a timer; the
refill is entirely a function of the two stored timestamps and `now`.

**Defaults by account type** (`DEFAULTS` below) are code constants used ONLY the first time a
row is created (by `consume()` or by an admin override) -- once a row exists, its own
`capacity`/`refill_seconds` columns are authoritative (an admin edit never resets on the next
request). `21-B` (the demo-department account-type signal) is a soft, not-yet-landed
dependency (PARALLEL_PLAN's own note on this block): every caller gets `DEFAULT_ACCOUNT_TYPE`
("normal") until it lands -- not a silent gap, the soft dependency this module was built
against.

**429 contract for the future consumer.** `consume()` returns a `ConsumeResult`; when
``allowed`` is `False`, the future caller (17-doc-gen/17-mcp-docgen) raises
``HTTPException(429, DOC_BUCKET_EXHAUSTED_MESSAGE, headers={"Retry-After":
str(result.retry_after_seconds)})`` -- the exact same `Retry-After` header shape every other
429 in this codebase already uses (`rag_app.api.auth`/`rag_app.api.admin`'s lockout routes).
`result.next_token_at` is the same instant in ISO form, for a JSON body field. This module
deliberately returns plain data rather than raising itself (same layering as
`rag_app.usage_cap`/`rag_app.token_budget`: a service module has no FastAPI import; the route
that calls it decides the HTTP shape) -- `test_doc_bucket.py` proves the full contract by
building that exact response once, so the shape is exercised even with no real route wired to
it yet.

**Burst -> alert.** Every blocked `consume()` call records ONE
`rag_app.alerts.record_security_event_safe(kind="doc_bucket_exhausted",
dedup_key="doc_bucket_exhausted")` occurrence -- a storm-wide dedup key (never per-account, no
PII in the dedup key), same convention as `account_lockout`/`mfa_lockout`: a burst of 429s
collapses into ONE deduped alert e-mail per the hourly purge cycle, not one per hit.
"""

from __future__ import annotations

import datetime as dt
import math
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import text
from sqlalchemy.orm import Session

Channel = Literal["web", "mcp"]
CHANNELS: tuple[Channel, ...] = ("web", "mcp")

AccountType = Literal["demo", "normal"]

DOC_BUCKET_EXHAUSTED_MESSAGE = "Document request limit reached. Try again after the time shown."


@dataclass(frozen=True)
class BucketDefaults:
    capacity: int
    refill_seconds: int


# PARALLEL_PLAN.md (block docgen-bucket) / PHASE_PLANNING.md 17.3b: demo 5 tokens, +1 every
# 5h; normal 20 tokens, +1 every 72 min.
DEFAULTS: dict[AccountType, BucketDefaults] = {
    "demo": BucketDefaults(capacity=5, refill_seconds=5 * 3600),
    "normal": BucketDefaults(capacity=20, refill_seconds=72 * 60),
}

# Soft dependency on 21-B (demo-department account-type signal, not landed yet) -- every
# caller gets the "normal" profile until that block exists and threads a real account_type
# through (see this module's own docstring).
DEFAULT_ACCOUNT_TYPE: AccountType = "normal"


@dataclass(frozen=True)
class ConsumeResult:
    allowed: bool
    tokens_remaining: int
    capacity: int
    retry_after_seconds: int | None
    next_token_at: dt.datetime | None


@dataclass(frozen=True)
class BucketStatus:
    channel: Channel
    capacity: int
    refill_seconds: int
    tokens_available: int
    exists: bool
    next_token_at: dt.datetime | None


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _available_and_next(
    *, capacity: int, refill_seconds: int, tokens: int, refill_anchor: dt.datetime, now: dt.datetime
) -> tuple[int, dt.datetime | None]:
    """Read-only lazy-refill projection -- never mutates, used by `peek()` and by `consume()`'s
    blocked path to describe the CURRENT state without a second write."""
    elapsed = max(0.0, (now - refill_anchor).total_seconds())
    whole_intervals = int(elapsed // refill_seconds)
    available = min(capacity, tokens + whole_intervals)
    if available >= capacity:
        return available, None
    seconds_into_interval = elapsed - (whole_intervals * refill_seconds)
    seconds_until_next = refill_seconds - seconds_into_interval
    next_token_at = now + dt.timedelta(seconds=max(1.0, seconds_until_next))
    return available, next_token_at


_SELECT_SQL = text(
    "SELECT capacity, refill_seconds, tokens, refill_anchor FROM doc_token_buckets"
    " WHERE user_id = :user_id AND channel = :channel"
)

# One atomic statement (see the module docstring's "Atomicity" section): the INSERT branch
# only ever runs for a brand-new row (defaults, always capacity >= 1 -- see DEFAULTS), so it
# never needs its own WHERE guard; the ON CONFLICT branch is the one a race can hit, and its
# WHERE clause is evaluated against the row's latest committed version under the row lock
# the UPDATE itself takes. `GREATEST(0, ...)` defends against a replica's clock being very
# slightly behind the anchor it itself wrote (never let a token count go backwards).
_CONSUME_SQL = text(
    """
    INSERT INTO doc_token_buckets AS d
        (user_id, channel, capacity, refill_seconds, tokens, refill_anchor, updated_at)
    VALUES (:user_id, :channel, :capacity, :refill_seconds, :capacity - 1, :now, :now)
    ON CONFLICT (user_id, channel) DO UPDATE SET
        tokens = LEAST(
            d.capacity,
            d.tokens + GREATEST(
                0, FLOOR(EXTRACT(EPOCH FROM (:now - d.refill_anchor)) / d.refill_seconds)
            )::int
        ) - 1,
        refill_anchor = d.refill_anchor + (
            GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (:now - d.refill_anchor)) / d.refill_seconds))
            * d.refill_seconds
        ) * interval '1 second',
        updated_at = :now
    WHERE LEAST(
            d.capacity,
            d.tokens + GREATEST(
                0, FLOOR(EXTRACT(EPOCH FROM (:now - d.refill_anchor)) / d.refill_seconds)
            )::int
          ) >= 1
    RETURNING tokens, capacity, refill_seconds, refill_anchor
    """
)

# Admin override (`rag_app.api.admin_doc_bucket`): upserts capacity/refill_seconds only --
# creates a FULL bucket if the account has never used this channel yet, otherwise leaves the
# current `tokens`/`refill_anchor` untouched (an admin raising or lowering a limit never
# resets in-flight usage state).
_ADMIN_SET_SQL = text(
    """
    INSERT INTO doc_token_buckets AS d
        (user_id, channel, capacity, refill_seconds, tokens, refill_anchor, updated_at)
    VALUES (:user_id, :channel, :capacity, :refill_seconds, :capacity, :now, :now)
    ON CONFLICT (user_id, channel) DO UPDATE SET
        capacity = :capacity,
        refill_seconds = :refill_seconds,
        updated_at = :now
    """
)


def peek(
    session: Session,
    user_id: object,
    channel: Channel,
    *,
    account_type: AccountType = DEFAULT_ACCOUNT_TYPE,
    now: dt.datetime | None = None,
) -> BucketStatus:
    """Read-only status -- never creates or mutates a row. A never-used channel reports the
    account type's defaults, full (`exists=False`)."""
    now = now or utc_now()
    row = session.execute(_SELECT_SQL, {"user_id": user_id, "channel": channel}).first()
    if row is None:
        defaults = DEFAULTS[account_type]
        return BucketStatus(
            channel=channel,
            capacity=defaults.capacity,
            refill_seconds=defaults.refill_seconds,
            tokens_available=defaults.capacity,
            exists=False,
            next_token_at=None,
        )
    available, next_token_at = _available_and_next(
        capacity=row.capacity,
        refill_seconds=row.refill_seconds,
        tokens=row.tokens,
        refill_anchor=row.refill_anchor,
        now=now,
    )
    return BucketStatus(
        channel=channel,
        capacity=row.capacity,
        refill_seconds=row.refill_seconds,
        tokens_available=available,
        exists=True,
        next_token_at=next_token_at,
    )


def consume(
    session: Session,
    user_id: object,
    channel: Channel,
    *,
    account_type: AccountType = DEFAULT_ACCOUNT_TYPE,
    now: dt.datetime | None = None,
) -> ConsumeResult:
    """Spends exactly one token from `user_id`'s `channel` bucket, lazily refilling first.
    Commits (same "hot-path, caller does not manage the transaction" convention as
    `rag_app.usage_cap.reserve_answer`). Creates the row with `account_type`'s defaults on
    first use -- a later admin override (`admin_set_limits`) replaces those defaults."""
    now = now or utc_now()
    defaults = DEFAULTS[account_type]
    row = session.execute(
        _CONSUME_SQL,
        {
            "user_id": user_id,
            "channel": channel,
            "capacity": defaults.capacity,
            "refill_seconds": defaults.refill_seconds,
            "now": now,
        },
    ).first()
    if row is not None:
        session.commit()
        return ConsumeResult(
            allowed=True,
            tokens_remaining=row.tokens,
            capacity=row.capacity,
            retry_after_seconds=None,
            next_token_at=None,
        )
    existing = session.execute(_SELECT_SQL, {"user_id": user_id, "channel": channel}).first()
    next_token_at: dt.datetime | None
    if existing is None:
        # Defensive only -- the conflict path above only runs when a row already exists.
        capacity, retry_after = defaults.capacity, defaults.refill_seconds
        next_token_at = now + dt.timedelta(seconds=retry_after)
        tokens_remaining = 0
    else:
        available, next_token_at = _available_and_next(
            capacity=existing.capacity,
            refill_seconds=existing.refill_seconds,
            tokens=existing.tokens,
            refill_anchor=existing.refill_anchor,
            now=now,
        )
        capacity = existing.capacity
        tokens_remaining = available
        retry_after = (
            math.ceil((next_token_at - now).total_seconds()) if next_token_at is not None else 1
        )
    from rag_app.alerts import record_security_event_safe

    record_security_event_safe(
        session, kind="doc_bucket_exhausted", dedup_key="doc_bucket_exhausted"
    )
    session.commit()
    return ConsumeResult(
        allowed=False,
        tokens_remaining=tokens_remaining,
        capacity=capacity,
        retry_after_seconds=max(1, retry_after),
        next_token_at=next_token_at,
    )


def admin_set_limits(
    session: Session,
    user_id: object,
    channel: Channel,
    *,
    capacity: int,
    refill_seconds: int,
    now: dt.datetime | None = None,
) -> BucketStatus:
    """Admin override (`rag_app.api.admin_doc_bucket`): validates and upserts `capacity`/
    `refill_seconds` for one account+channel. The caller is responsible for the audit record
    (`rag_app.admin_audit.record_admin_action`) and the commit, same convention as every other
    admin mutation in this codebase (`rag_app.switches.store.set_switch`)."""
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel: {channel!r}")
    if capacity < 0:
        raise ValueError("capacity must be >= 0")
    if refill_seconds < 1:
        raise ValueError("refill_seconds must be >= 1")
    now = now or utc_now()
    session.execute(
        _ADMIN_SET_SQL,
        {
            "user_id": user_id,
            "channel": channel,
            "capacity": capacity,
            "refill_seconds": refill_seconds,
            "now": now,
        },
    )
    return peek(session, user_id, channel, now=now)
