"""Per-user daily LLM token budget (T15.4.6, block 15-D).

Distinct from ``rag_app.usage_cap`` (a GLOBAL, per-UTC-day answer-COUNT cap shared by every
user together, ``usage_daily``): this module caps real LLM token SPEND per ACCOUNT, per UTC
day, in the ``daily_token_budget`` table (migration 0010, T15.3.1 -- created early so Phase 15
authors exactly one migration; this module is the code 15-D adds to read/write it). The same
table/day key is meant to be shared with Phase 17's future background workers (the task list's
T15.4.6 own wording) -- not built yet, nothing here assumes a particular caller.

**Wired into ``/chat/stream``** (``api.conversations._reserve_stream_answer`` checks the
budget before the pipeline runs and ``_chat_events`` adds the turn's real usage afterwards)
-- the real production chat entry point. The legacy, non-streaming ``POST /chat``
(``generation.answer_question`` called directly, with no ``Usage`` accounting of its own)
was removed entirely (T15.21.5, guardrail-fix-1, DEC-119) -- the gap this docstring used to
call "deferred" no longer exists because the route it would have applied to does not either.

**DEBT-098 fix (gaps-sec).** The dormant stream-v2 start route
(``api.features.stream_v2.start_chat_task``) reuses the SAME ``_reserve_stream_answer`` call
before it ever creates a task, closing the Denial-of-Wallet hole it would otherwise ship
with -- but ``streaming.runner.run_stream_chat_task`` (the worker that actually drives the
pipeline for that route) does not yet call ``add_user_tokens`` with the turn's real usage
once it finishes, unlike ``/chat/stream``'s own ``_chat_events``. A dormant turn is therefore
checked against the budget at the door but its real spend is not added back to it -- a
documented follow-up for whoever promotes stream-v2 out of ``stage="dormant"``, not a silent
gap: nothing here assumes every caller keeps this symmetry.

**Enforcement shape: check-before / add-after, not one atomic statement (X10 note).**
``within_daily_token_budget`` reads today's running total before the pipeline starts;
``add_user_tokens`` adds the real total afterwards, once it is known (token counts are only
available AFTER the LLM call returns -- unlike ``usage_cap.reserve_answer``'s answer-COUNT
cap, which can reserve a fixed cost of exactly 1 upfront). Two concurrent requests from the
SAME user both under the cap can therefore both proceed and together slightly exceed it --
worst case, one extra answer's worth of tokens. This is a cost-control SOFT cap, not a
single-use/security resource (X10's hard atomicity rule targets reset tokens, lockout
counters -- state a race could let an attacker consume twice); a user racing their own cap is
not a security boundary. A stricter, fully atomic version (an upfront worst-case token
RESERVATION, mirroring ``usage_cap.reserve_answer``'s shape) is a documented follow-up, not
built here.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger("rag_app.token_budget")

DAILY_TOKEN_BUDGET_CODE = "daily_token_budget_reached"
DAILY_TOKEN_BUDGET_MESSAGE = (
    "You've reached your daily usage limit for answers. Please try again after midnight UTC."
)

_CHECK_SQL = text("SELECT tokens_used FROM daily_token_budget WHERE user_id = :uid AND day = :day")
_ADD_SQL = text(
    "INSERT INTO daily_token_budget AS d (user_id, day, tokens_used) VALUES (:uid, :day, :n)"
    " ON CONFLICT (user_id, day) DO UPDATE SET tokens_used = d.tokens_used + EXCLUDED.tokens_used"
)


def utc_today(now: dt.datetime | None = None) -> dt.date:
    return (now or dt.datetime.now(dt.UTC)).astimezone(dt.UTC).date()


def user_tokens_used_today(
    session: Session, user_id: uuid.UUID, *, now: dt.datetime | None = None
) -> int:
    """Today's (UTC) running token total for ``user_id``, or 0 when no row exists yet."""
    day = utc_today(now)
    row = session.execute(_CHECK_SQL, {"uid": user_id, "day": day}).first()
    return int(row[0]) if row is not None else 0


def within_daily_token_budget(
    session: Session, user_id: uuid.UUID, cap: int, *, now: dt.datetime | None = None
) -> bool:
    """Whether ``user_id`` may still answer today under ``cap`` tokens. ``cap <= 0`` means
    the budget is off (always True, the database is not touched) -- same convention as
    ``usage_cap.reserve_answer``'s own ``cap <= 0``."""
    if cap <= 0:
        return True
    return user_tokens_used_today(session, user_id, now=now) < cap


def add_user_tokens(
    session: Session, user_id: uuid.UUID, tokens: int, *, now: dt.datetime | None = None
) -> None:
    """Add a finished turn's real tokens to today's row for ``user_id`` (best effort -- never
    breaks a reply that already succeeded). Mirrors ``usage_cap.add_tokens``'s own shape."""
    if tokens <= 0:
        return
    day = utc_today(now)
    try:
        session.execute(_ADD_SQL, {"uid": user_id, "day": day, "n": int(tokens)})
        session.commit()
    except Exception as exc:  # noqa: BLE001 - accounting must not fail an already-sent answer
        session.rollback()
        logger.warning("daily_token_budget: tokens not added (%s)", type(exc).__name__)
