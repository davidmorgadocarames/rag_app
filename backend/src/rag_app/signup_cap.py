"""Global daily new-account cap (T15.9.1, DEC-072 = E1 + D1).

With public signup closed (``rag_app.config.Settings.auth_mode``), new accounts are only
ever created deliberately -- by an admin (``POST /admin/users``, T15.9.2) today, and by an
invite redemption once 15-G2 ships. This cap bounds how many accounts can be created in one
UTC day, across every mode together, the same reasoning as ``rag_app.usage_cap``'s answer
cap (a cost/abuse guard, not a correctness control).

The counter is ``new_accounts_daily`` (0012): one row per UTC day with ``created_count`` --
no user id, no email, no personal data.

**Reserved before the account is created (same X10/DA-G3-1 shape as
``rag_app.usage_cap.reserve_answer``).** ``reserve_new_account`` counts the slot *before* the
``User`` row is inserted, in ONE statement::

    INSERT … VALUES (today, 1) ON CONFLICT (day)
    DO UPDATE SET created_count = created_count + 1 WHERE created_count < cap
    RETURNING created_count

Postgres locks the day's row for the update and re-checks ``created_count < cap`` on its
latest version, so N concurrent admin-create calls at ``cap - 1`` get exactly one success
(race-safe, no read-then-write). A reservation whose account creation then fails for an
UNRELATED reason (e.g. a duplicate email) gives its slot back (``release_new_account``) --
net effect: the counter only ever reflects SUCCESSFUL creations, as required by T15.9.1.

``NEW_ACCOUNT_DAILY_CAP=0`` switches the cap off (``ENV=dev`` only -- ``ENV=prod`` requires a
positive cap, see ``rag_app.config``); then nothing is read or written.
"""

from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger("rag_app.signup_cap")

NEW_ACCOUNT_CAP_MESSAGE = (
    "The daily limit on new accounts has been reached. Please try again tomorrow."
)

_RESERVE_SQL = text(
    "INSERT INTO new_accounts_daily AS n (day, created_count) VALUES (:day, 1)"
    " ON CONFLICT (day) DO UPDATE SET created_count = n.created_count + 1"
    " WHERE n.created_count < :cap"
    " RETURNING n.created_count"
)
_RELEASE_SQL = text(
    "UPDATE new_accounts_daily SET created_count = created_count - 1"
    " WHERE day = :day AND created_count > 0"
)


def _utc_now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def reserve_new_account(session: Session, cap: int, *, now: dt.datetime | None = None) -> bool:
    """Count one new-account slot for today (UTC) if the cap allows it; False when the cap
    is reached. ``cap <= 0`` means the cap is off: always True, the database is not touched.
    Commits."""
    if cap <= 0:
        return True
    day = (now or _utc_now()).astimezone(dt.UTC).date()
    row = session.execute(_RESERVE_SQL, {"day": day, "cap": cap}).first()
    session.commit()
    if row is None:
        logger.warning("new-account daily cap reached: day=%s cap=%d (creation refused)", day, cap)
        return False
    return True


def release_new_account(session: Session, cap: int, *, now: dt.datetime | None = None) -> None:
    """Give back a reservation whose account creation failed for an unrelated reason (e.g. a
    duplicate email). Best effort: a database error here leaves the slot counted (fail
    closed, same convention as ``rag_app.usage_cap.release_answer``). ``cap <= 0``: the cap
    is off, nothing to do."""
    if cap <= 0:
        return
    day = (now or _utc_now()).astimezone(dt.UTC).date()
    try:
        session.execute(_RELEASE_SQL, {"day": day})
        session.commit()
    except Exception as exc:  # noqa: BLE001 - the reservation simply stays counted
        session.rollback()
        logger.warning("new_accounts_daily: reservation not released (%s)", type(exc).__name__)
