"""Inactive-account lifecycle (T15.19.2, block inactive-accounts; DEC-092 C2+C3,
the 2026-12-05 phase-22 scope-review proposal note, sec. 2.1 point 4).

A regular user is **warned** (a deduped security-alert e-mail via the existing
``rag_app.alerts`` notifier, plus the admin "expiring accounts" list and a notice shown on
the account's own next authenticated call) once ``INACTIVE_USER_WARN_DAYS`` have passed
since its ``last_login_at`` (falling back to ``created_at`` for an account that has never
logged in); **deactivated** (the existing ``accounts:suspend_user:<id>`` switch --
``rag_app.switches.store`` -- already checked at login and on every authenticated request)
at ``INACTIVE_USER_DEACTIVATE_DAYS``; **crypto-erased** (the existing GDPR erasure path,
``rag_app.erasure.request_erasure``) at ``INACTIVE_USER_ERASE_DAYS``. An admin is warned at
``INACTIVE_ADMIN_WARN_DAYS`` and deactivated at ``INACTIVE_ADMIN_DEACTIVATE_DAYS`` but
**never** auto-erased, and **never** deactivated while it is the only live, non-suspended
admin left (P13-D8, same row-lock guard shape as ``rag_app.api.admin.admin_erase_user``'s
DEC-033).

Run as one more step of the SAME hourly-purger locked section as the alerts/lockout/invite
sweeps (``rag_app.purger.Purger._run_locked``) -- no new Azure Job, no new compose service.

**Why this reads/writes ``users.last_login_at`` through raw SQL, never the ORM.** The
``User`` model (``rag_app.db.models``) and the login route (``rag_app.api.auth``) were both
owned by a DIFFERENT, concurrently-running block at the time this one was written
(the project's parallel-worktree rule: never edit another running block's files) -- the column is
set by ``rag_app.sessions.create_session`` (every successful login creates a session; see
that function's own comment) and read here with plain ``text()`` queries, the same style the
purger/erasure modules already use for most of their own batch work. A follow-up could
promote it to a mapped column once that block merges; nothing here depends on that happening.

**Warn-once bookkeeping, no new table.** Re-running this cycle every hour for the whole
30-ish-day warn window would otherwise re-record (and, past the alert module's own dedup
window, re-SEND) the same warning on every run. Rather than add a new table, a second
``accounts:`` switch row (``_warned_marker_id``, mode ``"on"``/absent, no ``admin_user_id``,
no ``expires_at``) tracks "already warned this stretch of inactivity" -- cleared the moment
the account is no longer in the warn window (a fresh login, or it has moved on to
deactivated/erased), so a LATER inactive stretch warns again. This reuses the exact
``rag_app.switches.store`` primitives (``is_engaged``/``set_switch``/``clear_switch``) the
real suspend switch already relies on, rather than inventing a second mechanism.

**Self-reported boundary.** An admin who manually reactivates a deactivated account (clears
``accounts:suspend_user:<id>`` via ``DELETE /admin/switches/{switch_id}`` or this block's own
``POST /admin/inactive/accounts/{id}/reactivate``) without the user actually logging back in
gives that account only until the NEXT hourly cycle before it is deactivated again --
``last_login_at`` is unchanged, so the policy correctly still sees it as inactive. This is
deliberate (the account genuinely has not shown any new activity), not a bug, but it means
"reactivate" is only useful as a short grace window for the user to log in, not a permanent
override -- a future block could add an explicit, audited "exempt from this cycle until
<date>" switch if that boundary ever needs closing.

**Reactivate never lifts a security suspension (security review 2026-12-22 L4, fixed here;
reason-spoof fix widened it further).** Inactivity deactivation and an incident-response
suspension (``/admin/switches`` or ``/admin/requests/.../actions``) both write the exact
same ``accounts:suspend_user:<id>`` switch -- :func:`is_inactivity_suspension` tells them
apart by a dedicated ``switches.deactivation_kind`` column (``"inactivity"``, set ONLY by
this module's own :func:`_set_system_switch`; no HTTP request body exposes the field), not
by parsing ``reason``/checking ``admin_user_id``. That closes the PREVIOUS residual boundary
here: an admin could type :data:`AUTO_DEACTIVATED_REASON_PREFIX` into a manual reason
through ``/admin/switches`` and, combined with ``rag_app.erasure`` later nulling
``admin_user_id`` (the FK's ``ON DELETE SET NULL``), produce a row the OLD text-based check
read as an inactivity suspension -- ``rag_app.switches.store.set_switch`` now also refuses
that reason outright at write time (a human caller can never even get it stored), and the
classifier no longer reads ``reason`` even if it somehow were.
:func:`reactivate_account` raises :class:`SecuritySuspensionError` for anything else, the
cycle's erase step never erases it and the expiring-accounts list never shows it as
``"deactivated"`` -- this admin panel can never undo, or destroy the evidence of, an
incident suspension. Remaining self-reported boundary: a row written before the
``deactivation_kind`` column existed that happened to match the old classifier's exact shape
(``admin_user_id IS NULL`` + the prefix reason) through deliberate admin mimicry followed by
erasure is backfilled to ``deactivation_kind = "inactivity"`` by the migration that added
the column, same as it already read before -- this does not re-open the gap, it only freezes
that one pre-existing case rather than silently reclassifying it.

**Last-active-admin guard, shared (security review 2026-12-22 M2).** The admin-deactivate
step below used to carry its own copy of the ``FOR UPDATE``-locked-count guard (P13-D8) --
now it calls straight into ``rag_app.switches.store.set_switch``, which raises
``LastActiveAdminError`` itself (the SAME guard ``rag_app.api.admin_switches`` and
``rag_app.api.admin_requests`` inherit) instead of this module re-implementing the check.
"""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.alerts import record_security_event
from rag_app.config import Settings, get_settings
from rag_app.erasure import request_erasure
from rag_app.switches.store import (
    AUTO_DEACTIVATED_REASON_PREFIX as AUTO_DEACTIVATED_REASON_PREFIX,  # explicit re-export
)
from rag_app.switches.store import (
    LastActiveAdminError,
    accounts_suspend_user_id,
    clear_switch,
    get_switch,
    is_engaged,
    is_expired,
    is_user_suspended,
    set_switch,
)

ADMIN_ROLE = "admin"

AccountStatus = Literal["ok", "warn", "deactivated"]

# AUTO_DEACTIVATED_REASON_PREFIX itself is re-exported, unchanged, from the import above
# (the `as AUTO_DEACTIVATED_REASON_PREFIX` makes the re-export explicit for mypy's
# `implicit_reexport=False`) -- `rag_app.switches.store` is its canonical home now (that
# module's own write path needs it for the spoof guard, so a reverse import from here would
# be circular). Kept importable from here for backward compatibility with existing
# importers (tests); no longer the thing `is_inactivity_suspension` actually classifies on
# -- see `DEACTIVATION_KIND_INACTIVITY` below.

# The dedicated `switches.deactivation_kind` value this module's own cycle writes (and
# ONLY this module -- no HTTP request body exposes the field, see `rag_app.switches.store`'s
# module docstring). `is_inactivity_suspension` below checks this, and only this, now.
DEACTIVATION_KIND_INACTIVITY = "inactivity"


class SecuritySuspensionError(Exception):
    """Raised by :func:`reactivate_account` instead of clearing the switch, when the live
    ``accounts:suspend_user:<id>`` row was engaged by a HUMAN admin action
    (``rag_app.api.admin_switches``/``rag_app.api.admin_requests``) and not by this module's
    own automatic cycle (see :func:`is_inactivity_suspension` for how the two are told
    apart). Security review 2026-12-22 L4: before this guard, "reactivate"
    on the inactive-accounts panel silently lifted an incident-response suspension too,
    because both share the exact same switch row."""


def is_inactivity_suspension(session: Session, user_id: uuid.UUID | str) -> bool:
    """``True`` only for a live ``accounts:suspend_user:<id>`` row written by this module's
    own cycle: ``deactivation_kind == "inactivity"`` -- a dedicated, non-text column only
    this module's cycle ever sets (reason-spoof fix: this used to check
    ``admin_user_id is None`` AND the :data:`AUTO_DEACTIVATED_REASON_PREFIX` reason instead,
    but BOTH were attacker-reachable -- a human admin could type the same prefix into a
    manual reason (the spoof this fix closes; :func:`rag_app.switches.store.set_switch`
    now also refuses that input at the write side), and erasure nulls ``admin_user_id`` on
    ANY switch whose acting admin is later erased, so that column alone never told them
    apart either). ``reason``/``admin_user_id`` are no longer read here at all."""
    record = get_switch(session, accounts_suspend_user_id(user_id))
    return (
        record is not None
        and record.mode == "on"
        and not is_expired(record)
        and record.deactivation_kind == DEACTIVATION_KIND_INACTIVITY
    )


def _warned_marker_id(user_id: uuid.UUID | str) -> str:
    return f"accounts:inactivity_warned:{user_id}"


@dataclass
class InactivityCycleResult:
    """One run's counts -- surfaced in ``rag_app.purger.RunResult``'s own summary line."""

    warned: int = 0
    deactivated: int = 0
    erased: int = 0
    admin_warned: int = 0
    admin_deactivated: int = 0
    skipped_last_admin: int = 0


@dataclass(frozen=True)
class Thresholds:
    warn_days: int
    deactivate_days: int
    erase_days: int | None  # None for admins: never auto-erased


def thresholds_for_role(role: str, settings: Settings) -> Thresholds:
    if role == ADMIN_ROLE:
        return Thresholds(
            settings.inactive_admin_warn_days, settings.inactive_admin_deactivate_days, None
        )
    return Thresholds(
        settings.inactive_user_warn_days,
        settings.inactive_user_deactivate_days,
        settings.inactive_user_erase_days,
    )


def days_inactive(reference_at: dt.datetime, *, now: dt.datetime) -> float:
    if reference_at.tzinfo is None:
        reference_at = reference_at.replace(tzinfo=dt.UTC)
    return (now - reference_at).total_seconds() / 86400


def account_status(
    *, role: str, reference_at: dt.datetime, suspended: bool, now: dt.datetime, settings: Settings
) -> tuple[AccountStatus, float]:
    """Pure, live status for one account -- used by both the cycle (as a sanity cross-check)
    and the admin "expiring accounts" list, so the two never drift. ``suspended`` wins over
    the age check (an account the cycle already deactivated, or an admin manually suspended
    through the generic switch, is reported ``"deactivated"`` regardless of its age)."""
    age = days_inactive(reference_at, now=now)
    if suspended:
        return "deactivated", age
    thresholds = thresholds_for_role(role, settings)
    if age >= thresholds.warn_days:
        return "warn", age
    return "ok", age


_SELECT_LIVE_USERS_SQL = """
    SELECT id, email, role, COALESCE(last_login_at, created_at) AS reference_at
      FROM users
     WHERE deleted_at IS NULL
     ORDER BY reference_at
"""


@dataclass(frozen=True)
class ExpiringAccount:
    id: uuid.UUID
    email: str | None
    role: str
    status: AccountStatus
    days_inactive: float
    last_login_at: dt.datetime | None


def list_expiring_accounts(
    session: Session, *, now: dt.datetime | None = None
) -> list[ExpiringAccount]:
    """The admin "expiring accounts" list (T15.19.2): every live account currently ``warn``
    or ``deactivated`` -- an ``"ok"`` account is never returned. An account under a human
    incident suspension is not listed at all (DA-sec-last-admin-2): it is not an inactivity
    case, is managed from ``/admin/switches``, and "reactivate" here would refuse it."""
    now = now or dt.datetime.now(dt.UTC)
    settings = get_settings()
    out: list[ExpiringAccount] = []
    for user_id, email, role, reference_at in session.execute(text(_SELECT_LIVE_USERS_SQL)).all():
        suspended = is_user_suspended(session, user_id)
        if suspended and not is_inactivity_suspension(session, user_id):
            continue
        status, age = account_status(
            role=role, reference_at=reference_at, suspended=suspended, now=now, settings=settings
        )
        if status == "ok":
            continue
        last_login_at = session.execute(
            text("SELECT last_login_at FROM users WHERE id = :uid"), {"uid": user_id}
        ).scalar_one_or_none()
        out.append(ExpiringAccount(user_id, email, role, status, age, last_login_at))
    return out


def reactivate_account(session: Session, user_id: uuid.UUID) -> bool:
    """Clears the suspend switch (and this module's own warn marker, giving the account a
    clean slate rather than an instant re-warn on the next cycle) -- ``False`` if the account
    was not actually suspended (caller 404s). Security review 2026-12-22 L4: raises
    :class:`SecuritySuspensionError` INSTEAD of clearing when the live switch is not this
    module's own (:func:`is_inactivity_suspension`) -- that is an incident-response suspension
    (``/admin/switches`` or ``/admin/requests/.../actions``), never this module's own
    automatic deactivation, and must never be lifted by "reactivate" on the inactive-accounts
    panel."""
    switch_id = accounts_suspend_user_id(user_id)
    record = get_switch(session, switch_id)
    if record is None or is_expired(record):
        return False
    if not is_inactivity_suspension(session, user_id):
        raise SecuritySuspensionError(
            "this account was suspended by an admin action, not inactivity -- lift it from"
            " /admin/switches or /admin/requests instead"
        )
    cleared = clear_switch(session, switch_id)
    clear_switch(session, _warned_marker_id(user_id))
    return cleared


def _set_system_switch(
    session: Session,
    switch_id: str,
    *,
    category: str,
    reason: str,
    deactivation_kind: str | None = None,
) -> None:
    set_switch(
        session,
        switch_id=switch_id,
        category=category,
        mode="on",
        admin_user_id=None,  # system-triggered, not a human admin action
        reason=reason,
        deactivation_kind=deactivation_kind,
    )


def run_inactivity_cycle(
    engine: Engine, *, now: dt.datetime | None = None
) -> InactivityCycleResult:
    """One pass over every live account -- run by the hourly purger (``rag_app.purger.
    Purger._run_locked``), already inside that run's advisory lock (never a concurrent call).
    Never raises: a ``SQLAlchemyError`` from one account's own short transaction propagates
    (the purger's own ``try/except`` around this call wraps it, same discipline as the
    alerts/lockout/invite sweeps it sits alongside) but this function itself holds no
    long-lived transaction across accounts -- each account gets its own short one, same
    batching philosophy as ``rag_app.purger.Purger.purge_one``."""
    now = now or dt.datetime.now(dt.UTC)
    settings = get_settings()
    result = InactivityCycleResult()
    with Session(engine) as session:
        rows = session.execute(text(_SELECT_LIVE_USERS_SQL)).all()
    for user_id, _email, role, reference_at in rows:
        age = days_inactive(reference_at, now=now)
        thresholds = thresholds_for_role(role, settings)
        with Session(engine) as session:
            suspended = is_user_suspended(session, user_id)
            warned_marker = _warned_marker_id(user_id)

            # Only an inactivity deactivation is ever auto-erased -- never a human incident
            # suspension, whose account is evidence (DA-sec-last-admin-2).
            if (
                thresholds.erase_days is not None
                and suspended
                and age >= thresholds.erase_days
                and is_inactivity_suspension(session, user_id)
            ):
                if request_erasure(session, user_id):
                    with Session(engine) as cleanup:
                        clear_switch(cleanup, accounts_suspend_user_id(user_id))
                        clear_switch(cleanup, warned_marker)
                        cleanup.commit()
                    result.erased += 1
                continue

            if not suspended and age >= thresholds.deactivate_days:
                # Last-active-admin guard, shared (security review 2026-12-22 M2): the
                # row-lock-before-count check now lives once in
                # `rag_app.switches.store.set_switch` (`guard_last_active_admin`) -- a no-op
                # for a non-admin target, so this `try` costs nothing extra for the common
                # case and no longer duplicates the P13-D8/DEC-033 lock shape here.
                try:
                    _set_system_switch(
                        session,
                        accounts_suspend_user_id(user_id),
                        category="accounts",
                        reason=f"{AUTO_DEACTIVATED_REASON_PREFIX} inactive for {int(age)} day(s)",
                        deactivation_kind=DEACTIVATION_KIND_INACTIVITY,
                    )
                except LastActiveAdminError:
                    session.rollback()
                    result.skipped_last_admin += 1
                    continue
                clear_switch(session, warned_marker)
                record_security_event(
                    session,
                    kind="inactive_account_deactivated",
                    dedup_key=f"inactive_deactivated:{user_id}",
                    detail="An account was automatically deactivated for inactivity.",
                )
                session.commit()
                if role == ADMIN_ROLE:
                    result.admin_deactivated += 1
                else:
                    result.deactivated += 1
                continue

            if not suspended and age >= thresholds.warn_days:
                if not is_engaged(session, warned_marker):
                    _set_system_switch(
                        session,
                        warned_marker,
                        category="accounts",
                        reason=f"inactivity warning sent at {int(age)} day(s)",
                    )
                    record_security_event(
                        session,
                        kind="inactive_account_warning",
                        dedup_key=f"inactive_warn:{user_id}",
                        detail=("An account is approaching automatic deactivation for inactivity."),
                    )
                    session.commit()
                    if role == ADMIN_ROLE:
                        result.admin_warned += 1
                    else:
                        result.warned += 1
                continue

            # Below the warn threshold (e.g. a fresh login moved it back under the window):
            # clear a stale warn marker so a LATER inactive stretch warns again.
            if is_engaged(session, warned_marker):
                clear_switch(session, warned_marker)
                session.commit()
    return result
