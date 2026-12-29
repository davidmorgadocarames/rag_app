"""The persisted ``switches`` table (T15.14.1): one row per emergency switch or per-feature
rollout setting. See ``rag_app.db.models.Switch`` for the full schema rationale.

**Six emergency-switch categories** (``CATEGORIES`` minus ``"rollout"``): Chat, Agent tools,
Accounts, E-mail, Models, General -- each a plain ``"on"``/``"off"`` toggle where ``"on"``
means the emergency action is CURRENTLY ENGAGED (see :data:`Switch`'s own docstring for why).
A missing row, or one past its ``expires_at``, always reads as ``"off"`` -- :func:`is_engaged`
is the one place that decides this, every category-specific helper below goes through it.

**Rollout** (``category="rollout"``) is a fourth-value enum (``rag_app.rollout.
ROLLOUT_MODES``) scoped to an existing, ``stage == "launched"`` feature id -- validated by
``rag_app.rollout.validate_rollout_target`` BEFORE any write, never after (dormant/retired/
dev-only/unknown feature ids can never get a row here, X13).

**Audit** is the caller's job, deliberately not this module's: every route that calls
:func:`set_switch`/:func:`clear_switch` also calls ``rag_app.admin_audit.record_admin_action``
in the SAME transaction (see ``rag_app.api.admin_switches``) -- this module only owns the
table's own read/write/validate contract, not "how was this access logged", so a future
second caller (e.g. a CLI) is never tempted to skip the audit call by assuming this module
already did it.

**Last-active-admin guard (security review 2026-12-22 M2).** :func:`set_switch` itself
refuses (raises :class:`LastActiveAdminError`) to ENGAGE an ``accounts:suspend_user:<id>``
switch when ``<id>`` is the only remaining live, non-suspended admin -- moved HERE (from a
copy that used to live only in ``rag_app.api.admin_switches``) so every caller inherits the
same, race-safe (``FOR UPDATE`` row lock) check without re-implementing it: the generic
``/admin/switches`` route, the requests-panel ``suspend_user`` action
(``rag_app.api.admin_requests``), and the inactivity cycle's own admin-deactivate step
(``rag_app.accounts.inactivity.run_inactivity_cycle``) all go through this one gate now.

**``deactivation_kind`` -- structured origin, not text parsing (reason-spoof fix).**
``rag_app.accounts.inactivity.is_inactivity_suspension`` used to tell an automatic
inactivity deactivation apart from a human incident suspension by checking whether
``reason`` started with :data:`AUTO_DEACTIVATED_REASON_PREFIX` AND ``admin_user_id`` was
``None`` -- both were attacker-reachable in different ways (a human could type the prefix
into a manual reason; erasure nulls ``admin_user_id`` on ANY switch via the FK). This column
is the dedicated, non-text replacement: only ``rag_app.accounts.inactivity``'s own cycle
ever passes ``deactivation_kind="inactivity"`` to :func:`set_switch` (no HTTP request body
exposes the field), so it stays ``NULL`` for every human-originated switch regardless of
what ``reason`` says or whether ``admin_user_id`` is later nulled. :func:`set_switch` also
refuses a human-provided ``reason`` that merely LOOKS like the old prefix (see its own
docstring) -- defence in depth for the audit trail, not the classifier itself any more.
"""

from __future__ import annotations

import datetime as dt
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Literal

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from rag_app.alerts.events import sanitise_free_text
from rag_app.db.models import Department, Switch, User
from rag_app.rollout import (
    DEPARTMENT_GROUP_PREFIX,
    ROLE_GROUP_PREFIX,
    ROLLOUT_MODES,
    RolloutMode,
    validate_rollout_target,
)

# The fixed half of a rollout `groups` row's vocabulary -- a
# user's OWN role, never a second source of truth for "what roles exist" (duplicated here,
# not imported from `rag_app.authz.ROLE_PERMISSIONS`, specifically to avoid a real import
# cycle: `authz` imports `rag_app.api.auth`, which imports `rag_app.api.deps`, which imports
# THIS module -- see `rollout.require_rollout`'s own docstring for the same constraint).
# Namespaced with `ROLE_GROUP_PREFIX` (DA review): a department whose code happens to equal
# a role name (e.g. one literally coded "admin") must never satisfy a role-scoped group.
_VALID_ROLE_GROUPS: frozenset[str] = frozenset(
    {f"{ROLE_GROUP_PREFIX}user", f"{ROLE_GROUP_PREFIX}admin"}
)

SwitchCategory = Literal["chat", "agent_tools", "accounts", "email", "models", "general", "rollout"]

CATEGORIES: tuple[SwitchCategory, ...] = (
    "chat",
    "agent_tools",
    "accounts",
    "email",
    "models",
    "general",
    "rollout",
)

# The five non-rollout categories: a plain engaged/clear toggle (see module docstring for the
# "on means engaged" convention).
TOGGLE_MODES: tuple[str, ...] = ("on", "off")

ROLLOUT_CATEGORY: SwitchCategory = "rollout"

MAX_PERCENTAGE = 100

# ``reason`` is an admin-typed free-text field (``api.admin_requests``/``api.admin_switches``
# both forward a request body straight through to :func:`set_switch`) with no caller-side
# sanitisation of its own -- stripped and length-capped here, the one place every caller
# (including this module's internal, caller-controlled callers) goes through, same reused
# control/line-break/bidi denylist as ``rag_app.alerts.events``'s own kind/detail fields.
_MAX_REASON_LEN = 500


class SwitchValidationError(ValueError):
    """Raised for any switch write that fails this module's own validation -- never a bare
    ``ValueError``/DB constraint error, so every caller can catch one thing."""


class LastActiveAdminError(SwitchValidationError):
    """Raised by :func:`set_switch` instead of writing the row when engaging
    ``accounts:suspend_user:<id>`` would leave no live, non-suspended admin account (security
    review 2026-12-22 M2) -- a subclass of :class:`SwitchValidationError` so an old caller
    that only catches the base class still gets a safe (400) refusal, while a caller that
    wants the more accurate 409 catches this one first."""


# The FOR UPDATE row-lock timeouts the last-active-admin guard below uses -- same values as
# `rag_app.erasure`'s own `REQUEST_LOCK_TIMEOUT`/`REQUEST_STATEMENT_TIMEOUT` and
# `rag_app.api.admin.admin_erase_user`'s DEC-033 guard: fail fast (503-shaped at the HTTP
# layer) rather than hang a worker behind a conflicting lock (e.g. a migration on `users`).
_LAST_ADMIN_LOCK_TIMEOUT = "2s"
_LAST_ADMIN_STATEMENT_TIMEOUT = "5s"


@dataclass(frozen=True)
class SwitchRecord:
    switch_id: str
    category: str
    mode: str
    percentage: int | None
    groups: tuple[str, ...]
    reason: str | None
    admin_user_id: uuid.UUID | None
    deactivation_kind: str | None
    expires_at: dt.datetime | None
    created_at: dt.datetime
    updated_at: dt.datetime


def _to_record(row: Switch) -> SwitchRecord:
    return SwitchRecord(
        switch_id=row.switch_id,
        category=row.category,
        mode=row.mode,
        percentage=row.percentage,
        groups=tuple(row.groups) if row.groups else (),
        reason=row.reason,
        admin_user_id=row.admin_user_id,
        deactivation_kind=row.deactivation_kind,
        expires_at=row.expires_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


# --- switch_id builders (so no caller hand-formats one of these strings differently) -------


def chat_pause_all_id() -> str:
    return "chat:pause_all"


def chat_pause_user_id(user_id: uuid.UUID | str) -> str:
    return f"chat:pause_user:{user_id}"


def agent_tools_all_id() -> str:
    return "agent_tools:all"


def agent_tools_tool_id(tool_id: str) -> str:
    return f"agent_tools:tool:{tool_id}"


def accounts_freeze_creation_id() -> str:
    return "accounts:freeze_creation"


# Shared by the builder below and the last-active-admin guard's own prefix check.
_SUSPEND_USER_PREFIX = "accounts:suspend_user:"


def accounts_suspend_user_id(user_id: uuid.UUID | str) -> str:
    return f"{_SUSPEND_USER_PREFIX}{user_id}"


# The reason text ``rag_app.accounts.inactivity``'s own hourly cycle writes on every
# automatic inactivity deactivation -- lives HERE, not in that module, because the spoof
# guard below (``set_switch``) is the one place that must recognise it, and
# ``rag_app.accounts.inactivity`` already imports a dozen names from this module (the
# reverse import would be circular). That module re-exports this same name for its own,
# pre-existing callers (its docstring/devtools seed script).
AUTO_DEACTIVATED_REASON_PREFIX = "auto-deactivated:"

# Zero-width/invisible code points with no visible glyph (zero-width space/non-joiner/
# joiner, byte-order-mark-as-ZWNBSP) -- a human reason could otherwise splice one of these
# into the middle of the prefix and still read as it to a person, while defeating a naive
# `.startswith()` check.
_INVISIBLE_CHARS = "​‌‍﻿"


def _normalize_reason_for_spoof_check(reason: str) -> str:
    """Strips invisible characters, NFKC-normalizes (folds compatibility variants --
    full-width Latin letters/colon, etc. -- onto their plain ASCII form) and casefolds, so
    the spoof guard below cannot be dodged with leading whitespace, a different case, or a
    cosmetic unicode variant of the same prefix. Does NOT catch a cross-script homoglyph
    (e.g. Cyrillic 'а' U+0430 standing in for Latin 'a') -- that needs a confusables table
    this project does not depend on; a self-reported residual boundary, not a silent gap."""
    for ch in _INVISIBLE_CHARS:
        reason = reason.replace(ch, "")
    return unicodedata.normalize("NFKC", reason).strip().casefold()


def _reason_spoofs_auto_deactivated(reason: str | None) -> bool:
    if not reason:
        return False
    return _normalize_reason_for_spoof_check(reason).startswith(
        AUTO_DEACTIVATED_REASON_PREFIX.casefold()
    )


def accounts_block_ip_id(ip_hmac: str) -> str:
    """DEBT-104: moved here from ``rag_app.api.admin_requests`` (that block's own docstring
    already flagged the move as a no-behaviour-change follow-up once this module was free to
    edit) -- the id string a blocked IP's switch uses, now the ONE place both the write side
    (``admin_requests``/``admin_switches``) and the read side
    (``active_blocked_ip_hmacs`` below) build it."""
    return f"accounts:block_ip:{ip_hmac}"


def email_pause_sends_id() -> str:
    return "email:pause_sends"


def models_retire_id(model_id: str) -> str:
    return f"models:retire:{model_id}"


def general_lockdown_id() -> str:
    return "general:lockdown"


def rollout_id(feature_id: str) -> str:
    return f"rollout:{feature_id}"


# --- validation (the one gate every write goes through) ------------------------------------


def _valid_group_codes(session: Session) -> frozenset[str]:
    """The full vocabulary a rollout ``groups`` row may reference right now -- the
    fixed, namespaced role names plus every department ``code`` that currently exists,
    namespaced the SAME way `rag_app.rollout._user_group_codes` reads a caller's own
    membership (data-driven, per ``Department``'s own docstring: a future department is a
    seeded row, never a code change). Queried at WRITE time only (an admin action, not a
    per-request hot path) so a typo'd or since-deleted department code is refused
    immediately rather than silently matching nobody forever."""
    codes = session.scalars(select(Department.code)).all()
    return _VALID_ROLE_GROUPS | frozenset(f"{DEPARTMENT_GROUP_PREFIX}{code}" for code in codes)


def _validate(
    *,
    session: Session,
    switch_id: str,
    category: str,
    mode: str,
    percentage: int | None,
    groups: tuple[str, ...] | list[str] | None,
) -> None:
    if category not in CATEGORIES:
        raise SwitchValidationError(f"unknown category {category!r}")
    if not switch_id.startswith(f"{category}:"):
        raise SwitchValidationError(
            f"switch_id {switch_id!r} does not start with its own category {category!r}:"
        )
    if category == ROLLOUT_CATEGORY:
        if mode not in ROLLOUT_MODES:
            raise SwitchValidationError(
                f"rollout mode must be one of {ROLLOUT_MODES}, got {mode!r}"
            )
        feature_id = switch_id.split(":", 1)[1]
        validate_rollout_target(feature_id)  # raises RolloutValidationError if refused
        if mode == "percentage":
            if percentage is None or not (0 <= percentage <= MAX_PERCENTAGE):
                raise SwitchValidationError(
                    f"rollout mode 'percentage' needs an integer percentage in"
                    f" [0, {MAX_PERCENTAGE}]"
                )
        elif percentage is not None:
            raise SwitchValidationError("percentage is only meaningful for mode='percentage'")
        if mode == "groups":
            if not groups:
                raise SwitchValidationError("rollout mode 'groups' needs a non-empty group list")
            unknown = sorted(set(groups) - _valid_group_codes(session))
            if unknown:
                raise SwitchValidationError(
                    f"rollout mode 'groups' has unknown group(s): {', '.join(unknown)}"
                    " (must be a role name or an existing department code)"
                )
        elif groups:
            raise SwitchValidationError("groups is only meaningful for mode='groups'")
        return
    if mode not in TOGGLE_MODES:
        raise SwitchValidationError(f"mode must be one of {TOGGLE_MODES}, got {mode!r}")
    if percentage is not None or groups:
        raise SwitchValidationError("percentage/groups are only meaningful for category='rollout'")


# --- read/write/clear ------------------------------------------------------------------------


def get_switch(session: Session, switch_id: str) -> SwitchRecord | None:
    row = session.scalar(select(Switch).where(Switch.switch_id == switch_id))
    return _to_record(row) if row is not None else None


def list_switches(session: Session, *, category: str | None = None) -> list[SwitchRecord]:
    stmt = select(Switch).order_by(Switch.category, Switch.switch_id)
    if category is not None:
        stmt = stmt.where(Switch.category == category)
    return [_to_record(row) for row in session.scalars(stmt)]


def is_expired(record: SwitchRecord, *, now: dt.datetime | None = None) -> bool:
    if record.expires_at is None:
        return False
    return record.expires_at <= (now or dt.datetime.now(dt.UTC))


def _lock_live_admin_ids(session: Session) -> list[uuid.UUID]:
    """Row-locks (``FOR UPDATE``) every live (non-erased) admin account and returns their
    ids -- the one place both last-active-admin guards below acquire this lock, so two
    concurrent admin actions targeting the same admin accounts always serialise on it
    instead of both reading a stale, pre-lock count (two admins racing to suspend/erase each
    other). ``ORDER BY id`` gives every caller the same lock acquisition order (deadlock
    insurance against any other query that row-locks several ``users`` rows)."""
    session.execute(text(f"SET LOCAL lock_timeout = '{_LAST_ADMIN_LOCK_TIMEOUT}'"))
    session.execute(text(f"SET LOCAL statement_timeout = '{_LAST_ADMIN_STATEMENT_TIMEOUT}'"))
    return list(
        session.scalars(
            select(User.id)
            .where(User.role == "admin", User.deleted_at.is_(None))
            .order_by(User.id)
            .with_for_update()
        ).all()
    )


def guard_last_active_admin(session: Session, switch_id: str, mode: str) -> None:
    """Called from :func:`set_switch` itself (security review 2026-12-22 M2) -- refuses
    (raises :class:`LastActiveAdminError`) to ENGAGE ``accounts:suspend_user:<id>`` when
    ``<id>`` is the only remaining live, non-suspended admin. A no-op for every other
    switch_id/mode (``mode != "on"``, a non-``accounts:suspend_user:`` id, an unknown or
    non-admin target), so every existing caller of :func:`set_switch` keeps working
    unchanged -- this is the ONE place the check now lives (previously duplicated, with the
    same row-lock shape, in ``rag_app.api.admin_switches`` and
    ``rag_app.accounts.inactivity``)."""
    if mode != "on" or not switch_id.startswith(_SUSPEND_USER_PREFIX):
        return
    try:
        target_id = uuid.UUID(switch_id[len(_SUSPEND_USER_PREFIX) :])
    except ValueError:
        return
    target = session.get(User, target_id)
    if target is None or target.role != "admin":
        return
    live_admin_ids = _lock_live_admin_ids(session)
    other_active_admins = [
        admin_id
        for admin_id in live_admin_ids
        if admin_id != target_id and not is_user_suspended(session, admin_id)
    ]
    if not other_active_admins:
        raise LastActiveAdminError("cannot suspend the only remaining active admin account")


def guard_last_live_admin(session: Session, target_id: uuid.UUID) -> None:
    """Shares :func:`_lock_live_admin_ids`'s own ``FOR UPDATE`` lock with the guard above,
    for ``DELETE /account``'s self-erase path (``rag_app.api.auth.delete_account``, security
    review 2026-12-22 M2) -- same race-safe count shape as
    ``rag_app.api.admin.admin_erase_user``'s DEC-033 guard (erasure cares about ANY other
    live admin row, suspended or not, since a suspended admin can still be reactivated;
    raises :class:`LastActiveAdminError` when ``target_id`` is the only one left)."""
    live_admin_ids = _lock_live_admin_ids(session)
    if target_id in live_admin_ids and len(live_admin_ids) <= 1:
        raise LastActiveAdminError("cannot erase the only remaining admin account")


def set_switch(
    session: Session,
    *,
    switch_id: str,
    category: str,
    mode: str,
    admin_user_id: uuid.UUID | None,
    reason: str | None = None,
    expires_at: dt.datetime | None = None,
    percentage: int | None = None,
    groups: list[str] | None = None,
    deactivation_kind: str | None = None,
) -> SwitchRecord:
    """Validates FIRST (raises :class:`SwitchValidationError`/``RolloutValidationError``,
    never writes a row that fails), then the last-active-admin guard (raises
    :class:`LastActiveAdminError`, also never writes a row that fails it), then upserts by
    ``switch_id`` (its own unique constraint). Caller commits and audits
    (``rag_app.admin_audit.record_admin_action``) in the same transaction -- see this
    module's own docstring.

    **Spoof guard (the single choke point every write goes through).** A HUMAN caller
    (``admin_user_id is not None`` -- every real route always passes the acting admin's own
    id, never ``None``) may never set an ``accounts:suspend_user:<id>`` switch's ``reason``
    to something that reads, after normalization, as :data:`AUTO_DEACTIVATED_REASON_PREFIX`
    (raises :class:`SwitchValidationError`, a 400 at every caller) -- that text used to be
    HALF of how ``rag_app.accounts.inactivity.is_inactivity_suspension`` told an automatic
    deactivation apart from a human incident suspension, so typing it let an admin disguise
    one as the other. That classifier no longer reads ``reason`` at all (see
    ``deactivation_kind`` below), so this is now pure defence in depth -- keeping the audit
    trail honest for a human reading the switches list -- rather than the only thing standing
    between the two.

    ``deactivation_kind`` (new column, expand-only): the dedicated, non-text origin marker a
    reader can trust regardless of ``reason``'s wording or whether ``admin_user_id`` was
    later nulled by erasure (``rag_app.erasure``'s FK ``ON DELETE SET NULL``). Deliberately
    NOT settable through any HTTP request body -- ``rag_app.api.admin_switches``'s
    ``SetSwitchRequest``/``rag_app.api.admin_requests``'s ``RequestActionRequest`` have no
    such field, so the only Python caller that can pass it is
    ``rag_app.accounts.inactivity``'s own cycle.

    ``reason`` is also sanitised (control/line-break/bidi chars stripped, length capped at
    :data:`_MAX_REASON_LEN`) before it reaches the row -- the admin-typed free text never
    reaches a DB column, a future log line or an audit row unescaped."""
    _validate(
        session=session,
        switch_id=switch_id,
        category=category,
        mode=mode,
        percentage=percentage,
        groups=groups,
    )
    if (
        admin_user_id is not None
        and switch_id.startswith(_SUSPEND_USER_PREFIX)
        and _reason_spoofs_auto_deactivated(reason)
    ):
        raise SwitchValidationError(
            "reason cannot start with the system's own automatic-deactivation prefix"
            f" ({AUTO_DEACTIVATED_REASON_PREFIX!r})"
        )
    guard_last_active_admin(session, switch_id, mode)
    row = session.scalar(select(Switch).where(Switch.switch_id == switch_id))
    now = dt.datetime.now(dt.UTC)
    if row is None:
        row = Switch(switch_id=switch_id, category=category)
        session.add(row)
    row.category = category
    row.mode = mode
    row.percentage = percentage
    row.groups = list(groups) if groups else None
    row.reason = sanitise_free_text(reason, max_len=_MAX_REASON_LEN) if reason is not None else None
    row.admin_user_id = admin_user_id
    row.deactivation_kind = deactivation_kind
    row.expires_at = expires_at
    row.updated_at = now
    session.flush()
    return _to_record(row)


def clear_switch(session: Session, switch_id: str) -> bool:
    """Deletes the row (back to the implicit default) if present. Returns whether a row was
    actually removed -- the caller (``rag_app.api.admin_switches``) uses this to 404 a clear
    of something that was never set."""
    result = session.execute(delete(Switch).where(Switch.switch_id == switch_id))
    return result.rowcount > 0


# --- effective state (expiry-aware reads every category helper below goes through) ---------


def effective_mode(session: Session, switch_id: str, *, default: str) -> str:
    record = get_switch(session, switch_id)
    if record is None or is_expired(record):
        return default
    return record.mode


def is_engaged(session: Session, switch_id: str) -> bool:
    """The five emergency-switch categories' own convenience read: ``True`` iff a non-expired
    row for ``switch_id`` has ``mode == "on"`` -- see this module's docstring for why
    "on" means engaged and a missing/expired row means "off"."""
    return effective_mode(session, switch_id, default="off") == "on"


def rollout_mode(session: Session, feature_id: str) -> RolloutMode:
    """Same default as the old in-memory placeholder (``rag_app.rollout.get_rollout``):
    a launched feature with no explicit row is fully live (``"on"``)."""
    mode = effective_mode(session, rollout_id(feature_id), default="on")
    return mode  # type: ignore[return-value]  # effective_mode's default is itself a RolloutMode


# --- category-specific convenience read helpers (what a real call site imports) -------------


def is_chat_paused_for(session: Session, user_id: uuid.UUID | str | None = None) -> bool:
    """Chat is paused if EITHER the global pause is engaged OR, when ``user_id`` is given,
    that one user's own pause is engaged."""
    if is_engaged(session, chat_pause_all_id()):
        return True
    if user_id is None:
        return False
    return is_engaged(session, chat_pause_user_id(user_id))


def is_account_creation_frozen(session: Session) -> bool:
    return is_engaged(session, accounts_freeze_creation_id())


def is_user_suspended(session: Session, user_id: uuid.UUID | str) -> bool:
    return is_engaged(session, accounts_suspend_user_id(user_id))


_ACCOUNTS_BLOCK_IP_PREFIX = "accounts:block_ip:"


def active_blocked_ip_hmacs(session: Session) -> dict[str, dt.datetime | None]:
    """DEBT-104: every currently-engaged ``accounts:block_ip:<hmac>`` switch -- an hmac maps
    to its ``expires_at`` (``None`` = no expiry); an ``off``, missing or already-expired row
    is simply absent. Unlike every other category helper above, this is never called per
    request directly: the request-path enforcement middleware (``rag_app.api.app``) checks
    this category on EVERY route (not just the ones that already open a session for other
    reasons), so it goes through an in-process cache (``rag_app.api.deps``) that calls this
    one query at most once per ``BLOCK_IP_CACHE_TTL_SECONDS`` instead of on every request --
    see that module for the full reasoning."""
    return {
        record.switch_id[len(_ACCOUNTS_BLOCK_IP_PREFIX) :]: record.expires_at
        for record in list_switches(session, category="accounts")
        if record.switch_id.startswith(_ACCOUNTS_BLOCK_IP_PREFIX)
        and record.mode == "on"
        and not is_expired(record)
    }


def is_email_sending_paused(session: Session) -> bool:
    return is_engaged(session, email_pause_sends_id())


def is_general_lockdown_active(session: Session) -> bool:
    return is_engaged(session, general_lockdown_id())


def is_tool_switched_off(session: Session, tool_id: str) -> bool:
    """Agent tools (T17.8.2): off if EITHER the "all tools" switch OR this one tool's own
    switch is engaged -- the registry-extensible half (``rag_app.switches.tools``) only needs
    to know tool ids, this is the actual enforcement check a future tool call site imports."""
    if is_engaged(session, agent_tools_all_id()):
        return True
    return is_engaged(session, agent_tools_tool_id(tool_id))


def is_model_retired(session: Session, model_id: str) -> bool:
    return is_engaged(session, models_retire_id(model_id))
