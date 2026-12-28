"""``/admin/switches`` (T15.14.1, block 15-switches-be): emergency switches (Chat, Agent
tools, Accounts, E-mail, Models, General) + feature rollout (off/percentage/groups/on),
admin-only, step-up (MFA) gated, audited, with optional auto-expiry.

Registered through ``rag_app.api.registry`` from ``rag_app.api.features.switches`` (a
one-line import-for-side-effect shim, see that module) rather than a direct
``app.include_router`` -- the SAME "a new feature is a new file, nothing in ``api.app``
changes" contract every other feature router uses (T15.10.1).

Every route here follows the exact same shape ``rag_app.api.admin`` already established:
``require_permission_and_mfa`` (GET -> ``admin:read``, mutating -> ``admin:users``),
``require_csrf`` on every mutation, ``rate_limit_account``, and ``record_admin_action`` (+
the generic security audit log, in the SAME transaction/commit as the actual change) for
every set/clear. No new Pydantic base lives here beyond ``rag_app.api.schemas.StrictModel``
(imported, never redefined) for the one request body -- the mass-assignment defence
(T12.3.6) every other request body in this codebase already gets.

**What is, and is not, actually enforced today (self-reported, ADR
``docs/adr/adr_phase15_switches.md`` carries the same list):**

- **Accounts** (freeze creation + invites, suspend user), **E-mail** (pause sends), **Chat**
  (pause all / one user) and **General** (lockdown: admins only) are all wired into real
  request paths. Accounts/E-mail: ``rag_app.api.auth.login``, ``rag_app.api.admin``'s
  user/invite creation, ``rag_app.emailer._send``. Chat: ``rag_app.api.deps.
  require_chat_not_paused`` on every real chat entry point (``POST /chat/stream`` and the
  dormant ``POST /stream/v2/chat``, block ``15-switches-wire``, T15.14.1 -- deferred past
  ``15-switches-be`` because those files were owned by the concurrently-running block
  ``guardrail-fix-1`` at the time, see the ADR's "Self-reported boundaries"). General:
  ``rag_app.api.auth.get_current_user``/``login`` (same block) -- an admin role is exempt
  (the admin switches API stays reachable to lift the lockdown), every other role is refused.
  Suspend is checked TWICE: once at ``login`` (never issue a session to a suspended account)
  and once per request in ``get_current_user`` (fix round 1, DA-15-switches-be-1 -- an
  already-open session must lose access on its very next request too, not only at its next
  login); lockdown follows the exact same two-checkpoint shape.
- **Agent tools** and **Models** have no real target to gate yet (Phase 17's agent/MCP
  tools, 15-model-be's model catalogue) -- the registry/read-helper exist and are proven
  with a synthetic/fake id in tests, ready for those future blocks to call. ``enforced:
  false`` on every ``SwitchOut`` for these two categories (DA-15-switches-be-2, widened by
  DA-15-switches-be-2-r1 once Chat/General were wired for real) so the caller is never told
  "done" for a switch with no real effect yet.
- **Rollout** is fully wired (``rag_app.rollout``/``rag_app.switches.store``, used by
  ``GET /me/features`` today) -- and now ENFORCED too:
  a switchable router 404s the caller when disabled (``rag_app.api.app``'s mount loop,
  ``rag_app.rollout.require_rollout``), ``GET /me/features`` reports a per-caller
  ``enabled_for_me``, and the assistant stops advertising a capability that is off. Only a
  ``switchable`` registry entry can ever be a rollout target at all (every security/privacy/
  stack/admin control is not, by construction) -- ``_is_enforced`` below reports ``True``
  for a rollout row ONLY when its own feature id is switchable; a non-switchable id (a stale
  row from before this block, or a direct DB edit) is reported ``enforced: false`` and
  labelled "Ignored -- security control" in the panel (``frontend/lib/adminSwitches.ts``),
  never "Enforced".
"""

from __future__ import annotations

import datetime as dt
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select, text

from rag_app.admin_audit import record_admin_action
from rag_app.api import registry as feature_registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account, refresh_block_ip_cache
from rag_app.api.schemas import StrictModel
from rag_app.authz import require_permission_and_mfa
from rag_app.csrf import require_csrf
from rag_app.db.models import User
from rag_app.features import REGISTRY
from rag_app.rollout import RolloutNotSwitchableError, RolloutValidationError, refresh_rollout_cache
from rag_app.switches import store
from rag_app.switches.store import SwitchValidationError, is_user_suspended
from rag_app.switches.tools import known_tool_ids

router = APIRouter()

# T15.14.1 fix round 1 (DA-15-switches-be-2) originally listed ("chat:", "general:") here --
# the two categories NOT YET called from the chat request path or a global request gate at
# the time. DA-15-switches-be-2-r1 (block `15-switches-wire`): both are wired for real now
# (`rag_app.api.deps.require_chat_not_paused`, `rag_app.api.auth.get_current_user`/`login`),
# so they come OFF this tuple; `agent_tools:`/`models:` go ON instead -- the module's own
# docstring already said those two have "no real target to gate yet" (Phase 17's agent/MCP
# tools, 15-model-be's model catalogue), yet the old tuple only listed chat/general, so
# disabling an agent tool or retiring a model reported `enforced: true` though nothing reads
# either switch outside tests (confirmed: no real, non-test caller of
# `is_tool_switched_off`/`is_model_retired` exists yet).
#
# T15.15.1 fix round 1 (DA-15-reqpanel-be-2) listed `"accounts:block_ip:"` here too: `/admin/
# requests`' "block IP" action (block 15-reqpanel-be) sets an `accounts:block_ip:<ip_hmac>`
# switch via the same `set_switch`, but nothing in a request path checked it yet. DEBT-104
# (block `block-ip-enforce`): now enforced for real (`rag_app.api.app`'s global middleware,
# `rag_app.api.deps.request_ip_is_blocked`) -- removed from this tuple.
#
# `"models:"` was removed here (2026-12-24): `is_model_retired`
# (`rag_app.switches.store`) is now read for real by the model catalogue -- it was never
# true that this category had "no real target to gate yet" by the time this tuple still
# listed it.
NOT_YET_ENFORCED_PREFIXES: tuple[str, ...] = ("agent_tools:",)

# DEBT-104: the request-path enforcement middleware's cache (`rag_app.api.deps`) must learn
# about a block_ip switch write immediately (`refresh_block_ip_cache`, called below) -- same
# prefix the switch id itself is built from (`rag_app.switches.store.accounts_block_ip_id`).
_ACCOUNTS_BLOCK_IP_PREFIX = "accounts:block_ip:"

_ROLLOUT_PREFIX = "rollout:"


def _is_enforced(switch_id: str) -> bool:
    """A `rollout:` row is enforced ONLY when its own feature id is
    ``switchable`` -- a non-switchable id (a stale row from before this block, or a direct
    DB edit) is reported ``False`` here, never ``True``, exactly mirroring
    ``rag_app.rollout.is_enabled_for``'s own "always on" rule for that case. Every other
    category keeps the pre-existing prefix-based rule unchanged."""
    if switch_id.startswith(_ROLLOUT_PREFIX):
        feature_id = switch_id[len(_ROLLOUT_PREFIX) :]
        entry = next((e for e in REGISTRY if e.id == feature_id), None)
        return entry is not None and entry.switchable
    return not switch_id.startswith(NOT_YET_ENFORCED_PREFIXES)


# T15.19.2 fix round 1 (DA finding 3, pre-existing gap from block 15-switches-be): this
# generic route is an ALTERNATE way to engage the exact same `accounts:suspend_user:<id>`
# switch the inactive-accounts feature's own automatic cycle sets
# (`rag_app.accounts.inactivity.run_inactivity_cycle`) -- that cycle already refuses to
# deactivate the only remaining active admin (P13-D8, same `FOR UPDATE`-locked-count guard
# shape as `rag_app.api.admin.admin_erase_user`'s DEC-033), but an admin manually setting
# the switch here had no equivalent check. Same guard, same lock shape, applied here too.
_SUSPEND_USER_PREFIX = "accounts:suspend_user:"


def _suspend_user_target_id(switch_id: str) -> uuid.UUID | None:
    if not switch_id.startswith(_SUSPEND_USER_PREFIX):
        return None
    try:
        return uuid.UUID(switch_id[len(_SUSPEND_USER_PREFIX) :])
    except ValueError:
        return None


def _guard_last_active_admin(session: SessionDep, switch_id: str, mode: str) -> None:
    """Refuses (409) to ENGAGE `accounts:suspend_user:<id>` if `<id>` is the only remaining
    live, non-suspended admin -- mirrors `run_inactivity_cycle`'s own admin-deactivate guard
    exactly (same row-lock-before-count shape, same "no other active admin left" rule)."""
    if mode != "on":
        return
    target_id = _suspend_user_target_id(switch_id)
    if target_id is None:
        return
    target = session.get(User, target_id)
    if target is None or target.role != "admin":
        return
    session.execute(text("SET LOCAL lock_timeout = '2s'"))
    session.execute(text("SET LOCAL statement_timeout = '5s'"))
    live_admin_ids = session.scalars(
        select(User.id).where(User.role == "admin", User.deleted_at.is_(None)).with_for_update()
    ).all()
    active_admin_ids = [
        admin_id
        for admin_id in live_admin_ids
        if admin_id != target_id and not is_user_suspended(session, admin_id)
    ]
    if not active_admin_ids:
        session.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "cannot suspend the only remaining active admin account"
        )


class SwitchOut(BaseModel):
    switch_id: str
    category: str
    mode: str
    percentage: int | None
    groups: list[str]
    reason: str | None
    admin_user_id: str | None
    expires_at: dt.datetime | None
    created_at: dt.datetime
    updated_at: dt.datetime
    enforced: bool


class SwitchesListResponse(BaseModel):
    switches: list[SwitchOut]
    categories: list[str]
    known_tool_ids: list[str]
    rollout_eligible_feature_ids: list[str]


class SetSwitchRequest(StrictModel):
    switch_id: str
    category: str
    mode: str
    reason: str | None = None
    expires_at: dt.datetime | None = None
    percentage: int | None = None
    groups: list[str] | None = None


class SwitchActionResponse(BaseModel):
    detail: str
    switch: SwitchOut


class ClearSwitchResponse(BaseModel):
    detail: str
    switch_id: str


def _out(record: store.SwitchRecord) -> SwitchOut:
    return SwitchOut(
        switch_id=record.switch_id,
        category=record.category,
        mode=record.mode,
        percentage=record.percentage,
        groups=list(record.groups),
        reason=record.reason,
        admin_user_id=str(record.admin_user_id) if record.admin_user_id is not None else None,
        expires_at=record.expires_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
        enforced=_is_enforced(record.switch_id),
    )


@router.get(
    "/admin/switches",
    response_model=SwitchesListResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_permission_and_mfa("admin:read", route=("GET", "/admin/switches"))),
        Depends(rate_limit_account("admin_switches")),
    ],
)
def admin_switches_list(session: SessionDep) -> SwitchesListResponse:
    switches = [_out(record) for record in store.list_switches(session)]
    # Only a `switchable` entry is ever offered as a rollout target -- every
    # security/privacy/stack/admin control (switchable defaults False) never appears here,
    # whatever `stage`/`dev_only` it has.
    rollout_eligible = sorted(
        entry.id
        for entry in REGISTRY
        if entry.stage == "launched" and not entry.dev_only and entry.switchable
    )
    return SwitchesListResponse(
        switches=switches,
        categories=list(store.CATEGORIES),
        known_tool_ids=list(known_tool_ids()),
        rollout_eligible_feature_ids=rollout_eligible,
    )


@router.post(
    "/admin/switches",
    response_model=SwitchActionResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users", route=("POST", "/admin/switches"), matrix=False
            )
        ),
        Depends(rate_limit_account("admin_switches_set")),
    ],
)
def admin_switches_set(
    request: SetSwitchRequest, admin: CurrentUserDep, session: SessionDep
) -> SwitchActionResponse:
    """Sets (or replaces) one switch -- validated by ``rag_app.switches.store.set_switch``
    FIRST (a dormant/retired/dev-only/unknown rollout target, or an invalid category/mode/
    percentage/groups combination, is refused with a 400, never written); audited (both
    ``admin_actions`` and the generic security audit log) in the SAME transaction as the
    write, same discipline as every other mutating ``/admin/*`` route."""
    _guard_last_active_admin(session, request.switch_id, request.mode)
    try:
        record = store.set_switch(
            session,
            switch_id=request.switch_id,
            category=request.category,
            mode=request.mode,
            admin_user_id=admin.id,
            reason=request.reason,
            expires_at=request.expires_at,
            percentage=request.percentage,
            groups=request.groups,
        )
    except RolloutNotSwitchableError as exc:
        # A well-formed request, refused on policy grounds (a security/privacy/
        # stack/admin control, or a feature that never opted in) -- 422, distinct from the
        # 400 every other validation failure below still gets.
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    except (SwitchValidationError, RolloutValidationError) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    record_admin_action(
        session, admin.id, "switch_set", target=request.switch_id, result=request.mode
    )
    session.commit()
    if request.switch_id.startswith(_ACCOUNTS_BLOCK_IP_PREFIX):
        # DEBT-104: immediate effect -- reuses this SAME (already-committed) session.
        refresh_block_ip_cache(session)
    if request.switch_id.startswith(_ROLLOUT_PREFIX):
        # Same "refresh-on-write, same already-committed session" precedent as above.
        refresh_rollout_cache(session, request.switch_id[len(_ROLLOUT_PREFIX) :])
    return SwitchActionResponse(detail="Switch set.", switch=_out(record))


@router.delete(
    "/admin/switches/{switch_id}",
    response_model=ClearSwitchResponse,
    tags=["admin"],
    dependencies=[
        Depends(require_csrf),
        Depends(
            require_permission_and_mfa(
                "admin:users",
                route=("DELETE", "/admin/switches/{switch_id}"),
                matrix=False,
            )
        ),
        Depends(rate_limit_account("admin_switches_clear")),
    ],
)
def admin_switches_clear(
    switch_id: str, admin: CurrentUserDep, session: SessionDep
) -> ClearSwitchResponse:
    """Clears a switch back to its implicit default (no row = "off" for an emergency switch,
    "on" for a rollout target) -- 404 if nothing was set. Audited like every other mutation."""
    cleared = store.clear_switch(session, switch_id)
    if not cleared:
        session.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such switch is currently set")
    record_admin_action(session, admin.id, "switch_clear", target=switch_id, result="cleared")
    session.commit()
    if switch_id.startswith(_ACCOUNTS_BLOCK_IP_PREFIX):
        # DEBT-104: an admin unblocking an IP must take effect immediately too.
        refresh_block_ip_cache(session)
    if switch_id.startswith(_ROLLOUT_PREFIX):
        # Clearing a rollout row back to its implicit "on" default needs the same
        # immediate-effect refresh as setting one.
        refresh_rollout_cache(session, switch_id[len(_ROLLOUT_PREFIX) :])
    return ClearSwitchResponse(detail="Switch cleared.", switch_id=switch_id)


feature_registry.register_router("switches", router, stage="launched")
