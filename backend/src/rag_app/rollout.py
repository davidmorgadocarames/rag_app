"""The ``rollout`` validation boundary (T15.10.6, DEC-076, dormant cascade §4 point 3:
"launched + `rollout` from the panel ... only for launched features") -- and, since block
15-switches-be, the real persisted store behind it.

:func:`validate_rollout_target` is the one thing every rollout write (15-switches-be's own
admin route, a test) MUST go through regardless of storage: **a dormant or retired feature,
an unknown id, a `dev_only` feature, or a feature that is not ``switchable`` can never accept
a rollout write** -- enforced in exactly one place (X13: "switches/rollout can never turn on
a dormant or dev-only feature", extended here to "and can never turn OFF a security/privacy/
infra control" -- `dev_only` is refused unconditionally here, not just with `ENV=prod`,
because a rollout row is itself part of the deployed configuration, never a per-request/
per-environment toggle; `switchable=False` is refused unconditionally too, for the same
reason).

:func:`get_rollout`/:func:`set_rollout` used to be an in-memory placeholder (this module's
history up to 15-switches-be); they now read/write the real `switches` table
(`rag_app.switches.store`, `category="rollout"`) -- a deferred import inside each function
(not at module level) avoids a cycle: `rag_app.switches.store` itself imports
`validate_rollout_target`/`ROLLOUT_MODES` from HERE.

:func:`is_enabled_for`/:func:`require_rollout` are the READ side's own enforcement: a
non-switchable id is ALWAYS enabled (a stale `off` row written before this validation
existed, or a direct DB edit, can never disable a control -- the write side above already
refuses to create such a row, this is the read side's independent, fail-safe mirror of that
same rule), a switchable id is evaluated per caller (on/off/percentage/groups). Both read
straight off a small, per-feature, TTL-bounded process cache (refreshed immediately on an
admin write, same "refresh-on-write" precedent the request-path IP-block cache in
`rag_app.api.deps` already set) so every real request stays a pure in-process check, never a
DB round trip -- a SEPARATE replica that did not see the write picks it up within the cache's
own TTL."""

from __future__ import annotations

import hashlib
import logging
import threading
import time
import uuid
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy.orm import Session

from rag_app.features import REGISTRY, FeatureEntry

if TYPE_CHECKING:
    from rag_app.db.models import User

logger = logging.getLogger("rag_app.rollout")

RolloutMode = Literal["off", "percentage", "groups", "on"]

ROLLOUT_MODES: tuple[RolloutMode, ...] = ("off", "percentage", "groups", "on")

# A per-feature cache entry is refetched once it is older than this, so a replica that
# missed an admin write's own refresh-on-write call (a DIFFERENT process) still learns about
# the change within a bounded, short window -- never unboundedly stale.
ROLLOUT_CACHE_TTL_SECONDS = 5.0

# DA review: a rollout `groups` row used to check the caller's role and department codes
# against the SAME, unprefixed string vocabulary -- a department seeded/admin-created with
# the code "admin" (or "user") would then satisfy a `groups=["admin"]` row meant for the
# ADMIN ROLE, a real privilege-escalation-shaped collision. Every group value is now
# NAMESPACED by which vocabulary it names: `ROLE_GROUP_PREFIX` for a role, DEPARTMENT_
# GROUP_PREFIX for a department code -- the two can never collide, whatever a department is
# ever named. `rag_app.switches.store` imports both (the write-side validator) rather than
# redefining them, so the two sides can never drift.
ROLE_GROUP_PREFIX = "role:"
DEPARTMENT_GROUP_PREFIX = "dept:"


class RolloutValidationError(ValueError):
    """Raised for any rollout write that is not for a currently ``launched``, non-``dev_only``,
    ``switchable`` feature id."""


class RolloutNotSwitchableError(RolloutValidationError):
    """Raised specifically when ``feature_id`` is a real, launched, non-``dev_only``
    registry entry that simply never opted into being a rollout target (every security/
    privacy/stack/admin control, by construction -- see ``FeatureEntry.switchable``'s own
    docstring). Kept as its OWN subclass (rather than folded into the base
    :class:`RolloutValidationError`) so ``rag_app.api.admin_switches`` can map this one case
    to ``422 Unprocessable Entity`` (a well-formed request, refused on policy grounds) while
    every other validation failure (unknown/dormant/dev-only id, bad mode/percentage/groups
    shape) keeps the pre-existing ``400 Bad Request``."""


def validate_rollout_target(
    feature_id: str, entries: tuple[FeatureEntry, ...] | None = None
) -> FeatureEntry:
    """Raises :class:`RolloutValidationError` (or its :class:`RolloutNotSwitchableError`
    subclass) unless ``feature_id`` names a ``stage == "launched"``, non-``dev_only``,
    ``switchable`` registry entry -- a dormant/retired/dev-only/non-switchable feature, or an
    id this registry does not know at all, can never be a valid rollout target, by
    construction, regardless of which storage eventually calls this.

    ``entries=None`` (every real caller) looks up :data:`REGISTRY` from THIS module's own
    globals at CALL time, not as a bound default value -- a plain ``= REGISTRY`` default
    would capture the tuple object that existed when this module was first imported, which a
    test's ``monkeypatch.setattr(rollout, "REGISTRY", ...)`` could never retroactively change
    (a classic mutable-default-at-import-time footgun). An explicit ``entries=`` argument
    (a test exercising this function in isolation) is still honoured exactly as before."""
    if entries is None:
        entries = REGISTRY
    for entry in entries:
        if entry.id == feature_id:
            if entry.stage != "launched":
                raise RolloutValidationError(
                    f"{feature_id}: stage is {entry.stage!r}, not 'launched' -- rollout can"
                    " only target a launched feature"
                )
            if entry.dev_only:
                raise RolloutValidationError(
                    f"{feature_id}: dev_only -- rollout can never target a dev-only feature"
                )
            if not entry.switchable:
                raise RolloutNotSwitchableError(
                    f"{feature_id}: not switchable -- a security/privacy/infra control (or"
                    " any feature that has not opted in) can never be a rollout target"
                )
            return entry
    raise RolloutValidationError(f"{feature_id}: unknown feature id")


def set_rollout(
    session: Session,
    feature_id: str,
    mode: RolloutMode,
    *,
    admin_user_id: uuid.UUID | None = None,
    percentage: int | None = None,
    groups: list[str] | None = None,
) -> None:
    """Validates the target FIRST (raises, never writes for a non-launched/dev_only id), then
    upserts the real row. ``admin_user_id`` defaults to ``None`` only so a test/system write
    has something to pass -- the real admin route (``rag_app.api.admin_switches``) always
    passes the acting admin's id."""
    from rag_app.switches import store  # deferred: store imports from this module

    store.set_switch(
        session,
        switch_id=store.rollout_id(feature_id),
        category="rollout",
        mode=mode,
        admin_user_id=admin_user_id,
        percentage=percentage,
        groups=groups,
    )


def get_rollout(session: Session, feature_id: str) -> RolloutMode:
    from rag_app.switches import store  # deferred: store imports from this module

    return store.rollout_mode(session, feature_id)


# --- the read side's own per-feature, TTL-bounded cache ------------------------------------

_CacheRow = tuple[RolloutMode, "int | None", "tuple[str, ...]", float]
_rollout_cache: dict[str, _CacheRow] = {}
_rollout_cache_lock = threading.Lock()


def refresh_rollout_cache(session: Session, feature_id: str) -> None:
    """Recomputes this ONE feature's cache entry from ``session`` (the caller's own,
    already-open/committed session -- same contract as ``rag_app.api.deps.
    refresh_block_ip_cache``). Called by the admin write route right after its own commit;
    a DIFFERENT replica that never saw the write still picks it up within
    :data:`ROLLOUT_CACHE_TTL_SECONDS` of its own next read (see :func:`_cached_rollout_row`).

    Best-effort and fail-SAFE: a transient DB problem here is logged, never raised past this
    function, and leaves the cache exactly as it was (missing, or the previous, now-stale
    entry) -- a problem reading this one row must never crash the caller. A missing/stale
    entry reads as "not enabled"/"not advertised" everywhere this cache is read (see
    :func:`_cached_rollout_row`/:func:`cached_rollout_mode`), so a DB outage can only ever
    make a switchable feature LESS visible, never more -- the fail-safe direction DA review
    required: an unreachable row must never be read as "on" by default."""
    from rag_app.switches import store  # deferred: store imports from this module

    try:
        record = store.get_switch(session, store.rollout_id(feature_id))
    except Exception:  # noqa: BLE001 - best-effort refresh, never crashes the caller
        logger.warning("rollout cache refresh failed for %s; leaving the cache as-is", feature_id)
        return
    if record is None or store.is_expired(record):
        mode: RolloutMode = "on"
        percentage: int | None = None
        groups: tuple[str, ...] = ()
    else:
        mode = record.mode  # type: ignore[assignment]
        percentage = record.percentage
        groups = record.groups
    with _rollout_cache_lock:
        _rollout_cache[feature_id] = (mode, percentage, groups, time.monotonic())


def _fresh_cache_row(feature_id: str) -> _CacheRow | None:
    """The cached row for ``feature_id`` IF one exists and is still within
    :data:`ROLLOUT_CACHE_TTL_SECONDS` of its own last refresh -- ``None`` for "never
    refreshed at all" and for "stale" alike, so every caller has exactly one fail-safe
    branch for both ("unknown state") rather than two separately-reasoned-about cases."""
    with _rollout_cache_lock:
        cached = _rollout_cache.get(feature_id)
    if cached is None:
        return None
    if time.monotonic() - cached[3] > ROLLOUT_CACHE_TTL_SECONDS:
        return None
    return cached


def _cached_rollout_row(session: Session, feature_id: str) -> _CacheRow | None:
    """Fresh cached row for ``feature_id``, refreshing first when missing/stale. Still
    ``None`` afterwards means the refresh itself failed (a DB error, see
    :func:`refresh_rollout_cache`'s own fail-safe) -- the caller (:func:`is_enabled_for`)
    must then fail safe too, never fall back to an implicit "on"."""
    fresh = _fresh_cache_row(feature_id)
    if fresh is not None:
        return fresh
    refresh_rollout_cache(session, feature_id)
    return _fresh_cache_row(feature_id)


def cached_rollout_mode(feature_id: str) -> RolloutMode | None:
    """A cache-ONLY read of ``feature_id``'s rollout mode: no DB session, no
    refresh-on-miss (unlike :func:`_cached_rollout_row`, which a request-path caller with a
    live session always has). Used by ``assistant.identity``'s capability text, which has no
    DB session on its fast, zero-LLM-call reply path (see that module's own docstring).

    Returns ``None`` -- never a guessed mode -- for "never refreshed by any session-bearing
    caller in this process" AND for "refreshed once, but that refresh is now older than
    :data:`ROLLOUT_CACHE_TTL_SECONDS`" alike: a capability must never be ADVERTISED on an
    unknown or stale state (DA review: the previous version defaulted an unrefreshed/stale
    entry to ``"on"`` with no TTL of its own, so a replica could keep advertising a
    since-switched-off feature forever). The caller treats ``None`` as "not enabled" -- the
    safe direction, since this is capability ADVERTISING, never enforcement (a caller that
    genuinely IS in the rolled-out set still reaches the route itself; only the text that
    PROMISES the capability up front is ever suppressed by this). Once ANY session-bearing
    caller (a real ``/me/features``/rollout-gated request, or the admin write route itself)
    refreshes this feature, this reader sees that real value immediately, and keeps seeing
    it until it goes stale again -- no cache of its own to go stale separately from the one
    the request path already maintains."""
    cached = _fresh_cache_row(feature_id)
    return cached[0] if cached is not None else None


def reset_rollout_cache_for_tests() -> None:
    """Test-only: clears the whole cache so one test's writes never leak a stale entry into
    an unrelated later test (same discipline as ``rag_app.api.registry.
    reset_registry_for_tests``)."""
    with _rollout_cache_lock:
        _rollout_cache.clear()


def _user_group_codes(user: User) -> frozenset[str]:
    """``user``'s own role plus every department code they belong to -- the vocabulary a
    rollout ``groups`` row is checked against (see :func:`is_enabled_for`). Lazily reads
    ``user.departments`` through the SAME session the request already has open (a request
    gated by :func:`require_rollout` always has one); a user with no department membership
    at all simply has one group (their role).

    Each code is namespaced (:data:`ROLE_GROUP_PREFIX`/:data:`DEPARTMENT_GROUP_PREFIX`) so a
    department named the same as a role (e.g. a department literally coded ``"admin"``) can
    never satisfy a ``groups`` row meant for the ADMIN role, or vice versa -- the two
    vocabularies share no string at all, by construction, whatever either is ever named."""
    codes = {f"{ROLE_GROUP_PREFIX}{user.role}"}
    codes.update(
        f"{DEPARTMENT_GROUP_PREFIX}{department.code}" for department in (user.departments or ())
    )
    return frozenset(codes)


def is_enabled_for(session: Session, feature_id: str, user: User) -> bool:
    """Whether ``feature_id`` is actually enabled FOR THIS CALLER right now.

    - unknown / not ``stage == "launched"``: ``False`` -- never live for anyone (same rule
      ``rag_app.features.is_live`` already applies at mount time; this is the orthogonal,
      per-request layer ``rag_app.stage``'s own docstring describes).
    - not ``switchable`` (every security/privacy/stack/admin control, or a feature that has
      not opted in): **always** ``True``, WHATEVER any existing row says -- a stale ``off``
      row written before this block, or a direct DB edit, can never disable a control; the
      write side (:func:`validate_rollout_target`) already refuses to create such a row at
      all, this is the read side's own, independent fail-safe for one that somehow exists
      anyway. No DB/cache lookup at all for this case -- fastest possible path for the common
      case (every real route today).
    - ``switchable`` and a real rollout row (or its implicit ``"on"`` default) applies:
      ``"on"``/``"off"`` directly; ``"percentage"`` buckets deterministically on
      ``sha256(f"{feature_id}:{user_id}")`` (stable across requests/replicas, no per-user
      state stored); ``"groups"`` checks the caller's own role + department codes against
      the row's ``groups`` list.
    - the cache genuinely cannot say (a DB error on refresh, with nothing fresh already
      cached -- see :func:`_cached_rollout_row`): ``False``, the same fail-safe direction
      every other unknown-state case here already takes -- an unreachable row must never be
      read as "on" by default.
    """
    entry = next((e for e in REGISTRY if e.id == feature_id), None)
    if entry is None or entry.stage != "launched":
        return False
    if not entry.switchable:
        return True
    row = _cached_rollout_row(session, feature_id)
    if row is None:
        return False
    mode, percentage, groups, _fetched_at = row
    if mode == "on":
        return True
    if mode == "off":
        return False
    if mode == "percentage":
        digest = hashlib.sha256(f"{feature_id}:{user.id}".encode()).hexdigest()
        bucket = int(digest, 16) % 100
        return bucket < (percentage or 0)
    if mode == "groups":
        return bool(_user_group_codes(user) & set(groups))
    return False  # pragma: no cover - ROLLOUT_MODES is exhaustive; defensive only


def require_rollout(feature_id: str) -> Any:  # returns fastapi.params.Depends
    """FastAPI dependency factory: 404s the request -- the EXACT same body a
    dormant route's absence already produces, never a 403 (no existence leak) -- unless
    :func:`is_enabled_for` says ``feature_id`` is enabled for the caller. ``rag_app.api.app``'s
    mount loop attaches this (``dependencies=[require_rollout(reg.rollout_feature_id)]``) for
    every ``RouterRegistration`` that names one.

    The ``get_current_user``/``get_session`` imports are deferred INSIDE this factory (not
    at module level) for the same reason ``get_rollout``/``set_rollout`` already defer their
    own ``rag_app.switches.store`` import: ``rag_app.api.deps``/``rag_app.api.auth`` import
    ``rag_app.switches.store`` (directly or transitively), which imports THIS module at
    module level -- a module-level import here the other way would cycle. By the time this
    factory is actually CALLED (``rag_app.api.app.create_app()``'s mount loop, long after
    every module has finished importing), the cycle risk is gone.

    ``_check`` below takes `Depends(...)` as a plain DEFAULT value, with no type annotation
    at all -- this module's ``from __future__ import annotations`` turns every annotation
    into a lazily-evaluated string, and FastAPI resolves those via ``typing.get_type_hints``
    against the function's ``__globals__`` only; a name bound in THIS factory's own local
    scope (``get_current_user``/``get_session``) is invisible there, which silently produced
    a "missing query parameter" 422 instead of ever reaching the dependency. FastAPI only
    needs the `Depends(...)` default to resolve a dependency -- the annotation is purely
    informational and is safely left out here."""
    from fastapi import Depends, HTTPException, status

    from rag_app.api.auth import get_current_user
    from rag_app.api.deps import get_session

    user_dependency = Depends(get_current_user)
    session_dependency = Depends(get_session)

    def _check(  # type: ignore[no-untyped-def]
        user=user_dependency, session=session_dependency
    ) -> None:
        if not is_enabled_for(session, feature_id, user):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Not Found")

    return Depends(_check)
