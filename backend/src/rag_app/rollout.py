"""The ``rollout`` validation boundary (T15.10.6, DEC-076, dormant cascade §4 point 3:
"launched + `rollout` from the panel ... only for launched features").

**Scope note (recorded here, not hidden):** the full admin-panel UI and the PERSISTENT
``rollout`` store are 15-switches-be's own table (a SOFT dependency of this block, NOT done
yet -- ``PARALLEL_PLAN.md``'s own `15-dormant` notes: "rollout rows live in the switches
table"). Building that table/migration here would duplicate 15-switches-be's own work and
risk a second, drifting schema for the same concept. What THIS module builds instead is the
one thing every future caller (15-switches-be's write path, an admin API route, a test) MUST
go through regardless of storage: **a dormant or retired feature, or an unknown id, can
never accept a rollout write** -- enforced in exactly one place. The in-memory dict below is
a placeholder store good enough to test the boundary and to back ``/me/features`` today;
15-switches-be replaces it with a real table and calls :func:`validate_rollout_target`
before every INSERT/UPDATE, never re-deriving this rule from scratch.

**Follow-up for 15-switches-be:** persist ``rollout`` per feature id (off/percentage/groups/
on + a percentage/group list where relevant), call :func:`validate_rollout_target` in the
write path, replace :func:`get_rollout`/:func:`set_rollout` below with real reads/writes
against that table, add the admin-panel UI + audit log entry for every change (DEC-076:
"the switches never turn on something dormant or dev-only; they ask for verification and
stay audited").
"""

from __future__ import annotations

from typing import Literal

from rag_app.features import REGISTRY, FeatureEntry

RolloutMode = Literal["off", "percentage", "groups", "on"]

ROLLOUT_MODES: tuple[RolloutMode, ...] = ("off", "percentage", "groups", "on")


class RolloutValidationError(ValueError):
    """Raised for any rollout write that is not for a currently ``launched`` feature id."""


def validate_rollout_target(
    feature_id: str, entries: tuple[FeatureEntry, ...] = REGISTRY
) -> FeatureEntry:
    """Raises :class:`RolloutValidationError` unless ``feature_id`` names a ``stage ==
    "launched"`` registry entry -- a dormant/retired feature, or an id this registry does
    not know at all, can never be a valid rollout target, by construction, regardless of
    which storage eventually calls this."""
    for entry in entries:
        if entry.id == feature_id:
            if entry.stage != "launched":
                raise RolloutValidationError(
                    f"{feature_id}: stage is {entry.stage!r}, not 'launched' -- rollout can"
                    " only target a launched feature"
                )
            return entry
    raise RolloutValidationError(f"{feature_id}: unknown feature id")


# Placeholder, in-memory store (see this module's own docstring: 15-switches-be replaces
# this with a real table). `None`/absent means "launched with no explicit rollout row yet" ->
# `get_rollout` reports "on" (a freshly-launched feature with no row is fully live, matching
# `rag_app.stage.is_mounted`'s own "launched -> always True" rule -- `rollout` layers a
# FURTHER, orthogonal gate on top, it never substitutes for `stage`).
_ROLLOUTS: dict[str, RolloutMode] = {}


def set_rollout(feature_id: str, mode: RolloutMode) -> None:
    """Validates the target FIRST (raises, never silently writes for a non-launched id),
    then records the rollout. Test/placeholder-store use only until 15-switches-be exists --
    see this module's own docstring."""
    validate_rollout_target(feature_id)
    _ROLLOUTS[feature_id] = mode


def get_rollout(feature_id: str) -> RolloutMode:
    return _ROLLOUTS.get(feature_id, "on")


def reset_rollouts_for_tests() -> None:
    """Test-only: clears the placeholder store back to empty (every id reverts to the
    default "on")."""
    _ROLLOUTS.clear()
