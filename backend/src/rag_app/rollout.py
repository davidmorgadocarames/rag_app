"""The ``rollout`` validation boundary (T15.10.6, DEC-076, dormant cascade §4 point 3:
"launched + `rollout` from the panel ... only for launched features") -- and, since block
15-switches-be, the real persisted store behind it.

:func:`validate_rollout_target` is the one thing every rollout write (15-switches-be's own
admin route, a test) MUST go through regardless of storage: **a dormant or retired feature,
an unknown id, or a `dev_only` feature can never accept a rollout write** -- enforced in
exactly one place (X13: "switches/rollout can never turn on a dormant or dev-only feature";
`dev_only` is refused unconditionally here, not just with `ENV=prod`, because a rollout row
is itself part of the deployed configuration, never a per-request/per-environment toggle).

:func:`get_rollout`/:func:`set_rollout` used to be an in-memory placeholder (this module's
history up to 15-switches-be); they now read/write the real `switches` table
(`rag_app.switches.store`, `category="rollout"`) -- a deferred import inside each function
(not at module level) avoids a cycle: `rag_app.switches.store` itself imports
`validate_rollout_target`/`ROLLOUT_MODES` from HERE."""

from __future__ import annotations

import uuid
from typing import Literal

from sqlalchemy.orm import Session

from rag_app.features import REGISTRY, FeatureEntry

RolloutMode = Literal["off", "percentage", "groups", "on"]

ROLLOUT_MODES: tuple[RolloutMode, ...] = ("off", "percentage", "groups", "on")


class RolloutValidationError(ValueError):
    """Raised for any rollout write that is not for a currently ``launched``, non-``dev_only``
    feature id."""


def validate_rollout_target(
    feature_id: str, entries: tuple[FeatureEntry, ...] = REGISTRY
) -> FeatureEntry:
    """Raises :class:`RolloutValidationError` unless ``feature_id`` names a ``stage ==
    "launched"``, non-``dev_only`` registry entry -- a dormant/retired/dev-only feature, or
    an id this registry does not know at all, can never be a valid rollout target, by
    construction, regardless of which storage eventually calls this."""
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
