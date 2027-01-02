"""``GET /me/features`` (T15.10.6, DEC-076, dormant cascade §4 point 6: "no public feature
list -- make it private (`/me/features`, session only)").

Authenticated-only, and lists ONLY ``stage == "launched"`` features -- a dormant or retired
one never appears here at all (never a "name: hidden" placeholder either, which would still
leak its existence; see ``docs/DORMANT_FEATURES.md``'s "no public feature list" rule). Each
listed feature carries its current ``rollout`` state (``rag_app.rollout.get_rollout``) so the
frontend (``frontend/lib/features.ts``) can gate a UI element without a second request.

Lives directly under ``rag_app.api`` (not the auto-discovered ``rag_app.api.features``
package): this endpoint is itself part of the dormant-code mechanism's own introspection
surface, always present on every shape regardless of any feature's own stage -- the same
"always mounted, routed through the registry like everything else" treatment
``rag_app.api.app.create_app()`` already gives its five other core routers. Registered with
``security_control=True`` for the same reason: a caller must always be able to ask "what can
I see" -- that answer itself is never dormant."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import SessionDep, rate_limit_account
from rag_app.api.schemas import MeFeatureOut, MeFeaturesResponse
from rag_app.authz import require_permission
from rag_app.features import REGISTRY
from rag_app.rollout import get_rollout, is_enabled_for

ROUTE_PATH = "/me/features"

router = APIRouter()


@router.get(
    ROUTE_PATH,
    response_model=MeFeaturesResponse,
    # T13.0.5 (`registry` gate step): "stack" is already claimed by `stack-health-endpoint`'s
    # own `router_tags` -- same core-infrastructure tag `/health`/`/wake` use, never a new,
    # unclaimed tag (which would need its own new REGISTRY entry + the DoD rule's metric).
    tags=["stack"],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", ROUTE_PATH), matrix=False)),
        Depends(rate_limit_account("me_features")),
    ],
)
def me_features(user: CurrentUserDep, session: SessionDep) -> MeFeaturesResponse:
    # `enabled_for_me` is computed per caller now, so
    # the docstring's older "the response never depends on WHO is asking" is no longer true
    # for that one field -- `rollout`/`name`/`id` still do not.
    out = [
        MeFeatureOut(
            id=entry.id,
            name=entry.name,
            rollout=get_rollout(session, entry.id),
            enabled_for_me=is_enabled_for(session, entry.id, user),
        )
        for entry in REGISTRY
        if entry.stage == "launched"
    ]
    return MeFeaturesResponse(features=out)
