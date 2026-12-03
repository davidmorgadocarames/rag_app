"""Dummy feature, API half (T15.10.1, DEC-076): the living proof of the dormant-code
mechanism, not a real product feature. Deliberately committed, ``stage="dormant"`` forever
(it is not on anyone's ``launch_target``) -- it costs nothing in prod shape (its route/task
do not exist there, same as any dormant feature) and is what
``backend/tests/test_registry_dummy_feature.py`` exercises to prove the "a dummy feature by
creating files only" done-when: this module and its sibling files were ADDED, nothing else
in the repo was edited to wire them in.

Shows the two API-side registration points this block built:
- a router, registered via :func:`rag_app.api.registry.register_router` with the SAME auth
  + permission + rate-limit shape every real authenticated route uses (so it would pass the
  route walker exactly like a real feature, if it were ever previewed);
- a lifespan task, registered via :func:`rag_app.api.registry.register_lifespan_task`.

The THIRD registration point (a purger job step) lives in a separate package,
``rag_app.job_features.dummy_feature`` -- **not here** -- because the Jobs image
(``requirements-jobs.txt``) has no FastAPI at all (see ``rag_app.purger``'s own
module-docstring on the slim jobs image); a module the purger's job-step discovery imports
must never import ``fastapi``, so router/lifespan-task registration and job-step
registration for the same feature cannot share one file once a feature needs both.

Both are ``stage="dormant"`` -- never mounted/run in the normal (``preview_all=False``)
shape, only visible when a caller explicitly asks for the preview-all shape (tests, review).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from rag_app.api import registry
from rag_app.api.auth import CurrentUserDep
from rag_app.api.deps import rate_limit_account
from rag_app.authz import require_permission

FEATURE_ID = "dummy-feature"
ROUTE_PATH = "/dummy-feature/ping"

router = APIRouter()


@router.get(
    ROUTE_PATH,
    tags=[FEATURE_ID],
    dependencies=[
        Depends(require_permission("user:base", route=("GET", ROUTE_PATH), matrix=False)),
        Depends(rate_limit_account("dummy_feature_ping")),
    ],
)
def dummy_feature_ping(user: CurrentUserDep) -> dict[str, str]:
    """Never actually called in prod shape (the route does not exist there) -- exists so the
    dormant/preview-all test has a real response to assert against."""
    return {"detail": "dummy-feature pong", "user_id": str(user.id)}


registry.register_router(FEATURE_ID, router, stage="dormant")


# --- lifespan task ---------------------------------------------------------------------

DUMMY_LIFESPAN_TASK_RUNS: list[str] = []


def _dummy_lifespan_task() -> None:
    """A trivial, observable side effect -- tests assert whether this ran, never whether a
    real Ollama/metrics call happened (this is not a real feature)."""
    DUMMY_LIFESPAN_TASK_RUNS.append(FEATURE_ID)


registry.register_lifespan_task(FEATURE_ID, _dummy_lifespan_task, stage="dormant")
