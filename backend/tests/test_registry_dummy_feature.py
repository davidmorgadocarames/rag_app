"""The literal T15.10.1 done-when: "a test adds a dummy feature by creating files only, and
a dormant dummy feature has no route (404) and no task."

The dummy feature itself (``rag_app.api.features.dummy_feature`` +
``rag_app.job_features.dummy_feature``) and this test file are the ONLY files this proof
needed -- no edit to ``app.py``/``purger.py``/``registry.py`` was required to wire the dummy
feature in (they only had to exist for the MECHANISM itself, built once in this same block;
a genuinely NEW feature added after this block needs none of that).

Covers both shapes (``docs/DORMANT_FEATURES.md``'s "two test shapes"): prod-shape
(``preview_all=False``, the only shape any real deployment ever runs) and preview-all
(``preview_all=True``, review/testing only) -- "nothing is a blind spot" for a currently
dormant feature, proven by it showing up correctly in the shape meant to reveal it.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from rag_app.api import registry
from rag_app.api.app import create_app
from rag_app.api.features import dummy_feature as api_dummy_feature
from rag_app.job_features import dummy_feature as job_dummy_feature
from rag_app.purger import run_feature_job_steps


def test_dormant_dummy_feature_route_is_404_in_prod_shape() -> None:
    client = TestClient(create_app())
    response = client.get(api_dummy_feature.ROUTE_PATH)
    assert response.status_code == 404


def test_dormant_dummy_feature_route_exists_in_preview_all_shape() -> None:
    """Exists (gated by its own real auth+permission+rate-limit, same as a real feature
    would be if it were previewed) -- unauthenticated gets 401, never 404: the ROUTE is
    there, only the caller is not."""
    client = TestClient(create_app(preview_all=True))
    response = client.get(api_dummy_feature.ROUTE_PATH)
    assert response.status_code == 401


def test_dormant_dummy_feature_lifespan_task_is_filtered_out_in_prod_shape() -> None:
    """Exercises the SAME filtering ``lifespan()`` itself calls
    (``feature_registry.active_lifespan_tasks``) without running the real app lifespan (that
    needs a live DB -- see ``test_startup_db.py`` for that marker-``db`` coverage); this is
    the unit-level half, the "no task" proof for the lifespan-task registration point."""
    create_app()  # ensures discovery has run at least once in this process
    api_dummy_feature.DUMMY_LIFESPAN_TASK_RUNS.clear()
    prod_shape = {reg.feature_id for reg in registry.active_lifespan_tasks()}
    assert "dummy-feature" not in prod_shape
    preview_all = {reg.feature_id for reg in registry.active_lifespan_tasks(preview_all=True)}
    assert "dummy-feature" in preview_all
    for reg in registry.active_lifespan_tasks(preview_all=True):
        if reg.feature_id == "dummy-feature":
            reg.task()
    assert api_dummy_feature.DUMMY_LIFESPAN_TASK_RUNS == ["dummy-feature"]


def test_dormant_dummy_feature_job_step_never_runs_in_prod_shape() -> None:
    """The "no task" half of the done-when, for the purger's job dispatch: a dormant
    feature's background work never executes while it is dormant."""
    job_dummy_feature.DUMMY_JOB_STEP_RUNS.clear()
    ran = run_feature_job_steps()
    assert "dummy-feature" not in ran
    assert job_dummy_feature.DUMMY_JOB_STEP_RUNS == []


def test_dormant_dummy_feature_job_step_runs_in_preview_all_shape() -> None:
    job_dummy_feature.DUMMY_JOB_STEP_RUNS.clear()
    ran = run_feature_job_steps(preview_all=True)
    assert "dummy-feature" in ran
    assert job_dummy_feature.DUMMY_JOB_STEP_RUNS == ["dummy-feature"]
