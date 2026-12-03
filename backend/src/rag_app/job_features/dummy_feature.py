"""Dummy feature, job half (T15.10.1, DEC-076) -- see
``rag_app.api.features.dummy_feature`` for the router/lifespan-task half and why the two
live in separate files (the Jobs image has no FastAPI).

Registers one purger job step, ``stage="dormant"`` forever: never run by
``rag_app.purger.run_feature_job_steps()`` in the normal (``preview_all=False``) shape --
the "no task" half of ``backend/tests/test_registry_dummy_feature.py``'s done-when proof.
"""

from __future__ import annotations

from rag_app.purger import register_job_step

FEATURE_ID = "dummy-feature"

DUMMY_JOB_STEP_RUNS: list[str] = []


def _dummy_job_step() -> None:
    DUMMY_JOB_STEP_RUNS.append(FEATURE_ID)


register_job_step(FEATURE_ID, _dummy_job_step, stage="dormant")
