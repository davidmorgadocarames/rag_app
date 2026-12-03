"""The purger's per-feature job-step registry (T15.10.1, DEC-076): ``rag_app.purger``'s
``register_job_step``/``active_job_steps``/``run_feature_job_steps``/
``discover_job_feature_modules`` -- the "job dispatch" half of the dormant-code mechanism
(``rag_app.api.registry`` is the router/lifespan-task half). Deliberately SEPARATE from the
GDPR ``PURGE_STEPS`` (see ``purger.py``'s own module comment on why) -- nothing here touches
that registry.

Every assertion below checks MEMBERSHIP (``in``/``not in``), never an exact tuple, because
``rag_app.job_features.dummy_feature`` may already be registered by an earlier test/file in
this same process (module imports never un-import) depending on test order -- the mechanism
itself (``reset_job_step_registry_for_tests``) is still exercised directly, in its own test.
"""

from __future__ import annotations

import pytest

from rag_app import purger


@pytest.fixture(autouse=True)
def _restore_job_step_registry():
    """Leaves the registry exactly as it found it -- toy entries each test adds never leak
    into a later, unrelated test/file."""
    before = purger.all_job_step_registrations()
    yield
    purger.reset_job_step_registry_for_tests()
    for reg in before:
        purger.register_job_step(
            reg.feature_id, reg.run, stage=reg.stage, security_control=reg.security_control
        )


def test_launched_job_step_runs_on_both_shapes() -> None:
    ran: list[str] = []
    purger.register_job_step("toy-launched-job", lambda: ran.append("x"), stage="launched")
    assert "toy-launched-job" in purger.run_feature_job_steps()
    assert ran == ["x"]
    assert "toy-launched-job" in purger.run_feature_job_steps(preview_all=True)
    assert ran == ["x", "x"]


def test_dormant_job_step_never_runs_in_prod_shape() -> None:
    ran: list[str] = []
    purger.register_job_step("toy-dormant-job", lambda: ran.append("x"), stage="dormant")
    assert "toy-dormant-job" not in purger.run_feature_job_steps()
    assert ran == []  # "no task" -- the literal done-when half this test proves
    assert "toy-dormant-job" in purger.run_feature_job_steps(preview_all=True)
    assert ran == ["x"]


def test_retired_job_step_never_runs_on_either_shape() -> None:
    ran: list[str] = []
    purger.register_job_step("toy-retired-job", lambda: ran.append("x"), stage="retired")
    assert "toy-retired-job" not in purger.run_feature_job_steps()
    assert "toy-retired-job" not in purger.run_feature_job_steps(preview_all=True)
    assert ran == []


def test_security_control_job_step_always_runs() -> None:
    ran: list[str] = []
    purger.register_job_step(
        "toy-security-control-job", lambda: ran.append("x"), stage="dormant", security_control=True
    )
    assert "toy-security-control-job" in purger.run_feature_job_steps()


def test_repeated_identical_registration_is_idempotent() -> None:
    def step() -> None:
        pass

    purger.register_job_step("toy-repeat-job", step, stage="launched")
    purger.register_job_step("toy-repeat-job", step, stage="launched")  # no raise
    matches = [
        reg for reg in purger.all_job_step_registrations() if reg.feature_id == "toy-repeat-job"
    ]
    assert len(matches) == 1


def test_conflicting_registration_raises() -> None:
    def step_a() -> None:
        pass

    def step_b() -> None:
        pass

    purger.register_job_step("toy-conflict-job", step_a, stage="launched")
    with pytest.raises(purger.JobStepRegistrationConflict):
        purger.register_job_step("toy-conflict-job", step_b, stage="launched")
    with pytest.raises(purger.JobStepRegistrationConflict):
        purger.register_job_step("toy-conflict-job", step_a, stage="dormant")


def test_reset_job_step_registry_for_tests_clears_everything() -> None:
    purger.register_job_step("toy-reset-job", lambda: None, stage="launched")
    assert purger.all_job_step_registrations()  # non-vacuous: something is registered
    purger.reset_job_step_registry_for_tests()
    assert purger.all_job_step_registrations() == ()


def test_discover_job_feature_modules_finds_the_dummy_feature() -> None:
    imported = purger.discover_job_feature_modules()
    assert "rag_app.job_features.dummy_feature" in imported
    assert "dummy-feature" in {reg.feature_id for reg in purger.all_job_step_registrations()}
