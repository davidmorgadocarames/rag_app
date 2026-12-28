"""The router + lifespan-task registration mechanism (T15.10.1, DEC-076):
``rag_app.api.registry``. No DB/app needed beyond a throwaway ``APIRouter`` -- see that
module's own docstring for the "new feature = new file" design this proves.

Every test uses its OWN throwaway ``feature_id`` (never one of the real five core routers)
and cleans up via ``reset_registry_for_tests`` + re-running ``discover_feature_modules`` in
a fixture, so nothing here can leak into (or be confused by) another test's
``create_app()``.
"""

from __future__ import annotations

import pytest
from fastapi import APIRouter

from rag_app.api import registry


@pytest.fixture(autouse=True)
def _clean_registry():
    """Every test starts from a registry already containing whatever core/dummy
    registrations an earlier ``create_app()``/test put there (harmless -- this module's own
    toy ``feature_id``\\ s never collide with real ones) and, crucially, LEAVES the registry
    exactly as :func:`registry.discover_feature_modules` + the real core registrations would
    build it -- so no toy registration from one test can leak into a later, unrelated one
    that calls ``create_app()``."""
    before_routers = registry.all_router_registrations()
    before_tasks = registry.all_lifespan_task_registrations()
    yield
    registry.reset_registry_for_tests()
    for reg in before_routers:
        registry.register_router(
            reg.feature_id,
            reg.router,
            stage=reg.stage,
            security_control=reg.security_control,
            # `RouterRegistration` grew a `rollout_feature_id`
            # field -- omitting it here would restore every PRE-EXISTING registration with
            # a DIFFERENT (None) value than it actually had, which `register_router`'s own
            # idempotency check (same feature_id, everything else must match) would then
            # reject as a conflict the next time anything re-registers it.
            rollout_feature_id=reg.rollout_feature_id,
        )
    for reg in before_tasks:
        registry.register_lifespan_task(
            reg.feature_id, reg.task, stage=reg.stage, security_control=reg.security_control
        )


def test_register_router_is_mounted_when_launched() -> None:
    router = APIRouter()
    registry.register_router("toy-launched", router, stage="launched")
    mounted = {reg.feature_id for reg in registry.mounted_routers()}
    assert "toy-launched" in mounted
    mounted_preview = {reg.feature_id for reg in registry.mounted_routers(preview_all=True)}
    assert "toy-launched" in mounted_preview


def test_register_router_dormant_is_absent_in_prod_shape_present_in_preview_all() -> None:
    router = APIRouter()
    registry.register_router("toy-dormant", router, stage="dormant")
    assert "toy-dormant" not in {reg.feature_id for reg in registry.mounted_routers()}
    assert "toy-dormant" in {reg.feature_id for reg in registry.mounted_routers(preview_all=True)}


def test_register_router_retired_is_absent_on_both_shapes() -> None:
    router = APIRouter()
    registry.register_router("toy-retired", router, stage="retired")
    assert "toy-retired" not in {reg.feature_id for reg in registry.mounted_routers()}
    assert "toy-retired" not in {
        reg.feature_id for reg in registry.mounted_routers(preview_all=True)
    }


def test_security_control_bypasses_stage_even_when_dormant() -> None:
    """``docs/DORMANT_FEATURES.md``: "security controls are never dormant" -- proven here by
    mounting a toy router marked dormant AND security_control=True: it must still be mounted
    on the prod shape, exactly as if it were launched."""
    router = APIRouter()
    registry.register_router("toy-security-control", router, stage="dormant", security_control=True)
    assert "toy-security-control" in {reg.feature_id for reg in registry.mounted_routers()}


def test_repeated_identical_registration_is_idempotent() -> None:
    """Repeated ``create_app()`` calls in one pytest session re-register the same core
    routers every time -- this must never raise."""
    router = APIRouter()
    registry.register_router("toy-repeat", router, stage="launched")
    registry.register_router("toy-repeat", router, stage="launched")  # no raise
    matches = [reg for reg in registry.all_router_registrations() if reg.feature_id == "toy-repeat"]
    assert len(matches) == 1  # not duplicated


def test_conflicting_registration_raises() -> None:
    router_a = APIRouter()
    router_b = APIRouter()
    registry.register_router("toy-conflict", router_a, stage="launched")
    with pytest.raises(registry.FeatureRegistrationConflict):
        registry.register_router("toy-conflict", router_b, stage="launched")
    with pytest.raises(registry.FeatureRegistrationConflict):
        registry.register_router("toy-conflict", router_a, stage="dormant")


def test_lifespan_task_same_stage_filtering_as_routers() -> None:
    ran: list[str] = []
    registry.register_lifespan_task("toy-task", lambda: ran.append("toy-task"), stage="dormant")
    assert "toy-task" not in {reg.feature_id for reg in registry.active_lifespan_tasks()}
    assert "toy-task" in {
        reg.feature_id for reg in registry.active_lifespan_tasks(preview_all=True)
    }


def test_discover_feature_modules_finds_the_dummy_feature() -> None:
    """Non-vacuous floor: the real ``rag_app.api.features`` package has at least the dummy
    feature fixture in it -- if discovery silently found nothing, this would catch it."""
    imported = registry.discover_feature_modules()
    assert "rag_app.api.features.dummy_feature" in imported
    assert "dummy-feature" in {reg.feature_id for reg in registry.all_router_registrations()}
