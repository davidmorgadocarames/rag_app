"""security-controls-never-dormant (T15.10.6, DEC-076): docs/DORMANT_FEATURES.md's own rule
-- "security controls are never dormant and never switches" -- proven directly against the
real bypass mechanism (`security_control=True`), on EVERY registry (router, lifespan task,
job step) and EVERY stage, including a mistaken "dormant"/"retired" -- plus a negative
control proving a non-security registration behaves the opposite way, so this is not a
tautological pass."""

from __future__ import annotations

from fastapi import APIRouter

from rag_app.api import registry
from rag_app.purger import (
    _JOB_STEP_REGISTRATIONS,
    active_job_steps,
    register_job_step,
)


def _noop() -> None:
    pass


def test_security_control_router_is_mounted_regardless_of_stage() -> None:
    for stage in ("dormant", "retired"):
        router = APIRouter()
        feature_id = f"__test_security_control_router_{stage}__"
        registry.register_router(feature_id, router, stage=stage, security_control=True)
        try:
            for preview_all in (False, True):
                mounted_ids = {
                    reg.feature_id for reg in registry.mounted_routers(preview_all=preview_all)
                }
                assert feature_id in mounted_ids, (stage, preview_all)
        finally:
            assert registry._ROUTER_REGISTRATIONS.pop().feature_id == feature_id


def test_security_control_lifespan_task_is_active_regardless_of_stage() -> None:
    for stage in ("dormant", "retired"):
        feature_id = f"__test_security_control_lifespan_{stage}__"
        registry.register_lifespan_task(feature_id, _noop, stage=stage, security_control=True)
        try:
            for preview_all in (False, True):
                active_ids = {
                    reg.feature_id
                    for reg in registry.active_lifespan_tasks(preview_all=preview_all)
                }
                assert feature_id in active_ids, (stage, preview_all)
        finally:
            assert registry._LIFESPAN_TASK_REGISTRATIONS.pop().feature_id == feature_id


def test_security_control_job_step_is_active_regardless_of_stage() -> None:
    for stage in ("dormant", "retired"):
        feature_id = f"__test_security_control_job_step_{stage}__"
        register_job_step(feature_id, _noop, stage=stage, security_control=True)
        try:
            for preview_all in (False, True):
                active_ids = {reg.feature_id for reg in active_job_steps(preview_all=preview_all)}
                assert feature_id in active_ids, (stage, preview_all)
        finally:
            assert _JOB_STEP_REGISTRATIONS.pop().feature_id == feature_id


def test_negative_control_a_non_security_control_dormant_router_is_not_mounted() -> None:
    """Proves the tests above exercise the real bypass, not a tautology: WITHOUT
    `security_control=True`, a dormant registration behaves exactly as `rag_app.stage`
    documents -- absent in prod shape."""
    router = APIRouter()
    feature_id = "__test_non_security_control_dormant__"
    registry.register_router(feature_id, router, stage="dormant", security_control=False)
    try:
        mounted_ids = {reg.feature_id for reg in registry.mounted_routers(preview_all=False)}
        assert feature_id not in mounted_ids
        mounted_ids_preview = {reg.feature_id for reg in registry.mounted_routers(preview_all=True)}
        assert feature_id in mounted_ids_preview
    finally:
        assert registry._ROUTER_REGISTRATIONS.pop().feature_id == feature_id
