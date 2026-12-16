"""Router + lifespan-task registration (T15.10.1, DEC-076): the registration point every
future backend feature uses instead of editing ``rag_app.api.app`` by hand.

**Before this module**, mounting a new router meant adding an ``app.include_router(...)``
line to ``create_app()`` directly -- a hot file almost every feature block touched (the
reason this block exists at all, this block's own "req A2"). **After this module**, a new
feature:

1. creates one new file under the ``rag_app.api.features`` package (any module name);
2. calls :func:`register_router` (and, if it needs a background start-up task,
   :func:`register_lifespan_task`) at module level -- a plain side effect of being imported;
3. is picked up automatically by :func:`discover_feature_modules`, which
   ``create_app()``/``lifespan()`` call once -- **no edit to ``app.py`` at all.**

``stage`` (``rag_app.stage.Stage``) decides whether a registration is actually mounted/run,
through :func:`is_mounted` -- see that module's docstring and ``docs/DORMANT_FEATURES.md``.
``security_control=True`` bypasses ``stage`` entirely (docs/DORMANT_FEATURES.md: "security
controls are never dormant") -- used for the handful of routers/tasks that ARE the security
baseline (auth, CSRF, rate limiting, audit...), never for ordinary product features.

Registration is deliberately **idempotent for an identical re-registration** (same
``feature_id``, same router/task object, same ``stage``/``security_control``) because
``create_app()``/the test suite call it many times per process (every test that calls
``create_app()`` re-registers the handful of always-launched core routers) -- this is NOT a
loophole: a genuinely conflicting re-registration (same ``feature_id``, different
router/stage) still raises, which is the actual bug this guards against (two features
colliding on one id).
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Callable
from dataclasses import dataclass

from fastapi import APIRouter

from rag_app.stage import Stage, is_mounted

FEATURES_PACKAGE = "rag_app.api.features"

LifespanTask = Callable[[], None]


class FeatureRegistrationConflict(RuntimeError):
    """The same ``feature_id`` was registered twice with a different router/stage/task."""


@dataclass(frozen=True)
class RouterRegistration:
    feature_id: str
    router: APIRouter
    stage: Stage = "launched"
    security_control: bool = False


@dataclass(frozen=True)
class LifespanTaskRegistration:
    feature_id: str
    task: LifespanTask
    stage: Stage = "launched"
    security_control: bool = False


_ROUTER_REGISTRATIONS: list[RouterRegistration] = []
_LIFESPAN_TASK_REGISTRATIONS: list[LifespanTaskRegistration] = []


def register_router(
    feature_id: str,
    router: APIRouter,
    *,
    stage: Stage = "launched",
    security_control: bool = False,
) -> None:
    """Registers ``router`` under ``feature_id``. Mounted by
    ``create_app()``/:func:`mounted_routers` according to ``stage``/``security_control`` --
    see this module's and ``rag_app.stage``'s docstrings. Raises
    :class:`FeatureRegistrationConflict` if ``feature_id`` was already registered with a
    DIFFERENT router/stage/security_control (a genuine id collision, not a re-import)."""
    for existing in _ROUTER_REGISTRATIONS:
        if existing.feature_id == feature_id:
            if (
                existing.router is router
                and existing.stage == stage
                and existing.security_control == security_control
            ):
                return  # idempotent re-registration (repeated create_app() calls in tests)
            raise FeatureRegistrationConflict(
                f"router feature_id {feature_id!r} already registered with a different"
                " router/stage/security_control"
            )
    _ROUTER_REGISTRATIONS.append(RouterRegistration(feature_id, router, stage, security_control))


def register_lifespan_task(
    feature_id: str,
    task: LifespanTask,
    *,
    stage: Stage = "launched",
    security_control: bool = False,
) -> None:
    """Same idempotent-registration contract as :func:`register_router`, for a callable the
    API's ``lifespan()`` runs once at start-up -- never run at all while ``stage`` gates it
    off (the "no task" half of the dormant-code guarantee, alongside routes)."""
    for existing in _LIFESPAN_TASK_REGISTRATIONS:
        if existing.feature_id == feature_id:
            if (
                existing.task is task
                and existing.stage == stage
                and existing.security_control == security_control
            ):
                return
            raise FeatureRegistrationConflict(
                f"lifespan task feature_id {feature_id!r} already registered with a"
                " different task/stage/security_control"
            )
    _LIFESPAN_TASK_REGISTRATIONS.append(
        LifespanTaskRegistration(feature_id, task, stage, security_control)
    )


def mounted_routers(*, preview_all: bool = False) -> tuple[RouterRegistration, ...]:
    """Every registered router that should actually be mounted right now -- ``security_
    control`` entries always included, everything else filtered by ``rag_app.stage.
    is_mounted``. Preserves registration order (deterministic route precedence)."""
    return tuple(
        reg
        for reg in _ROUTER_REGISTRATIONS
        if reg.security_control or is_mounted(reg.stage, preview_all=preview_all)
    )


def active_lifespan_tasks(*, preview_all: bool = False) -> tuple[LifespanTaskRegistration, ...]:
    """Same filtering as :func:`mounted_routers`, for lifespan tasks."""
    return tuple(
        reg
        for reg in _LIFESPAN_TASK_REGISTRATIONS
        if reg.security_control or is_mounted(reg.stage, preview_all=preview_all)
    )


def all_router_registrations() -> tuple[RouterRegistration, ...]:
    """Every registration regardless of stage -- for tests/introspection only; never used to
    decide what to mount (use :func:`mounted_routers` for that)."""
    return tuple(_ROUTER_REGISTRATIONS)


def all_lifespan_task_registrations() -> tuple[LifespanTaskRegistration, ...]:
    """Every lifespan-task registration regardless of stage -- same introspection-only
    contract as :func:`all_router_registrations`."""
    return tuple(_LIFESPAN_TASK_REGISTRATIONS)


def discover_feature_modules(package: str = FEATURES_PACKAGE) -> tuple[str, ...]:
    """Imports every module directly under ``package`` once. Each module registers its own
    router(s)/lifespan task(s) (if any) as a side effect of being imported -- a module with
    neither (e.g. a settings-only or purge-step-only feature) is simply imported for whatever
    OTHER side effect it has elsewhere (e.g. ``purger.register_job_step``); this function
    itself never requires either. Returns the imported module names (tests only).

    Python's own module cache (``sys.modules``) makes repeated calls a no-op after the first
    import in a process -- this is what keeps :func:`register_router`'s idempotency
    guarantee meaningful across the many ``create_app()`` calls one pytest session makes."""
    pkg = importlib.import_module(package)
    imported: list[str] = []
    for module_info in pkgutil.iter_modules(pkg.__path__, prefix=f"{package}."):
        importlib.import_module(module_info.name)
        imported.append(module_info.name)
    return tuple(imported)


def reset_registry_for_tests() -> None:
    """Test-only: clears both registries. A test that calls this MUST re-run
    ``discover_feature_modules()``/the app's own core registrations afterwards (or simply
    build a fresh ``create_app()``, which does both) -- never leave the process-global
    registry empty for a later, unrelated test."""
    _ROUTER_REGISTRATIONS.clear()
    _LIFESPAN_TASK_REGISTRATIONS.clear()
