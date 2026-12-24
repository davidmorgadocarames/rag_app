"""Watched-list completeness (T15.10.6, launch-signoff-fix, P02): every id ever passed to
`rag_app.api.registry.register_router` must now be either a real `rag_app.features.REGISTRY`
entry or on the explicit `rag_app.features.NOT_IN_REGISTRY` allow-list -- closing the gap
`security_signoff.check_signoffs` could never see in the first place (a feature that never
gets a REGISTRY entry is structurally invisible to the sign-off check, no matter what its own
`stage` is). Walks the registry's own recorded registrations (`all_router_registrations`),
never a source grep -- a NEW router someone forgets to register anywhere still fails here the
same way an existing one with a typo'd id would.
"""

from __future__ import annotations

from rag_app.api import registry
from rag_app.api.app import create_app
from rag_app.features import NOT_IN_REGISTRY, REGISTRY


def _ensure_discovery_has_run() -> None:
    # Same precedent as test_registry_dummy_feature.py: building the app once in this
    # process guarantees every `rag_app.api.features` module (and the handful of core
    # routers `create_app()` registers directly) has self-registered.
    create_app()


def test_every_router_registration_is_either_in_the_registry_or_allow_listed() -> None:
    _ensure_discovery_has_run()
    registry_ids = {entry.id for entry in REGISTRY}
    offenders = [
        reg.feature_id
        for reg in registry.all_router_registrations()
        if reg.feature_id not in registry_ids and reg.feature_id not in NOT_IN_REGISTRY
    ]
    assert offenders == [], (
        f"register_router id(s) with no REGISTRY entry and not on NOT_IN_REGISTRY: "
        f"{sorted(set(offenders))}"
    )


def test_not_in_registry_ids_are_not_also_real_registry_entries() -> None:
    """A real entry on the allow-list too would be a confusing, self-contradicting state --
    it would mean a feature documented in REGISTRY is simultaneously declared "not meant to
    be there"."""
    registry_ids = {entry.id for entry in REGISTRY}
    assert NOT_IN_REGISTRY & registry_ids == set()


def test_not_in_registry_ids_are_real_router_registrations() -> None:
    """The reverse completeness check: the allow-list itself may only ever name ids that
    genuinely exist as a `register_router` call -- an id that is neither in REGISTRY nor
    actually registered anywhere would be dead weight nobody notices rotting."""
    _ensure_discovery_has_run()
    registered_ids = {reg.feature_id for reg in registry.all_router_registrations()}
    stale = sorted(NOT_IN_REGISTRY - registered_ids)
    assert not stale, f"NOT_IN_REGISTRY id(s) with no real register_router call: {stale}"


def test_the_four_previously_untracked_features_now_have_registry_entries() -> None:
    """The literal regression this block fixes -- these four ids used to be invisible to
    `check_signoffs` entirely (no REGISTRY entry at all), regardless of their `stage`."""
    registry_ids = {entry.id for entry in REGISTRY}
    for feature_id in ("streaming-v2", "models-catalog", "docgen-bucket", "data-export"):
        assert feature_id in registry_ids, feature_id


def test_inactive_accounts_now_has_a_registry_entry() -> None:
    entry = next(e for e in REGISTRY if e.id == "inactive-accounts")
    assert entry.stage == "launched"


def test_dummy_feature_is_on_the_allow_list_not_the_registry() -> None:
    registry_ids = {entry.id for entry in REGISTRY}
    assert "dummy-feature" not in registry_ids
    assert "dummy-feature" in NOT_IN_REGISTRY
