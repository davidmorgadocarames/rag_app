"""`launch_target` + the gate's exceeded-target warning (T15.10.6, DEC-076, dormant cascade
§4 point 6). Pure, no DB needed -- `overdue_dormant_features`/`is_launch_target_exceeded`
only ever read `rag_app.features.REGISTRY`/`PROMOTION_ORDER`."""

from __future__ import annotations

from dataclasses import replace

from rag_app.features import (
    CURRENT_PROMOTION,
    PROMOTION_ORDER,
    REGISTRY,
    is_launch_target_exceeded,
    overdue_dormant_features,
)


def test_every_launch_target_is_a_known_promotion_id() -> None:
    """Structural check: a typo'd/unknown launch_target would silently never warn (see
    is_launch_target_exceeded's fail-safe "unknown -> not exceeded") -- caught HERE instead,
    as a hard failure, the moment a dormant entry declares one."""
    for entry in REGISTRY:
        if entry.launch_target is not None:
            assert (
                entry.launch_target in PROMOTION_ORDER
            ), f"{entry.id}: launch_target {entry.launch_target!r} is not in PROMOTION_ORDER"


def test_rag_answer_cache_declares_the_16b_p_launch_target() -> None:
    """The cache's Valkey/concurrency hardening moved its launch target later than the
    original `15-P` plan."""
    entry = next(e for e in REGISTRY if e.id == "rag-answer-cache")
    assert entry.stage == "dormant"
    assert entry.launch_target == "16b-P"


def test_watched_list_completeness_launch_targets() -> None:
    """launch-signoff-fix: every one of the four previously-untracked dormant features now
    declares (or honestly leaves unset) its own launch target -- taken from each feature's
    own ADR/plan entry, never invented."""
    by_id = {e.id: e for e in REGISTRY}
    assert by_id["models-catalog"].launch_target == "16b-P"
    assert by_id["docgen-bucket"].launch_target == "17-P"
    assert by_id["data-export"].launch_target == "15-P"
    # No promotion has actually claimed this feature yet -- its own ADR says so explicitly,
    # and the brief this fix follows says to report that gap rather than invent one.
    assert by_id["streaming-v2"].launch_target is None


def test_is_launch_target_exceeded_true_at_or_past_current() -> None:
    assert is_launch_target_exceeded("14-close", current="14-close") is True
    assert is_launch_target_exceeded("14-close", current="15-P") is True
    assert is_launch_target_exceeded("16-F", current="15-P") is False


def test_is_launch_target_exceeded_unknown_id_is_fail_safe_not_exceeded() -> None:
    assert is_launch_target_exceeded("not-a-real-promotion", current=CURRENT_PROMOTION) is False


def test_overdue_dormant_features_flags_a_reached_target() -> None:
    dummy = replace(
        REGISTRY[0],
        id="__test_overdue_dormant__",
        stage="dormant",
        launch_target="14-close",
    )
    overdue = overdue_dormant_features(entries=(dummy,), current="15-P")
    assert len(overdue) == 1
    assert "__test_overdue_dormant__" in overdue[0]
    assert "15-P" in overdue[0]


def test_overdue_dormant_features_does_not_flag_a_future_target() -> None:
    dummy = replace(
        REGISTRY[0],
        id="__test_not_overdue_dormant__",
        stage="dormant",
        launch_target="22-freeze",
    )
    assert overdue_dormant_features(entries=(dummy,), current="14-close") == []


def test_overdue_dormant_features_ignores_launched_and_no_target_entries() -> None:
    launched = replace(
        REGISTRY[0], id="__test_launched__", stage="launched", launch_target="14-close"
    )
    no_target = replace(REGISTRY[0], id="__test_no_target__", stage="dormant", launch_target=None)
    assert overdue_dormant_features(entries=(launched, no_target), current="22-freeze") == []


def test_todays_registry_has_no_overdue_dormant_feature() -> None:
    """The gate's own live check, run as a unit test too: nothing in the REAL registry is
    overdue today (rag-answer-cache's own target, 15-P, has not shipped yet -- CURRENT_
    PROMOTION is still "14-close")."""
    assert overdue_dormant_features() == []
