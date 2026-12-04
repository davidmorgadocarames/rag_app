"""`rollout` validation boundary (T15.10.6, DEC-076, dormant cascade §4 point 3): a rollout
write is only ever accepted for a currently `stage == "launched"` feature id -- enforced in
`rag_app.rollout.validate_rollout_target`, the one function every future caller (today: the
in-memory placeholder store here; later: 15-switches-be's own table write path) goes
through. Pure, no DB needed."""

from __future__ import annotations

from dataclasses import replace

import pytest

from rag_app.features import REGISTRY
from rag_app.rollout import (
    RolloutValidationError,
    get_rollout,
    reset_rollouts_for_tests,
    set_rollout,
    validate_rollout_target,
)


@pytest.fixture(autouse=True)
def _reset() -> None:
    reset_rollouts_for_tests()
    yield
    reset_rollouts_for_tests()


def test_validate_rollout_target_accepts_a_launched_id() -> None:
    launched = replace(REGISTRY[0], id="__test_rollout_launched__", stage="launched")
    entry = validate_rollout_target(launched.id, entries=(launched,))
    assert entry.id == launched.id


def test_validate_rollout_target_rejects_a_dormant_id() -> None:
    dormant = replace(REGISTRY[0], id="__test_rollout_dormant__", stage="dormant")
    with pytest.raises(RolloutValidationError, match="not 'launched'"):
        validate_rollout_target(dormant.id, entries=(dormant,))


def test_validate_rollout_target_rejects_a_retired_id() -> None:
    retired = replace(REGISTRY[0], id="__test_rollout_retired__", stage="retired")
    with pytest.raises(RolloutValidationError, match="not 'launched'"):
        validate_rollout_target(retired.id, entries=(retired,))


def test_validate_rollout_target_rejects_an_unknown_id() -> None:
    with pytest.raises(RolloutValidationError, match="unknown feature id"):
        validate_rollout_target("__definitely_not_a_real_feature_id__", entries=())


def test_set_rollout_rejects_a_dormant_feature_the_real_dormant_cache_feature() -> None:
    """Against the REAL registry: `rag-answer-cache` is dormant today -- a rollout write for
    it must be refused, proving the boundary holds for the one real dormant feature that
    exists right now, not just a synthetic fixture."""
    with pytest.raises(RolloutValidationError):
        set_rollout("rag-answer-cache", "on")


def test_set_rollout_then_get_rollout_round_trips_for_a_launched_feature() -> None:
    launched_id = next(e.id for e in REGISTRY if e.stage == "launched")
    set_rollout(launched_id, "percentage")
    assert get_rollout(launched_id) == "percentage"


def test_get_rollout_defaults_to_on_with_no_explicit_row() -> None:
    launched_id = next(e.id for e in REGISTRY if e.stage == "launched")
    assert get_rollout(launched_id) == "on"
