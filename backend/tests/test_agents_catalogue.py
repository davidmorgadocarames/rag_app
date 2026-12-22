"""Unit tests for ``rag_app.agents.catalogue`` (T17.1.2 loop-limit data, DEC-092 C1)."""

from __future__ import annotations

from rag_app.agents.catalogue import HARD_CAP, max_rounds_for


def test_default_task_kind_gets_three_rounds() -> None:
    assert max_rounds_for("artifact_request") == 3


def test_quick_task_kind_gets_two_rounds() -> None:
    assert max_rounds_for("quick_task") == 2


def test_code_fix_gets_four_rounds() -> None:
    assert max_rounds_for("code_fix") == 4


def test_hard_cap_is_never_exceeded_even_for_code_fix() -> None:
    assert max_rounds_for("code_fix") <= HARD_CAP


def test_an_unknown_task_kind_falls_back_to_the_default() -> None:
    assert max_rounds_for("some_future_task_kind") == 3
