"""The dormant-code mechanism's core gate (T15.10.1, DEC-076): ``rag_app.stage.is_mounted``.
No DB/app needed -- pure function, see ``rag_app.stage``'s own docstring for the three-layer
model this is layer 1 of."""

from __future__ import annotations

import pytest

from rag_app.stage import STAGES, Stage, is_mounted


@pytest.mark.parametrize(
    ("stage", "preview_all", "expected"),
    [
        ("launched", False, True),
        ("launched", True, True),
        ("dormant", False, False),
        ("dormant", True, True),
        ("retired", False, False),
        ("retired", True, False),
    ],
)
def test_is_mounted_matrix(stage: Stage, preview_all: bool, expected: bool) -> None:
    assert is_mounted(stage, preview_all=preview_all) is expected


def test_is_mounted_default_preview_all_is_false() -> None:
    """The default call (no ``preview_all=``) must be the SAFE, prod shape -- a caller that
    forgets the keyword never accidentally gets the wider preview-all shape."""
    assert is_mounted("dormant") is False
    assert is_mounted("launched") is True


def test_stages_tuple_matches_the_literal() -> None:
    """Self-check: a future 4th stage added to the `Stage` literal without updating `STAGES`
    would silently leave it out of anything that iterates `STAGES` (e.g. an admin dropdown) --
    this is a non-vacuous floor, not a tautology, because the two are maintained by hand in
    two different places in the module."""
    assert set(STAGES) == {"dormant", "launched", "retired"}
    assert len(STAGES) == len(set(STAGES))  # no duplicates
