"""T15.17.3 (block exam-v2-gate, closes DEBT-066): the P3 rule-based checks themselves,
in isolation (no gate/pipeline wiring -- see ``test_eval_gate_exam_v2.py`` for the
``gate.main()`` integration). Every test fails on pre-exam-v2-gate code: this module did not
exist.
"""

from __future__ import annotations

from rag_app.eval.deterministic import check_citation_validity, check_item, check_required_facts

# --- check_citation_validity ----------------------------------------------------------------


def test_every_marker_within_range_is_valid() -> None:
    assert check_citation_validity("Yes [1] and [2].", n_chunks=2) is True


def test_a_marker_above_the_retrieved_range_is_invalid() -> None:
    assert check_citation_validity("Yes [3].", n_chunks=2) is False


def test_a_marker_of_zero_is_invalid() -> None:
    assert check_citation_validity("Yes [0].", n_chunks=2) is False


def test_no_markers_at_all_is_vacuously_valid() -> None:
    assert check_citation_validity("Hello!", n_chunks=0) is True


# --- check_required_facts --------------------------------------------------------------------


def test_all_required_facts_present_returns_empty() -> None:
    assert check_required_facts("A01:2021 is Broken Access Control.", ("A01:2021",)) == []


def test_a_missing_required_fact_is_reported() -> None:
    assert check_required_facts("It ranks first.", ("A01:2021",)) == ["A01:2021"]


def test_no_required_facts_is_always_a_pass() -> None:
    assert check_required_facts("anything at all", ()) == []


# --- check_item: the combined P3 verdict for one answer --------------------------------------


def test_a_bare_citation_only_answer_fails() -> None:
    """A bare "[1]" fails on EVERY call -- nothing here is non-deterministic (T15.17.3's
    own Done-when: 3/3 identical runs)."""
    for _ in range(3):
        failures = check_item("[1]", abstained=False, n_chunks=3)
        assert failures == ["citation-only-or-empty: answer has no real body"]


def test_a_real_cited_answer_passes() -> None:
    assert check_item("Yes [1].", abstained=False, n_chunks=1) == []


def test_an_abstention_is_never_checked() -> None:
    """Even a bare "[1]"-shaped text is not flagged when `abstained=True` -- an abstention
    makes no claim at all."""
    assert check_item("[1]", abstained=True, n_chunks=3) == []


def test_an_invalid_citation_is_reported_alongside_a_valid_body() -> None:
    failures = check_item("Use parameterised queries [5].", abstained=False, n_chunks=1)
    assert failures == ["citation-invalid: a cited [n] is outside the retrieved context"]


def test_a_missing_required_fact_is_reported_by_check_item() -> None:
    failures = check_item(
        "It ranks first [1].",
        abstained=False,
        n_chunks=1,
        required_facts=("A01:2021",),
    )
    assert failures == ["missing-required-fact: ['A01:2021']"]


def test_multiple_failures_are_all_reported_together() -> None:
    failures = check_item("[9]", abstained=False, n_chunks=1, required_facts=("A01:2021",))
    assert "citation-only-or-empty: answer has no real body" in failures
    assert "citation-invalid: a cited [n] is outside the retrieved context" in failures
    assert "missing-required-fact: ['A01:2021']" in failures
    assert len(failures) == 3
