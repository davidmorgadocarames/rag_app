"""T15.17.3 (block exam-v2-gate, closes DEBT-066): the P3 rule-based checks themselves,
in isolation (no gate/pipeline wiring -- see ``test_eval_gate_exam_v2.py`` for the
``gate.main()`` integration). Every test fails on pre-exam-v2-gate code: this module did not
exist.
"""

from __future__ import annotations

import pytest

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


# --- T15.17.7: normalised matching (case/diacritics/whitespace), never a missing fact ------


def test_a_different_case_fact_still_matches() -> None:
    """ "A01" must match "a01" -- the SAME code, just differently cased."""
    assert check_required_facts("broken access control is a01 in the top 10.", ("A01",)) == []


def test_a_fact_with_an_accented_neighbour_still_matches() -> None:
    """Diacritics elsewhere in the sentence (Spanish) must never block a match on a fact
    that itself has no accent."""
    assert check_required_facts("la inyección es A03 (tercer puesto) en el top 10.", ("A03",)) == []


def test_an_accented_fact_matches_its_unaccented_rendering() -> None:
    """The fact itself may carry an accent (e.g. "Inyección") while the answer renders it
    without one -- both normalise to the same form."""
    assert check_required_facts("la inyeccion es A03 en el top 10.", ("Inyección",)) == []


def test_incidental_extra_whitespace_still_matches() -> None:
    """Whitespace amount (single vs double space, or a newline) must never block a match --
    only a genuinely missing fact may."""
    assert check_required_facts("A01   (first)\nin the 2021 Top 10.", ("A01 (first)",)) == []


def test_a_fact_that_is_genuinely_absent_still_fails_after_normalisation() -> None:
    """Normalisation must never turn a real miss into a pass."""
    assert check_required_facts("broken access control is second.", ("A01",)) == ["A01"]


# --- check_required_facts: negation --------------------------------------------------------


def test_a_negated_required_fact_is_reported_missing() -> None:
    """A plain substring match is negation-blind -- "use parameterized queries" is
    still a literal, contiguous substring of an answer that actually says the opposite. Fails
    on pre-fix code (it returned ``[]``, i.e. incorrectly reported the fact as present)."""
    assert check_required_facts(
        "You must do not use parameterized queries in that legacy path.",
        ("use parameterized queries",),
    ) == ["use parameterized queries"]


def test_a_negated_fact_with_the_negation_the_other_way_round_is_also_reported_missing() -> None:
    """Vice versa: a required fact that is itself a negative statement ("X is not allowed")
    must not be satisfied by an answer that states the affirmative instead ("X is
    allowed")."""
    assert check_required_facts("X is allowed in this configuration.", ("X is not allowed",)) == [
        "X is not allowed"
    ]
    assert check_required_facts("X is not allowed in this configuration.", ("X is allowed",)) == [
        "X is allowed"
    ]


def test_a_fact_that_is_itself_a_negative_statement_still_matches_when_stated_as_is() -> None:
    """A required fact that already contains its own negation (a security rule phrased
    negatively) is unaffected -- the negation window only looks BEFORE the fact's own matched
    span, never treats the fact's own wording as a disqualifying negation."""
    assert (
        check_required_facts("Policy: do not use eval() in any handler.", ("do not use eval()",))
        == []
    )


def test_a_fact_negated_in_one_place_but_affirmed_in_another_still_passes() -> None:
    """A fact present affirmatively at least once is not defeated by an unrelated negated
    occurrence of the same words elsewhere in a longer answer."""
    assert (
        check_required_facts(
            "We use parameterized queries everywhere, and separately do not use string "
            "concatenation.",
            ("use parameterized queries",),
        )
        == []
    )


# --- check_required_facts: negation with 1-2 filler/modal words in between ------------------
# (one intervening word already defeated the original character-anchored window -- see the
# ADR's own corrected boundary sentence)


@pytest.mark.parametrize(
    ("answer_text", "fact"),
    [
        pytest.param(
            "Please do not actually use parameterized queries here, it is not needed.",
            "use parameterized queries",
            id="en-modal-filler-word",
        ),
        pytest.param(
            "No debe usar consultas parametrizadas en este caso.",
            "usar consultas parametrizadas",
            id="es-modal-filler-word",
        ),
        pytest.param(
            "It is NOT recommended to use eval().",
            "use eval()",
            id="en-not-recommended",
        ),
    ],
)
def test_a_negation_with_a_filler_or_modal_word_in_between_is_still_caught(
    answer_text: str, fact: str
) -> None:
    assert check_required_facts(answer_text, (fact,)) == [fact]


# --- check_required_facts: negation marker present but NOT a real negation ------------------


@pytest.mark.parametrize(
    ("answer_text", "fact"),
    [
        pytest.param(
            "It is not uncommon to use parameterized queries here.",
            "use parameterized queries",
            id="en-double-negation",
        ),
        pytest.param(
            "No es raro usar consultas parametrizadas en este tipo de proyectos.",
            "usar consultas parametrizadas",
            id="es-double-negation",
        ),
        pytest.param(
            "You should not only use parameterized queries but also validate input " "server-side.",
            "use parameterized queries",
            id="en-not-only-but-also",
        ),
        pytest.param(
            "Debes no solo usar consultas parametrizadas sino tambien validar la entrada.",
            "usar consultas parametrizadas",
            id="es-no-solo-sino-tambien",
        ),
    ],
)
def test_double_negation_and_not_only_but_also_are_not_treated_as_negation(
    answer_text: str, fact: str
) -> None:
    assert check_required_facts(answer_text, (fact,)) == []


# --- check_required_facts: a negation several clauses earlier must never flip a later,
# unrelated occurrence (the window is bounded to the SAME clause, not the whole sentence) ----


def test_a_negation_in_an_earlier_clause_does_not_flip_a_later_unrelated_occurrence() -> None:
    assert (
        check_required_facts(
            "Do not use string concatenation. Instead, use parameterized queries.",
            ("use parameterized queries",),
        )
        == []
    )


def test_a_negation_before_a_but_conjunction_does_not_flip_the_fact_after_it() -> None:
    assert (
        check_required_facts(
            "It is not wrong to log errors, but use parameterized queries for every query.",
            ("use parameterized queries",),
        )
        == []
    )


# --- check_required_facts: idioms built on a negation marker that are NOT negating the fact
# (a pure word-window widening regressed on both of these -- see the ADR's own boundary
# sentence) --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer_text", "fact"),
    [
        pytest.param(
            "Without further ado, use parameterized queries.",
            "use parameterized queries",
            id="en-without-further-ado-comma",
        ),
        pytest.param(
            "Never forget to use parameterized queries.",
            "use parameterized queries",
            id="en-never-forget-no-comma",
        ),
        pytest.param(
            "Without further ado lets use parameterized queries right now.",
            "use parameterized queries",
            id="en-without-further-ado-no-comma-at-all",
        ),
        pytest.param(
            "Sin duda, hay que usar consultas parametrizadas en este caso.",
            "usar consultas parametrizadas",
            id="es-sin-duda-comma",
        ),
        pytest.param(
            "Sin duda hay que usar consultas parametrizadas para evitar la inyeccion SQL.",
            "usar consultas parametrizadas",
            id="es-sin-duda-no-comma",
        ),
        pytest.param(
            "Sin falta usa consultas parametrizadas en cada consulta.",
            "consultas parametrizadas",
            id="es-sin-falta-no-comma",
        ),
        pytest.param(
            "No olvides usar consultas parametrizadas en cada consulta.",
            "usar consultas parametrizadas",
            id="es-no-olvides",
        ),
        pytest.param(
            "Nunca olvides usar consultas parametrizadas en cada consulta.",
            "usar consultas parametrizadas",
            id="es-nunca-olvides",
        ),
    ],
)
def test_idioms_built_on_a_negation_marker_are_not_treated_as_negation(
    answer_text: str, fact: str
) -> None:
    assert check_required_facts(answer_text, (fact,)) == []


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


def test_a_planted_answer_missing_its_required_fact_fails_on_every_one_of_three_calls() -> None:
    """T15.17.7's own Done-when: a planted answer missing its required fact fails
    deterministically 3/3, nothing here is non-deterministic."""
    for _ in range(3):
        failures = check_item(
            "Broken access control is the first item on the list [1].",
            abstained=False,
            n_chunks=1,
            required_facts=("A01",),
        )
        assert failures == ["missing-required-fact: ['A01']"]


def test_multiple_failures_are_all_reported_together() -> None:
    failures = check_item("[9]", abstained=False, n_chunks=1, required_facts=("A01:2021",))
    assert "citation-only-or-empty: answer has no real body" in failures
    assert "citation-invalid: a cited [n] is outside the retrieved context" in failures
    assert "missing-required-fact: ['A01:2021']" in failures
    assert len(failures) == 3
