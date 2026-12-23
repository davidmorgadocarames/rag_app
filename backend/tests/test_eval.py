"""Unit tests for eval metrics and judge parsing (no DB/LLM)."""

from __future__ import annotations

import pytest

from rag_app.eval.judge import parse_verdict
from rag_app.eval.metrics import ItemResult, cohen_kappa, compute_metrics


def _answerable(expected: str, retrieved: list[str], *, correct: bool) -> ItemResult:
    return ItemResult(
        id="a",
        answerable=True,
        retrieved_docs=retrieved,
        expected_doc=expected,
        abstained=False,
        grounded=True,
        correct=correct,
    )


def _negative(abstained: bool) -> ItemResult:
    return ItemResult(
        id="n",
        answerable=False,
        retrieved_docs=[],
        expected_doc=None,
        abstained=abstained,
        grounded=False,
        correct=None,
    )


def test_compute_metrics_all_good() -> None:
    results = [
        _answerable("doc1", ["doc1", "doc2"], correct=True),
        _answerable("doc3", ["doc3"], correct=True),
        _negative(abstained=True),
    ]
    m = compute_metrics(results)
    assert m.retrieval_recall == 1.0
    assert m.correctness == 1.0
    assert m.citation_validity == 1.0
    assert m.faithfulness == 1.0
    assert m.correct_abstention == 1.0
    assert m.n_answerable == 2 and m.n_negative == 1


def test_compute_metrics_citation_validity_penalizes_an_invalid_citation() -> None:
    """M4 fix: fails on pre-fix code, where the gated metric was computed from `grounded`
    (always True for a non-abstained answer BY CONSTRUCTION -- the pipeline abstains
    otherwise, see `ItemResult.grounded`'s own comment) and so could never drop below 1.0
    no matter what `citations_valid` said. `faithfulness` (built from `grounded`, report-only)
    stays blind to the invalid citation on purpose -- that is exactly why it is never a gate
    floor."""
    results = [
        ItemResult(
            id="a",
            answerable=True,
            retrieved_docs=["doc1"],
            expected_doc="doc1",
            abstained=False,
            grounded=True,  # the pipeline's own (tautological) judge verdict -- unaffected
            correct=True,
            citations_valid=False,  # a hallucinated out-of-range [n] marker in the text
        ),
        _answerable("doc2", ["doc2"], correct=True),
    ]
    m = compute_metrics(results)
    assert m.citation_validity == 0.5
    assert m.faithfulness == 1.0


def test_compute_metrics_penalizes_misses() -> None:
    results = [
        _answerable("doc1", ["doc9"], correct=False),  # retrieval miss + wrong
        _answerable("doc2", ["doc2"], correct=True),
        _negative(abstained=False),  # failed to abstain
    ]
    m = compute_metrics(results)
    assert m.retrieval_recall == 0.5
    assert m.correctness == 0.5
    assert m.correct_abstention == 0.0


def test_abstaining_on_answerable_counts_as_incorrect() -> None:
    item = ItemResult(
        id="a",
        answerable=True,
        retrieved_docs=["doc1"],
        expected_doc="doc1",
        abstained=True,
        grounded=False,
        correct=False,
    )
    m = compute_metrics([item])
    assert m.correctness == 0.0
    # No answered items -> both ratios default to 1.0 (no penalty)
    assert m.citation_validity == 1.0
    assert m.faithfulness == 1.0


def test_parse_verdict() -> None:
    assert parse_verdict("CORRECT") is True
    assert parse_verdict("INCORRECT") is False
    assert parse_verdict("The answer is correct.") is True
    assert parse_verdict("unclear") is False


def test_parse_verdict_fails_closed_on_not_correct() -> None:
    """M2/L3 fix: "NOT CORRECT" (space) used to parse as CORRECT -- only the literal
    "INCORRECT" counted as negative and "CORRECT" was then matched as a plain substring of
    "NOT CORRECT" too."""
    assert parse_verdict("NOT CORRECT") is False
    assert parse_verdict("The answer is not correct.") is False


@pytest.mark.parametrize(
    "raw",
    [
        "NOT ENTIRELY CORRECT",
        "PARTIALLY CORRECT",
        "partially correct",  # lowercase
        "NOT\nCORRECT",  # negation split across a line break
        "NOT  CORRECT",  # double space
    ],
)
def test_parse_verdict_fails_closed_on_qualified_variants(raw: str) -> None:
    """Follow-up fail-closed pass: the single ``NOT[ _-]?CORRECT`` check above still missed
    a negation split by a qualifier word or a line break, and a bare qualifier
    ("PARTIALLY") with no "NOT" at all -- each still parsed CORRECT because "CORRECT" was
    matched as a plain substring with no reasonable word-distance limit."""
    assert parse_verdict(raw) is False


@pytest.mark.parametrize(
    "raw",
    [
        "**NOT** CORRECT",  # markdown emphasis broke the gap right after "NOT"
        "CORRECT: NO",  # a bare "no" answer with no "?" at all
    ],
)
def test_parse_verdict_fails_closed_on_da_bpa_1_reopened_variants(raw: str) -> None:
    """DA-bpa-1 reopened (fix round 2): markdown emphasis around the negator, and a trailing
    ``KEYWORD: NO`` with no "?", both used to parse as CORRECT."""
    assert parse_verdict(raw) is False


def test_cohen_kappa() -> None:
    assert cohen_kappa([True, False, True, False], [True, False, True, False]) == 1.0
    # chance-level agreement -> ~0
    assert abs(cohen_kappa([True, True, False, False], [True, False, True, False])) < 1e-9
    # empty and single-class-perfect both collapse to 1.0
    assert cohen_kappa([], []) == 1.0
    assert cohen_kappa([True, True], [True, True]) == 1.0


def test_eval_gate_skips_or_fails_when_the_stack_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.eval import gate

    monkeypatch.setattr(gate, "_stack_available", lambda: False)
    assert gate.main([]) == 0  # by hand: SKIP
    assert gate.main(["--require-stack"]) == 1  # gate --full: FAIL


# --- T-corpus-eval-process (DEC-151 Q4): expected_docs (several valid supporting docs) ----


def test_recall_hit_falls_back_to_expected_doc_when_expected_docs_is_empty() -> None:
    """Fails on pre-corpus-eval-process code (no `expected_docs` field at all): every
    pre-existing item (empty `expected_docs`) must keep being scored by `expected_doc`
    alone, unchanged."""
    result = _answerable("doc1", ["doc1"], correct=True)
    assert result.expected_docs == ()
    m = compute_metrics([result])
    assert m.retrieval_recall == 1.0


def test_recall_hit_counts_any_of_several_expected_docs() -> None:
    """`sqli-prevent`'s own motivating case (DEC-151): with 172 documents a question can
    have several valid supporting documents -- retrieving EITHER one is a hit."""
    hit_on_second = ItemResult(
        id="sqli-prevent",
        answerable=True,
        retrieved_docs=["cs-query-parameterization"],
        expected_doc="cs-sql-injection-prevention",
        abstained=False,
        grounded=True,
        correct=True,
        expected_docs=("cs-sql-injection-prevention", "cs-query-parameterization"),
    )
    m = compute_metrics([hit_on_second])
    assert m.retrieval_recall == 1.0


def test_recall_miss_when_none_of_several_expected_docs_was_retrieved() -> None:
    miss = ItemResult(
        id="sqli-prevent",
        answerable=True,
        retrieved_docs=["cs-laravel", "cs-graphql"],
        expected_doc="cs-sql-injection-prevention",
        abstained=False,
        grounded=True,
        correct=True,
        expected_docs=("cs-sql-injection-prevention", "cs-query-parameterization"),
    )
    m = compute_metrics([miss])
    assert m.retrieval_recall == 0.0


def test_evaluate_forwards_an_explicit_corpus_version_to_retrieve(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-corpus-eval-process code: `rag_app.eval.runner.evaluate` never passed a
    `corpus_version` to `retrieve()` at all -- the shadow exam could not search an explicit,
    INACTIVE corpus version without activating it first."""
    from rag_app.eval.dataset import GoldenItem
    from rag_app.eval.runner import evaluate
    from rag_app.generation import Answer
    from rag_app.retrieval import RetrievedChunk

    seen_corpus_versions: list[int | None] = []

    def fake_retrieve(
        _session: object,
        _query: str,
        *,
        reranker: object,
        top_n: int | None = None,
        version: str | None = None,
        corpus_version: int | None = None,
    ) -> list[RetrievedChunk]:
        seen_corpus_versions.append(corpus_version)
        return [
            RetrievedChunk(
                chunk_uid="cs-sql-injection-prevention::0",
                heading="",
                text="Use parameterized queries.",
                version="current",
                effective_date=None,
                score=1.0,
            )
        ]

    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", fake_retrieve)
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(
            text="Use parameterized queries [1].", abstained=False, grounded=True
        ),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)

    item = GoldenItem(
        id="sqli-prevent",
        question="How do I prevent SQL injection?",
        ground_truth="Use parameterized queries.",
        expected_doc="cs-sql-injection-prevention",
        version="current",
        answerable=True,
    )

    class _FakeChat:
        def chat(self, *_a: object, **_kw: object) -> str:
            raise AssertionError("not used by this test")

    evaluate(None, [item], chat=_FakeChat(), corpus_version=2)  # type: ignore[arg-type]

    assert seen_corpus_versions == [2]


def test_evaluate_flags_a_hallucinated_citation_as_not_citations_valid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M4 fix: `rag_app.eval.runner.evaluate` must now compute `citations_valid` from the
    REAL chunk count, independent of the answer's own (pipeline-reported) `grounded` flag --
    here True even though the answer cites a chunk number that does not exist."""
    from rag_app.eval.dataset import GoldenItem
    from rag_app.eval.runner import evaluate
    from rag_app.generation import Answer
    from rag_app.retrieval import RetrievedChunk

    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr(
        "rag_app.reranking.retrieve",
        lambda *_a, **_kw: [
            RetrievedChunk(
                chunk_uid="cs-sql-injection-prevention::0",
                heading="",
                text="Use parameterized queries.",
                version="current",
                effective_date=None,
                score=1.0,
            )
        ],
    )
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(
            # Only ONE chunk was retrieved -- "[2]" does not exist.
            text="Use parameterized queries [1] [2].",
            abstained=False,
            grounded=True,
        ),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)

    item = GoldenItem(
        id="sqli-prevent",
        question="How do I prevent SQL injection?",
        ground_truth="Use parameterized queries.",
        expected_doc="cs-sql-injection-prevention",
        version="current",
        answerable=True,
    )

    class _FakeChat:
        def chat(self, *_a: object, **_kw: object) -> str:
            raise AssertionError("not used by this test")

    results = evaluate(None, [item], chat=_FakeChat())  # type: ignore[arg-type]

    assert results[0].grounded is True
    assert results[0].citations_valid is False
    assert compute_metrics(results).citation_validity == 0.0
