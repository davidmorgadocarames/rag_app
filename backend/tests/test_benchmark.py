"""DA-corpus-eval-process-1: `eval/benchmark.py`'s `run_pipeline` built `ItemResult` without
forwarding `GoldenItem.expected_docs` -- a golden item with several valid expected docs (e.g.
`sqli-prevent` post-relabel, DEC-151 Q4) silently lost the ANY-hit recall benefit the real
gate's own `metrics._recall_hit` already gives it, and this standalone benchmark would
under-report its recall for that item."""

from __future__ import annotations

import pytest

from rag_app.eval.dataset import GoldenItem
from rag_app.generation import Answer
from rag_app.retrieval import RetrievedChunk


def test_run_pipeline_forwards_expected_docs_to_item_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-fix code: `ItemResult.expected_docs` stayed the dataclass default `()`
    even though the golden item named 2 valid docs, so `_recall_hit` fell back to the single
    (here empty) `expected_doc` and wrongly reported a miss despite the real hit."""
    from rag_app.eval import benchmark

    def fake_retrieve(
        _session: object,
        _query: str,
        *,
        reranker: object,
        top_n: int | None = None,
        version: str | None = None,
    ) -> list[RetrievedChunk]:
        return [
            RetrievedChunk(
                chunk_uid="cs-query-parameterization::0",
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
    monkeypatch.setattr(benchmark, "judge_correctness", lambda *_a, **_kw: True)

    item = GoldenItem(
        id="sqli-prevent",
        question="How do I prevent SQL injection?",
        ground_truth="Use parameterized queries.",
        expected_doc="cs-sql-injection-prevention",
        expected_docs=("cs-sql-injection-prevention", "cs-query-parameterization"),
        version="current",
        answerable=True,
    )

    report = benchmark.run_pipeline(
        object(),
        [item],
        "simple",
        chat=object(),
        top_n=4,  # type: ignore[arg-type]
    )

    # The only retrieved doc is the item's SECOND expected_docs entry, not its single
    # expected_doc -- a real hit only if expected_docs was actually forwarded to ItemResult.
    assert report.metrics.retrieval_recall == 1.0
