"""Unit tests for ``rag_app.eval.trace`` (the per-exam-item retrieval trace).

No DB/LLM: :func:`build_retrieval_trace` is pure. Every test here fails on code that predates
this trace with an ``ImportError`` (``rag_app.eval.trace`` does not exist yet) or an
``AttributeError``/``TypeError`` (``ItemResult``/``DialogueTurnResult`` have no ``trace``
field, ``eval/gate.py``'s artefact rows have no ``"trace"`` key).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from rag_app.eval import gate
from rag_app.eval.dataset import Dialogue, GoldenItem, Turn
from rag_app.eval.metrics import (
    DialogueTurnResult,
    ItemResult,
    compute_dialogue_metrics,
    compute_metrics,
)
from rag_app.eval.trace import build_retrieval_trace
from rag_app.retrieval import RetrievedChunk


def _chunk(
    uid: str, heading: str = "heading", score: float = 1.0, text: str = "body"
) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=uid,
        heading=heading,
        text=text,
        version="current",
        effective_date=None,
        score=score,
    )


# --- build_retrieval_trace: shape + edge cases ---------------------------------------------


def test_build_retrieval_trace_records_chunks_scores_and_rank_order() -> None:
    chunks = [_chunk("doc-a::0", score=0.9), _chunk("doc-b::0", score=0.4)]
    trace = build_retrieval_trace(
        chunks=chunks,
        cited_chunk_uids=["doc-a::0"],
        answerable=True,
        abstained=False,
        correct=True,
        abstention_no_claims=None,
    )
    assert trace["retrieved"] == [
        {"chunk_uid": "doc-a::0", "heading": "heading", "score": 0.9, "rank": 0},
        {"chunk_uid": "doc-b::0", "heading": "heading", "score": 0.4, "rank": 1},
    ]
    assert trace["cited_chunk_uids"] == ["doc-a::0"]
    assert trace["cited_not_retrieved"] == []
    assert trace["correct"] is True
    assert trace["verdict_source"] == "llm_judge"


def test_build_retrieval_trace_empty_retrieval_is_present_not_omitted() -> None:
    """A zero-chunk retrieval (chitchat/ambiguous/off_topic fast paths, or a genuine miss)
    must produce an empty-but-present trace row, never crash on an empty chunk list and
    never be silently omitted."""
    trace = build_retrieval_trace(
        chunks=[],
        cited_chunk_uids=[],
        answerable=True,
        abstained=True,
        correct=False,
        abstention_no_claims=True,
    )
    assert trace["retrieved"] == []
    assert trace["cited_chunk_uids"] == []
    assert trace["cited_not_retrieved"] == []


def test_build_retrieval_trace_flags_a_citation_outside_the_retrieved_set() -> None:
    """A known historical failure class (generation.py's own comment on citing outside the
    retrieved range): the trace must surface the mismatch explicitly, not silently drop it."""
    chunks = [_chunk("doc-a::0")]
    trace = build_retrieval_trace(
        chunks=chunks,
        cited_chunk_uids=["doc-a::0", "doc-ghost::0"],
        answerable=True,
        abstained=False,
        correct=True,
        abstention_no_claims=None,
    )
    assert trace["cited_not_retrieved"] == ["doc-ghost::0"]


def test_build_retrieval_trace_truncates_a_long_heading_and_never_stores_chunk_text() -> None:
    long_heading = "X" * 500
    chunks = [_chunk("doc-a::0", heading=long_heading, text="Y" * 50_000)]
    trace = build_retrieval_trace(
        chunks=chunks,
        cited_chunk_uids=[],
        answerable=False,
        abstained=False,
        correct=None,
        abstention_no_claims=None,
    )
    stored_heading = trace["retrieved"][0]["heading"]
    assert len(stored_heading) < len(long_heading)
    assert stored_heading.endswith("…")
    # The chunk's own body text must never reach the trace, regardless of size (secret/PII +
    # artefact-size rule) -- not even a truncated copy of it.
    dumped = json.dumps(trace)
    assert "Y" * 100 not in dumped


def test_build_retrieval_trace_verdict_source_not_applicable_when_unanswerable() -> None:
    trace = build_retrieval_trace(
        chunks=[],
        cited_chunk_uids=[],
        answerable=False,
        abstained=False,
        correct=None,
        abstention_no_claims=None,
    )
    assert trace["verdict_source"] == "not_applicable"


def test_build_retrieval_trace_verdict_source_not_applicable_when_answerable_is_none() -> None:
    """A v2 turn's `answerable` is `bool | None` (chitchat/ambiguous/off_topic turns) --
    `None` must be treated the same as `False`, never crash `not answerable`."""
    trace = build_retrieval_trace(
        chunks=[],
        cited_chunk_uids=[],
        answerable=None,
        abstained=False,
        correct=None,
        abstention_no_claims=None,
    )
    assert trace["verdict_source"] == "not_applicable"


def test_build_retrieval_trace_verdict_source_deterministic_when_abstained() -> None:
    """An abstained answerable item never reaches `judge_correctness` at all --
    `rag_app.eval.runner` sets `correct=False` directly -- so this must say so plainly,
    never silently attribute the verdict to the LLM judge (covers every abstention cause,
    including a deterministic rank-claim groundedness short-circuit upstream)."""
    trace = build_retrieval_trace(
        chunks=[_chunk("doc-a::0")],
        cited_chunk_uids=[],
        answerable=True,
        abstained=True,
        correct=False,
        abstention_no_claims=True,
    )
    assert trace["verdict_source"] == "deterministic_abstained"


def test_build_retrieval_trace_verdict_source_llm_judge_when_answered() -> None:
    trace = build_retrieval_trace(
        chunks=[_chunk("doc-a::0")],
        cited_chunk_uids=["doc-a::0"],
        answerable=True,
        abstained=False,
        correct=True,
        abstention_no_claims=None,
    )
    assert trace["verdict_source"] == "llm_judge"


def test_build_retrieval_trace_never_issues_an_llm_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pure function: proved by construction -- no chat/session parameter exists at all, so
    there is nothing to monkeypatch that could fire a call. This test documents the contract
    (a reader checking "did this block add a new LLM call" gets a direct, unambiguous
    answer) rather than re-deriving it from the signature."""
    import inspect

    params = inspect.signature(build_retrieval_trace).parameters
    assert "chat" not in params and "session" not in params


# --- Trace does not change the exam's own scoring -------------------------------------------


def test_trace_does_not_change_scoring_for_v1_items() -> None:
    base = {
        "id": "a",
        "answerable": True,
        "retrieved_docs": ["doc1"],
        "expected_doc": "doc1",
        "abstained": False,
        "grounded": True,
        "correct": True,
    }
    without_trace = ItemResult(**base)
    with_trace = ItemResult(
        **base,
        trace=build_retrieval_trace(
            chunks=[_chunk("doc1::0")],
            cited_chunk_uids=["doc1::0"],
            answerable=True,
            abstained=False,
            correct=True,
            abstention_no_claims=None,
        ),
    )
    assert compute_metrics([without_trace]).as_dict() == compute_metrics([with_trace]).as_dict()


def test_trace_does_not_change_scoring_for_v2_turns() -> None:
    base = {
        "dialogue_id": "d",
        "turn_index": 0,
        "expected_intent": "security",
        "observed_intent": "security",
        "is_noisy": False,
        "retrieved_docs": ["doc1"],
        "expected_doc": "doc1",
        "answerable": True,
        "abstained": False,
        "reply_text": "answer [1]",
        "correct": True,
        "clarified": False,
        "abstention_no_claims": None,
        "latency_s": 0.1,
    }
    without_trace = DialogueTurnResult(**base)
    with_trace = DialogueTurnResult(
        **base,
        trace=build_retrieval_trace(
            chunks=[_chunk("doc1::0")],
            cited_chunk_uids=["doc1::0"],
            answerable=True,
            abstained=False,
            correct=True,
            abstention_no_claims=None,
        ),
    )
    assert (
        compute_dialogue_metrics([without_trace]).as_dict()
        == compute_dialogue_metrics([with_trace]).as_dict()
    )


# --- Round-trip through the per-item artefact writers (eval/gate.py) ------------------------


def test_write_v1_artefacts_includes_the_trace_field(tmp_path: Path) -> None:
    items = [
        GoldenItem(
            id="a",
            question="q",
            ground_truth="gt",
            expected_doc="doc1",
            version=None,
            answerable=True,
        )
    ]
    trace = build_retrieval_trace(
        chunks=[_chunk("doc1::0", score=0.8)],
        cited_chunk_uids=["doc1::0"],
        answerable=True,
        abstained=False,
        correct=True,
        abstention_no_claims=None,
    )
    result = ItemResult(
        id="a",
        answerable=True,
        retrieved_docs=["doc1"],
        expected_doc="doc1",
        abstained=False,
        grounded=True,
        correct=True,
        trace=trace,
    )
    gate._write_v1_artefacts(tmp_path, items, [result], "envhash")
    written = json.loads((tmp_path / "a.json").read_text())
    assert written["trace"]["retrieved"][0]["chunk_uid"] == "doc1::0"
    assert written["trace"]["verdict_source"] == "llm_judge"


def test_write_v2_artefacts_includes_the_trace_field(tmp_path: Path) -> None:
    dialogues = [
        Dialogue(id="d", turns=(Turn(message="hi", expected_intent="security", language="en"),))
    ]
    trace = build_retrieval_trace(
        chunks=[],
        cited_chunk_uids=[],
        answerable=None,
        abstained=False,
        correct=None,
        abstention_no_claims=None,
    )
    result = DialogueTurnResult(
        dialogue_id="d",
        turn_index=0,
        expected_intent="security",
        observed_intent="chitchat",
        is_noisy=False,
        retrieved_docs=[],
        expected_doc=None,
        answerable=None,
        abstained=False,
        reply_text="hi",
        correct=None,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
        trace=trace,
    )
    gate._write_v2_artefacts(tmp_path, dialogues, [result], "envhash")
    written = json.loads((tmp_path / "d_0.json").read_text())
    assert written["trace"]["retrieved"] == []
    assert written["trace"]["verdict_source"] == "not_applicable"


def test_write_v1_artefacts_survives_an_unwritable_target_and_still_writes_the_rest(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An unwritable artefact target (here: a directory already sitting where the file
    should go -- a portable, permission-bit-independent way to force the same ``OSError`` a
    read-only directory would raise) must be logged and swallowed, never crash the whole
    write pass -- a diagnostic-only file (the retrieval trace field made it bigger, so more
    likely to ever hit a disk-full/permission failure) must never take the real exam verdict
    down with it."""

    def _unanswerable_item(item_id: str) -> GoldenItem:
        return GoldenItem(
            id=item_id,
            question="q",
            ground_truth="gt",
            expected_doc=None,
            version=None,
            answerable=False,
        )

    def _unanswerable_result(item_id: str) -> ItemResult:
        return ItemResult(
            id=item_id,
            answerable=False,
            retrieved_docs=[],
            expected_doc=None,
            abstained=False,
            grounded=False,
            correct=None,
        )

    items = [_unanswerable_item("blocked"), _unanswerable_item("ok")]
    # Pre-create the exact path `_write_v1_artefacts` will try to write to, AS A DIRECTORY --
    # `Path.write_text` on it raises `IsADirectoryError` (an `OSError`), deterministically,
    # with no dependency on the test runner's uid/permission bits.
    (tmp_path / "blocked.json").mkdir()
    results = [_unanswerable_result("blocked"), _unanswerable_result("ok")]
    with caplog.at_level(logging.WARNING):
        gate._write_v1_artefacts(tmp_path, items, results, "envhash")
    assert (tmp_path / "ok.json").exists()
    assert json.loads((tmp_path / "ok.json").read_text())["id"] == "ok"
    assert any("blocked.json" in record.message for record in caplog.records)
