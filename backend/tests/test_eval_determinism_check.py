"""Unit tests for ``rag_app.eval.determinism_check`` (the one-off determinism check).

No DB/LLM: ``retrieve``/``answer_from_chunks`` are monkeypatched on their SOURCE modules
(``rag_app.reranking``/``rag_app.generation``), the same style ``test_eval.py``'s
``test_evaluate_forwards_an_explicit_corpus_version_to_retrieve`` already uses -- both are
imported locally inside ``check_item_determinism`` so monkeypatching the source attribute is
enough. Every test here fails on code that predates this module with an ``ImportError``
(``rag_app.eval.determinism_check`` does not exist yet).

Temperature-0 assumption (this check's own premise -- "run each question a few times; with
temperature 0 the ranking and the answer are expected to be identical"): this pipeline
already pins ``temperature=0.0`` on every call it makes
(``generation.answer_from_chunks``'s "answer" call, ``eval.judge``'s judge calls) --
confirmed by reading those call sites, not re-asserted here against a live model. What THIS
module measures is whether reality (an actual local Ollama run) actually lives up to that
promise -- which is exactly why it is a real, one-off, against-the-real-stack script rather
than a mocked unit test; the tests below only exercise the comparison/aggregation logic with
a fake, fully-controlled ``retrieve``/``answer_from_chunks``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval.dataset import GoldenItem, PreparedReply
from rag_app.eval.determinism_check import (
    check_item_determinism,
    load_unstable_item_ids,
    majority_vote,
    run_determinism_check,
)
from rag_app.generation import Answer, Citation
from rag_app.retrieval import RetrievedChunk


def _item(item_id: str = "item-1", prepared_reply: PreparedReply | None = None) -> GoldenItem:
    return GoldenItem(
        id=item_id,
        question="How do I prevent SQL injection?",
        ground_truth="Use parameterized queries.",
        expected_doc="doc1",
        version=None,
        answerable=True,
        prepared_reply=prepared_reply,
    )


def _chunk(uid: str, score: float = 1.0) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=uid, heading="h", text="t", version="current", effective_date=None, score=score
    )


class _FakeChat:
    def chat(self, *_a: object, **_kw: object) -> str:
        raise AssertionError("not used -- answer_from_chunks is monkeypatched directly")


def _patch_stable(monkeypatch: pytest.MonkeyPatch, chunks: list, answer_text: str) -> None:
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr(
        "rag_app.reranking.retrieve",
        lambda *_a, **_kw: list(chunks),
    )
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=answer_text, abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)


def test_check_item_determinism_stable_when_every_run_agrees(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_stable(monkeypatch, [_chunk("a::0"), _chunk("b::0")], "Use parameterized queries [1].")
    result = check_item_determinism(None, _item(), _FakeChat())
    assert result.status == "stable"
    assert result.ranking_stable is True
    assert result.text_stable is True


def test_check_item_determinism_differs_on_a_near_miss_single_position_swap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two of three runs agree; the third's ranking differs by exactly one chunk's position
    -- must still be flagged "differs", never rounded to "stable" by a fuzzy comparison."""
    rankings = [
        [_chunk("a::0"), _chunk("b::0")],
        [_chunk("a::0"), _chunk("b::0")],
        [_chunk("b::0"), _chunk("a::0")],  # the near-miss: same two chunks, swapped order
    ]
    calls = iter(rankings)
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: next(calls))
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text="same answer [1].", abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)
    result = check_item_determinism(None, _item(), _FakeChat())
    assert result.status == "differs"
    assert result.ranking_stable is False
    assert result.text_stable is True


def test_check_item_determinism_differs_when_the_answer_text_itself_differs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chunks = [_chunk("a::0")]
    answers = iter(["answer one [1].", "answer one [1].", "answer TWO [1]."])
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: list(chunks))
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=next(answers), abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)
    result = check_item_determinism(None, _item(), _FakeChat())
    assert result.status == "differs"
    assert result.ranking_stable is True
    assert result.text_stable is False


def test_check_item_determinism_reports_citation_set_stable_despite_bracket_order_difference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Same two cited chunks, bracket order differs ("[1][2]" vs "[2][1]") -- the raw
    ``text_stable`` signal is "differs" (exact text match, the honest raw signal), but
    ``citation_set_stable`` reports the SAME cited-chunk set alongside it, so this is not
    silently hidden nor silently overstated as full instability."""
    chunk_a, chunk_b = _chunk("a::0"), _chunk("b::0")
    chunks = [chunk_a, chunk_b]
    cite_a = Citation(1, "a::0", "h", "current", None)
    cite_b = Citation(2, "b::0", "h", "current", None)
    texts_and_citations = iter(
        [
            ("Yes [1][2].", [cite_a, cite_b]),
            ("Yes [1][2].", [cite_a, cite_b]),
            ("Yes [2][1].", [cite_b, cite_a]),
        ]
    )

    def fake_answer(*_a: object, **_kw: object) -> Answer:
        text, citations = next(texts_and_citations)
        return Answer(text=text, citations=citations, abstained=False, grounded=True)

    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: list(chunks))
    monkeypatch.setattr("rag_app.generation.answer_from_chunks", fake_answer)
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)

    result = check_item_determinism(None, _item(), _FakeChat())
    assert result.status == "differs"  # the raw text really did differ
    assert result.text_stable is False
    assert result.citation_set_stable is True  # but it cited the same two chunks every time


def test_check_item_determinism_skips_a_scripted_prepared_reply_item(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A `prepared_reply` item (a scripted, canned model reply) has no real model call to
    repeat -- the reply is byte-identical by construction, so it is skipped rather than
    mis-flagged either way."""
    monkeypatch.setattr(
        "rag_app.reranking.retrieve",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not retrieve")),
    )
    item = _item(prepared_reply=PreparedReply(answer="canned"))
    result = check_item_determinism(None, item, _FakeChat())
    assert result.status == "skipped_scripted"
    assert result.ranking_stable is None


def test_check_item_determinism_reports_error_without_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A transient failure (model/stack unreachable mid-check) on one of the RUNS runs must
    never propagate and crash the whole determinism check -- this item alone is reported as
    `"error"`."""

    def boom(*_a: object, **_kw: object) -> list[RetrievedChunk]:
        raise RuntimeError("ollama unreachable")

    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", boom)
    result = check_item_determinism(None, _item(), _FakeChat())
    assert result.status == "error"
    assert result.detail is not None and "ollama unreachable" in result.detail


def test_run_determinism_check_sets_the_gating_flag_when_an_item_differs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gating rule, applied: `repeats_should_join_exams` is exactly `bool(differs)`."""
    answers = iter(["a.", "a.", "b."])
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_chunk("x::0")])
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=next(answers), abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)
    report = run_determinism_check(None, [_item("flaky-item")], _FakeChat())
    assert report["differs"] == ["flaky-item"]
    assert report["stable"] == []
    assert report["repeats_should_join_exams"] is True


def test_run_determinism_check_gating_flag_is_false_when_every_item_is_stable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_stable(monkeypatch, [_chunk("a::0")], "stable answer [1].")
    report = run_determinism_check(None, [_item("stable-item")], _FakeChat())
    assert report["stable"] == ["stable-item"]
    assert report["differs"] == []
    assert report["repeats_should_join_exams"] is False


def test_run_determinism_check_one_erroring_item_never_blocks_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = {"n": 0}

    def flaky_retrieve(*_a: object, **_kw: object) -> list[RetrievedChunk]:
        calls["n"] += 1
        if calls["n"] <= 1:
            raise RuntimeError("down")
        return [_chunk("a::0")]

    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", flaky_retrieve)
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text="stable [1].", abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)
    report = run_determinism_check(
        None, [_item("errors-first"), _item("stable-second")], _FakeChat()
    )
    assert report["errored"] == ["errors-first"]
    assert "stable-second" in report["stable"] or "stable-second" in report["differs"]


def test_judge_verdict_stable_supports_wording_only_when_judge_agrees_despite_differing_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Text differs across runs, but the judge (which "ignores wording") gives the SAME
    correctness verdict every time -- the measurable criterion that supports "wording-only",
    persisted as `judge_verdict_stable=True` plus a sample pair of the two distinct texts."""
    answers = iter(
        [
            "Use parameterized queries [1].",
            "Use prepared statements [1].",
            "Use parameterized queries [1].",
        ]
    )
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_chunk("a::0")])
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=next(answers), abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)

    result = check_item_determinism(None, _item(), _FakeChat())

    assert result.status == "differs"
    assert result.judge_verdict_stable is True
    assert result.sample_answers is not None
    assert set(result.sample_answers) == {
        "Use parameterized queries [1].",
        "Use prepared statements [1].",
    }


def test_judge_verdict_stable_disproves_wording_only_when_the_judge_disagrees(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Text differs AND the judge's own verdict differs across runs -- `judge_verdict_stable`
    is `False`, disproving "wording-only" with the same measurable criterion."""
    answers = iter(["answer one [1].", "answer two [1].", "answer three [1]."])
    verdicts = iter([True, False, True])
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_chunk("a::0")])
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=next(answers), abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: next(verdicts))

    result = check_item_determinism(None, _item(), _FakeChat())

    assert result.status == "differs"
    assert result.judge_verdict_stable is False


def test_judge_verdict_stable_is_none_when_every_run_abstained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No judge call ever happens if every run abstained (nothing to grade) -- reported as
    `None` ("unverified"), never folded into either "wording-only" or "substantive"."""
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_chunk("a::0")])
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text="I don't know.", abstained=True, grounded=True),
    )
    monkeypatch.setattr(
        "rag_app.eval.judge.judge_correctness",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("judge must not be called")),
    )

    result = check_item_determinism(None, _item(), _FakeChat())

    assert result.judge_verdict_stable is None


def test_run_determinism_check_sorts_differing_items_into_wording_only_and_substantive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two differing items in the same run: one the judge rates identically (wording-only),
    the other where the judge itself disagrees (substantive) -- the report's own aggregate
    lists sort them correctly, never folding one into the other."""
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_chunk("a::0")])

    wording_texts = iter(["a-text-1", "a-text-2", "a-text-1"])
    substantive_texts = iter(["b-text-1", "b-text-2", "b-text-3"])
    wording_verdicts = iter([True, True, True])
    substantive_verdicts = iter([True, False, True])

    def fake_answer(_chat: object, question: str, *_a: object, **_kw: object) -> Answer:
        texts = wording_texts if question == "wording-only question" else substantive_texts
        return Answer(text=next(texts), abstained=False, grounded=True)

    def fake_judge(_chat: object, question: str, *_a: object, **_kw: object) -> bool:
        verdicts = wording_verdicts if question == "wording-only question" else substantive_verdicts
        return next(verdicts)

    monkeypatch.setattr("rag_app.generation.answer_from_chunks", fake_answer)
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", fake_judge)

    wording_item = _item("wording-only-item")
    wording_item = GoldenItem(**{**wording_item.__dict__, "question": "wording-only question"})
    substantive_item = _item("substantive-item")
    substantive_item = GoldenItem(
        **{**substantive_item.__dict__, "question": "substantive question"}
    )

    report = run_determinism_check(None, [wording_item, substantive_item], _FakeChat())

    assert report["wording_only_items"] == ["wording-only-item"]
    assert report["substantive_items"] == ["substantive-item"]


def test_majority_vote_true_when_more_than_half_agree() -> None:
    assert majority_vote([True, True, False]) is True


def test_majority_vote_false_when_more_than_half_disagree() -> None:
    assert majority_vote([False, False, True]) is False


def test_majority_vote_a_tie_resolves_to_false() -> None:
    """Conservative tie-break: an even split can never be called "correct"."""
    assert majority_vote([True, False]) is False
    assert majority_vote([True, True, False, False]) is False


def test_majority_vote_single_verdict_degenerates_to_that_verdict() -> None:
    assert majority_vote([True]) is True
    assert majority_vote([False]) is False


def test_majority_vote_rejects_an_empty_list() -> None:
    with pytest.raises(ValueError):
        majority_vote([])


def test_load_unstable_item_ids_reads_the_differs_list(tmp_path: Path) -> None:
    report = tmp_path / "determinism_check.json"
    report.write_text(json.dumps({"differs": ["a", "b"]}), encoding="utf-8")
    assert load_unstable_item_ids(report) == frozenset({"a", "b"})


def test_load_unstable_item_ids_missing_report_returns_empty_set(tmp_path: Path) -> None:
    """Fail-safe: a real exam run must never crash over a missing diagnostic artefact --
    it just repeats nothing."""
    assert load_unstable_item_ids(tmp_path / "does-not-exist.json") == frozenset()


def test_load_unstable_item_ids_corrupt_report_returns_empty_set(tmp_path: Path) -> None:
    report = tmp_path / "determinism_check.json"
    report.write_text("not json", encoding="utf-8")
    assert load_unstable_item_ids(report) == frozenset()
