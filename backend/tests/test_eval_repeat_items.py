"""Unit tests for the repeat+majority-vote scoring `rag_app.eval.runner.evaluate` applies to
items `rag_app.eval.determinism_check` found unstable (DEC-206 follow-up).

No DB/LLM: `retrieve`/`answer_from_chunks`/`judge_correctness` are monkeypatched on their
SOURCE modules, the same style `test_eval.py` already uses. Every test here fails on code
that predates this change (`evaluate` never repeated anything, so a flaky single judge
verdict always decided the item's `correct` field).
"""

from __future__ import annotations

import pytest

from rag_app.eval.dataset import GoldenItem
from rag_app.eval.runner import evaluate
from rag_app.generation import Answer
from rag_app.retrieval import RetrievedChunk


def _item(item_id: str = "sqli-prevent") -> GoldenItem:
    return GoldenItem(
        id=item_id,
        question="How do I prevent SQL injection?",
        ground_truth="Use parameterized queries.",
        expected_doc="doc1",
        version=None,
        answerable=True,
    )


def _chunks() -> list[RetrievedChunk]:
    return [
        RetrievedChunk(
            chunk_uid="doc1::0",
            heading="h",
            text="t",
            version="current",
            effective_date=None,
            score=1.0,
        )
    ]


class _FakeChat:
    def chat(self, *_a: object, **_kw: object) -> str:
        raise AssertionError("not used -- answer_from_chunks/judge_correctness are monkeypatched")


def _patch_common(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: _chunks())


def test_an_item_the_determinism_check_flagged_is_repeated_and_majority_voted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """First run's judge verdict is False; the next two repeats are both True -> majority (2/3)
    flips the final `correct` to True. Fails on pre-change code, which never repeats and would
    keep `correct=False` from the single run."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        "rag_app.eval.determinism_check.load_unstable_item_ids", lambda: frozenset({"sqli-prevent"})
    )
    answers = iter(["A", "B", "C"])
    verdicts = iter([False, True, True])
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text=next(answers), abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: next(verdicts))

    results = evaluate(None, [_item()], chat=_FakeChat())  # type: ignore[arg-type]

    assert results[0].correct is True


def test_an_item_not_flagged_runs_only_once_even_if_the_judge_verdict_would_differ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An item outside the unstable set must never be repeated -- exactly one
    `answer_from_chunks`/`judge_correctness` call, same as before this change."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        "rag_app.eval.determinism_check.load_unstable_item_ids", lambda: frozenset()
    )
    call_count = {"answer": 0, "judge": 0}

    def fake_answer(*_a: object, **_kw: object) -> Answer:
        call_count["answer"] += 1
        return Answer(text="X", abstained=False, grounded=True)

    def fake_judge(*_a: object, **_kw: object) -> bool:
        call_count["judge"] += 1
        return False

    monkeypatch.setattr("rag_app.generation.answer_from_chunks", fake_answer)
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", fake_judge)

    results = evaluate(None, [_item()], chat=_FakeChat())  # type: ignore[arg-type]

    assert call_count == {"answer": 1, "judge": 1}
    assert results[0].correct is False


def test_a_missing_determinism_report_means_no_item_is_ever_repeated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`load_unstable_item_ids` itself returns an empty set when the committed report is
    missing/unreadable (tested directly in test_eval_determinism_check.py); wired through
    `evaluate` here: a flagged-looking item id still runs only once when the real loader (not
    monkeypatched) finds no report at the real path -- exercised by monkeypatching the loader
    to return `frozenset()` exactly like a missing-report result would."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        "rag_app.eval.determinism_check.load_unstable_item_ids", lambda: frozenset()
    )
    call_count = {"judge": 0}

    def fake_judge(*_a: object, **_kw: object) -> bool:
        call_count["judge"] += 1
        return True

    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text="X", abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", fake_judge)

    evaluate(None, [_item("some-item-not-in-any-report")], chat=_FakeChat())  # type: ignore[arg-type]

    assert call_count["judge"] == 1


def test_a_flagged_item_that_is_not_answerable_or_already_abstained_is_never_repeated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The repeat-and-vote step only ever runs for an item that reached the judge on its first
    run (answerable, not abstained) -- an abstained first run keeps `correct=False` untouched,
    with no extra `answer_from_chunks`/`judge_correctness` calls."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        "rag_app.eval.determinism_check.load_unstable_item_ids", lambda: frozenset({"sqli-prevent"})
    )
    call_count = {"answer": 0}

    def fake_answer(*_a: object, **_kw: object) -> Answer:
        call_count["answer"] += 1
        return Answer(text="X", abstained=True, grounded=True)

    monkeypatch.setattr("rag_app.generation.answer_from_chunks", fake_answer)
    monkeypatch.setattr(
        "rag_app.eval.judge.judge_correctness",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("judge must not be called")),
    )

    results = evaluate(None, [_item()], chat=_FakeChat())  # type: ignore[arg-type]

    assert results[0].correct is False
    assert call_count["answer"] == 1  # only the first run -- no repeats on an abstention


def test_repeats_never_change_a_verdict_that_already_has_a_majority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All three runs agree (True) -- majority vote reproduces the same, already-unanimous
    verdict (a sanity check that repeating does not itself introduce instability)."""
    _patch_common(monkeypatch)
    monkeypatch.setattr(
        "rag_app.eval.determinism_check.load_unstable_item_ids", lambda: frozenset({"sqli-prevent"})
    )
    monkeypatch.setattr(
        "rag_app.generation.answer_from_chunks",
        lambda *_a, **_kw: Answer(text="same", abstained=False, grounded=True),
    )
    monkeypatch.setattr("rag_app.eval.judge.judge_correctness", lambda *_a, **_kw: True)

    results = evaluate(None, [_item()], chat=_FakeChat())  # type: ignore[arg-type]

    assert results[0].correct is True
