"""The groundedness/sufficiency judge validator.

No live Ollama/LLM in these tests -- a fake ``chat.chat()`` plus small, hand-built
``GroundednessLabel`` lists (never the real 40-item ``eval/groundedness_labels.jsonl``, so the
hand-computed kappa numbers stay exact and legible). Every test here fails on pre-this-block
code: ``rag_app.eval.validate_groundedness`` did not exist.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval import validate_groundedness as vg
from rag_app.retrieval import RetrievedChunk


def _chunk(heading: str = "Some Cheat Sheet", text: str = "Some context text.") -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="c1",
        heading=heading,
        text=text,
        version="current",
        effective_date=None,
        score=1.0,
    )


def _label(
    id_: str,
    *,
    label_grounded: bool,
    label_sufficiency: str | None = None,
    question: str = "A plain question with no rank/code claim?",
    answer: str = "A plain answer.",
) -> vg.GroundednessLabel:
    return vg.GroundednessLabel(
        id=id_,
        question=question,
        chunks=(_chunk(),),
        answer=answer,
        label_grounded=label_grounded,
        label_sufficiency=label_sufficiency,
        bucket="test",
        lang="en",
    )


class _FakeChat:
    """Returns the next canned verdict string on every ``chat()`` call, in order."""

    def __init__(self, replies: list[str]) -> None:
        self._replies = list(replies)
        self.calls = 0

    def chat(self, *_a: object, **_kw: object) -> str:
        reply = self._replies[self.calls]
        self.calls += 1
        return reply


# --- multiclass_kappa (hand-computed) ---------------------------------------------------------


def test_multiclass_kappa_is_vacuous_for_n_zero() -> None:
    assert vg.multiclass_kappa([], [], ["sufficient", "partial", "insufficient"]) == 1.0


def test_multiclass_kappa_perfect_agreement_is_one() -> None:
    labels = ["sufficient", "partial", "insufficient"]
    y = ["sufficient", "partial", "insufficient", "sufficient"]
    assert vg.multiclass_kappa(y, y, labels) == 1.0


def test_multiclass_kappa_hand_computed_case() -> None:
    """4 items, true=[suf,suf,partial,insufficient], pred=[suf,partial,partial,insufficient].
    observed = 3/4 = 0.75. p_true: suf=0.5, partial=0.25, insufficient=0.25.
    p_pred: suf=0.25, partial=0.5, insufficient=0.25.
    expected = 0.5*0.25 + 0.25*0.5 + 0.25*0.25 = 0.125 + 0.125 + 0.0625 = 0.3125.
    kappa = (0.75 - 0.3125) / (1 - 0.3125) = 0.4375 / 0.6875 = 0.636363...
    """
    labels = ["sufficient", "partial", "insufficient"]
    y_true = ["sufficient", "sufficient", "partial", "insufficient"]
    y_pred = ["sufficient", "partial", "partial", "insufficient"]
    kappa = vg.multiclass_kappa(y_true, y_pred, labels)
    assert kappa == pytest.approx(0.636363636, rel=1e-6)


# --- run_validation: pass case -----------------------------------------------------------------


def test_run_validation_all_correct_is_a_pass_shape() -> None:
    labels = [
        _label("a", label_grounded=True),
        _label("b", label_grounded=False),
        _label("c", label_grounded=True, label_sufficiency="partial"),
    ]
    chat = _FakeChat(["GROUNDED", "NOT_GROUNDED", "GROUNDED PARTIAL UNCOVERED: a detail."])
    report = vg.run_validation(labels, chat)
    assert report["n"] == 3
    assert report["accuracy"] == 1.0
    assert report["grounded_kappa"] == 1.0
    assert report["n_sufficiency"] == 1
    assert report["sufficiency_kappa"] == 1.0
    assert report["model_name"] == "qwen2.5:7b-instruct-q4_K_M"
    assert len(report["labels_file_sha256"]) == 64
    assert len(report["groundedness_prompt_sha256"]) == 64


def test_run_validation_reports_per_bucket_accuracy_and_confusion() -> None:
    labels = [_label("a", label_grounded=True), _label("b", label_grounded=False)]
    chat = _FakeChat(["GROUNDED", "GROUNDED"])  # second one is wrong (true=False, pred=True)
    report = vg.run_validation(labels, chat)
    assert report["confusion"] == {"tp": 1, "fp": 1, "tn": 0, "fn": 0}
    assert report["per_bucket_accuracy"]["test"] == pytest.approx(0.5)


# --- main(): Ollama down never SKIPs with rc 0 -------------------------------------------------


def test_main_exits_nonzero_and_never_writes_when_ollama_is_down(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    stale_path = tmp_path / "groundedness_validation.json"
    stale_path.write_text('{"stale": true}', encoding="utf-8")
    monkeypatch.setattr(vg, "VALIDATION_PATH", stale_path)
    monkeypatch.setattr(vg, "_ollama_up", lambda: False)

    rc = vg.main([])

    assert rc != 0
    assert "NOT RUN" in capsys.readouterr().out
    assert stale_path.read_text(encoding="utf-8") == '{"stale": true}'


# --- main(): n = 0 fails the guard, never a vacuous pass ----------------------------------------


def test_main_fails_when_there_are_no_labels(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    empty_labels = tmp_path / "groundedness_labels.jsonl"
    empty_labels.write_text("", encoding="utf-8")
    out_path = tmp_path / "groundedness_validation.json"
    monkeypatch.setattr(vg, "VALIDATION_PATH", out_path)
    monkeypatch.setattr(vg, "LABELS_PATH", empty_labels)
    monkeypatch.setattr(vg, "_ollama_up", lambda: True)
    monkeypatch.setattr(vg, "OllamaChat", lambda: _FakeChat([]))

    rc = vg.main([])

    assert rc == 1
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["n"] == 0


# --- main(): kappa below threshold fails, isolated from the n-minimum check --------------------


def test_main_fails_when_kappa_is_below_threshold(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rows = [
        {
            "id": f"x{i}",
            "question": "q",
            "chunks": [{"heading": "h", "text": "t"}],
            "answer": "a",
            "label_grounded": True,
            "label_sufficiency": None,
            "bucket": "test",
            "lang": "en",
        }
        for i in range(5)
    ]
    labels_path = tmp_path / "groundedness_labels.jsonl"
    labels_path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    out_path = tmp_path / "groundedness_validation.json"
    monkeypatch.setattr(vg, "VALIDATION_PATH", out_path)
    monkeypatch.setattr(vg, "LABELS_PATH", labels_path)
    monkeypatch.setattr(vg, "_ollama_up", lambda: True)
    # Every label is grounded=True; the fake judge disagrees on most of them -- forces a low
    # kappa even though accuracy alone (0.4) is not the headline number.
    fake_replies = ["NOT_GROUNDED", "GROUNDED", "NOT_GROUNDED", "GROUNDED", "NOT_GROUNDED"]
    monkeypatch.setattr(vg, "OllamaChat", lambda: _FakeChat(fake_replies))
    monkeypatch.setattr(vg, "_MIN_N", 1)
    monkeypatch.setattr(vg, "_MIN_SUFFICIENCY_N", 0)

    rc = vg.main([])

    assert rc == 1
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["n"] == 5
    assert report["grounded_kappa"] < 0.6


# --- load_labels: the real committed file is schema-valid --------------------------------------


def test_the_real_committed_labels_file_is_schema_valid_and_has_the_decided_size() -> None:
    labels = vg.load_labels()
    assert len(labels) == 40
    ids = [label.id for label in labels]
    assert len(ids) == len(set(ids)), "duplicate id in eval/groundedness_labels.jsonl"
    sufficiency_items = [label for label in labels if label.label_sufficiency is not None]
    assert len(sufficiency_items) == 10
    for label in sufficiency_items:
        assert label.label_sufficiency in ("sufficient", "partial", "insufficient")
    assert {label.lang for label in labels} >= {"en", "es"}
    for label in labels:
        assert label.question
        assert label.answer
        assert label.chunks
        assert isinstance(label.label_grounded, bool)
