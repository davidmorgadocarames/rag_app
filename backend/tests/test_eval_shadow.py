"""Unit tests for the shadow exam (T-corpus-eval-process, DEC-151, `corpus-change` skill
step 3). No live database/Ollama: `evaluate`/`evaluate_dialogues` are monkeypatched so these
tests exercise only the diff/classification/caching logic, never a real pipeline run. Every
test here fails on pre-corpus-eval-process code: this module did not exist.

The exit-code/provenance tests below (EG-M4) fail on pre-corpus-shadow-gate code: `main()`
always returned 0 and the cache was trusted with no provenance check at all.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval import shadow
from rag_app.eval.gate import golden_set_sha256
from rag_app.eval.metrics import DialogueTurnResult, ItemResult

# --- _item_passed / _turn_passed (pure, per-item pass/fail verdict) -----------------------


def test_item_passed_requires_correct_grounded_and_a_recall_hit() -> None:
    passing = ItemResult(
        id="a",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
    )
    assert shadow._item_passed(passing) is True

    wrong_doc = ItemResult(
        id="a",
        answerable=True,
        retrieved_docs=["docB"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
    )
    assert shadow._item_passed(wrong_doc) is False


def test_item_passed_for_a_negative_is_whether_it_abstained() -> None:
    abstained = ItemResult(
        id="neg",
        answerable=False,
        retrieved_docs=[],
        expected_doc=None,
        abstained=True,
        grounded=False,
        correct=None,
    )
    assert shadow._item_passed(abstained) is True
    answered = ItemResult(
        id="neg",
        answerable=False,
        retrieved_docs=["docX"],
        expected_doc=None,
        abstained=False,
        grounded=True,
        correct=None,
    )
    assert shadow._item_passed(answered) is False


def _turn(**overrides: object) -> DialogueTurnResult:
    base: dict[str, object] = {
        "dialogue_id": "d",
        "turn_index": 0,
        "expected_intent": "security",
        "observed_intent": "security",
        "is_noisy": False,
        "retrieved_docs": ["docA"],
        "expected_doc": "docA",
        "answerable": True,
        "abstained": False,
        "reply_text": "answer",
        "correct": True,
        "clarified": False,
        "abstention_no_claims": None,
        "latency_s": 0.1,
    }
    base.update(overrides)
    return DialogueTurnResult(**base)  # type: ignore[arg-type]


def test_turn_passed_abstention_reason_tracked_separately_from_pass_fail() -> None:
    assert shadow._turn_passed(_turn()) is True
    assert shadow._turn_passed(_turn(answerable=False, abstained=True, correct=None)) is True
    assert shadow._turn_passed(_turn(answerable=False, abstained=False, correct=None)) is False


# --- _classify ------------------------------------------------------------------------------


def test_classify_pass_to_fail_and_fail_to_pass() -> None:
    assert shadow._classify(True, False, _turn(), _turn()) == "pass_to_fail"
    assert shadow._classify(False, True, _turn(), _turn()) == "fail_to_pass"


def test_classify_abstention_reason_changed() -> None:
    active = _turn(
        answerable=False, abstained=True, correct=None, abstention_reason="below_threshold"
    )
    candidate = _turn(
        answerable=False, abstained=True, correct=None, abstention_reason="contradictory_evidence"
    )
    assert shadow._classify(True, True, active, candidate) == "abstention_reason_changed"


def test_classify_unchanged_when_nothing_differs() -> None:
    assert shadow._classify(True, True, _turn(), _turn()) == "unchanged"


# --- run_shadow_exam: caching + diff wiring -------------------------------------------------


def _item(item_id: str, *, doc: str, correct: bool = True) -> ItemResult:
    return ItemResult(
        id=item_id,
        answerable=True,
        retrieved_docs=[doc],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=correct,
    )


def _fresh_cache_fields(
    golden_path: Path, v2_path: Path, *, active_version: int
) -> dict[str, object]:
    """Provenance fields (EG-M4) that make a cached run look fresh for ``active_version``
    against the given golden-set files -- factored out so every "cache hit" test fixture
    below writes a consistent, matching set."""
    return {
        "corpus_version": active_version,
        "golden_set_sha256": golden_set_sha256(golden_path),
        "golden_set_v2_sha256": golden_set_sha256(v2_path),
        "verdict": "PASS",
    }


def test_run_shadow_exam_uses_the_cached_active_results_without_rerunning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-corpus-eval-process code: this module did not exist. The cached
    `eval/results.json` is read as the active version's own results -- `evaluate()` is only
    ever called ONCE (for the candidate), never a second time for the active version, when a
    fresh cache exists (matching provenance: same corpus version, same golden-set content,
    a PASS verdict -- EG-M4)."""
    golden_path = tmp_path / "golden.jsonl"
    golden_path.write_text("golden-v1-content\n", encoding="utf-8")
    v2_path = tmp_path / "golden_v2.jsonl"
    v2_path.write_text("golden-v2-content\n", encoding="utf-8")
    fresh = _fresh_cache_fields(golden_path, v2_path, active_version=1)

    results_path = tmp_path / "results.json"
    results_path.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "id": "sqli-prevent",
                        "answerable": True,
                        "retrieved_docs": ["docA"],
                        "expected_doc": "docA",
                        "abstained": False,
                        "grounded": True,
                        "correct": True,
                    }
                ],
                **fresh,
            }
        ),
        encoding="utf-8",
    )
    v2_results_path = tmp_path / "golden_set_v2_results.json"
    v2_results_path.write_text(json.dumps({"turns": [], **fresh}), encoding="utf-8")

    monkeypatch.setattr(shadow, "RESULTS_PATH", results_path)
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", v2_results_path)
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])

    evaluate_calls: list[int | None] = []

    def fake_evaluate(
        _session: object, _items: object, *, corpus_version: int | None = None
    ) -> list[ItemResult]:
        evaluate_calls.append(corpus_version)
        return [_item("sqli-prevent", doc="docB", correct=False)]  # candidate: now fails

    monkeypatch.setattr(shadow, "evaluate", fake_evaluate)
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    report = shadow.run_shadow_exam(
        None,  # type: ignore[arg-type]
        candidate_version=2,
        active_version=1,
        golden_path=golden_path,
        v2_path=v2_path,
    )

    assert evaluate_calls == [2]  # never called for the active version (cache hit)
    assert report.active_version == 1
    assert report.candidate_version == 2
    diff = next(i for i in report.items if i.id == "sqli-prevent")
    assert diff.classification == "pass_to_fail"


@pytest.mark.parametrize(
    "stale_fields",
    [
        {"golden_set_sha256": "stale-hash"},
        {"corpus_version": 99},
        {"verdict": "FAIL"},
    ],
    ids=["stale-golden-hash", "wrong-corpus-version", "non-pass-verdict"],
)
def test_run_shadow_exam_reruns_the_active_side_when_the_cache_is_not_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stale_fields: dict[str, object]
) -> None:
    """EG-M4: a cache written for a DIFFERENT corpus version, a DIFFERENT golden set, or a
    non-PASS verdict is never trusted -- `run_shadow_exam` re-runs the active side instead of
    reading stale results."""
    golden_path = tmp_path / "golden.jsonl"
    golden_path.write_text("golden-v1-content\n", encoding="utf-8")
    v2_path = tmp_path / "golden_v2.jsonl"
    v2_path.write_text("golden-v2-content\n", encoding="utf-8")
    stale = {**_fresh_cache_fields(golden_path, v2_path, active_version=1), **stale_fields}

    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"items": [], **stale}), encoding="utf-8")
    v2_results_path = tmp_path / "golden_set_v2_results.json"
    v2_results_path.write_text(json.dumps({"turns": [], **stale}), encoding="utf-8")

    monkeypatch.setattr(shadow, "RESULTS_PATH", results_path)
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", v2_results_path)
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])

    evaluate_calls: list[int | None] = []

    def fake_evaluate(
        _session: object, _items: object, *, corpus_version: int | None = None
    ) -> list[ItemResult]:
        evaluate_calls.append(corpus_version)
        return []

    monkeypatch.setattr(shadow, "evaluate", fake_evaluate)
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    shadow.run_shadow_exam(
        None,  # type: ignore[arg-type]
        candidate_version=2,
        active_version=1,
        golden_path=golden_path,
        v2_path=v2_path,
    )

    # the stale cache is rejected -> the active side (version 1) is re-run, same as the
    # candidate (version 2)
    assert sorted(v for v in evaluate_calls if v is not None) == [1, 2]


def test_run_shadow_exam_classifies_a_candidate_only_item_as_new_item(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EG-M4: an id missing from the active side's cache (e.g. a new golden item) must be
    `new_item`, never silently `unchanged`."""
    golden_path = tmp_path / "golden.jsonl"
    golden_path.write_text("golden-v1-content\n", encoding="utf-8")
    v2_path = tmp_path / "golden_v2.jsonl"
    v2_path.write_text("golden-v2-content\n", encoding="utf-8")
    fresh = _fresh_cache_fields(golden_path, v2_path, active_version=1)

    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"items": [], **fresh}), encoding="utf-8")
    v2_results_path = tmp_path / "golden_set_v2_results.json"
    v2_results_path.write_text(json.dumps({"turns": [], **fresh}), encoding="utf-8")

    monkeypatch.setattr(shadow, "RESULTS_PATH", results_path)
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", v2_results_path)
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(shadow, "evaluate", lambda *_a, **_kw: [_item("brand-new", doc="docA")])
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    report = shadow.run_shadow_exam(
        None,  # type: ignore[arg-type]
        candidate_version=2,
        active_version=1,
        golden_path=golden_path,
        v2_path=v2_path,
    )

    diff = next(i for i in report.items if i.id == "brand-new")
    assert diff.classification == "new_item"
    assert diff.active_passed is None


def test_run_shadow_exam_classifies_an_active_only_item_as_removed_item_and_lists_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """EG-M4: an id present only on the active side (dropped from the candidate run) must be
    listed as `removed_item`, never dropped from the report."""
    golden_path = tmp_path / "golden.jsonl"
    golden_path.write_text("golden-v1-content\n", encoding="utf-8")
    v2_path = tmp_path / "golden_v2.jsonl"
    v2_path.write_text("golden-v2-content\n", encoding="utf-8")
    fresh = _fresh_cache_fields(golden_path, v2_path, active_version=1)

    results_path = tmp_path / "results.json"
    results_path.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "id": "retired-item",
                        "answerable": True,
                        "retrieved_docs": ["docA"],
                        "expected_doc": "docA",
                        "abstained": False,
                        "grounded": True,
                        "correct": True,
                    }
                ],
                **fresh,
            }
        ),
        encoding="utf-8",
    )
    v2_results_path = tmp_path / "golden_set_v2_results.json"
    v2_results_path.write_text(json.dumps({"turns": [], **fresh}), encoding="utf-8")

    monkeypatch.setattr(shadow, "RESULTS_PATH", results_path)
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", v2_results_path)
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(shadow, "evaluate", lambda *_a, **_kw: [])  # candidate dropped it
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    report = shadow.run_shadow_exam(
        None,  # type: ignore[arg-type]
        candidate_version=2,
        active_version=1,
        golden_path=golden_path,
        v2_path=v2_path,
    )

    diff = next(i for i in report.items if i.id == "retired-item")
    assert diff.classification == "removed_item"
    assert diff.candidate_passed is None


def test_run_shadow_exam_reruns_the_active_version_when_rerun_active_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results_path = tmp_path / "results.json"
    results_path.write_text(json.dumps({"items": []}), encoding="utf-8")
    v2_results_path = tmp_path / "golden_set_v2_results.json"
    v2_results_path.write_text(json.dumps({"turns": []}), encoding="utf-8")

    monkeypatch.setattr(shadow, "RESULTS_PATH", results_path)
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", v2_results_path)
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])

    evaluate_calls: list[int | None] = []

    def fake_evaluate(
        _session: object, _items: object, *, corpus_version: int | None = None
    ) -> list[ItemResult]:
        evaluate_calls.append(corpus_version)
        return []

    monkeypatch.setattr(shadow, "evaluate", fake_evaluate)
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    shadow.run_shadow_exam(
        None,  # type: ignore[arg-type]
        candidate_version=2,
        active_version=1,
        rerun_active=True,
    )

    assert sorted(v for v in evaluate_calls if v is not None) == [1, 2]  # active + candidate


def test_run_shadow_exam_resolves_active_version_from_the_db_when_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shadow, "RESULTS_PATH", tmp_path / "missing.json")
    monkeypatch.setattr(shadow, "V2_RESULTS_PATH", tmp_path / "missing2.json")
    monkeypatch.setattr(shadow, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(shadow, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(shadow, "get_active_corpus_version", lambda _session: 1)
    monkeypatch.setattr(shadow, "evaluate", lambda *_a, **_kw: [])
    monkeypatch.setattr(shadow, "evaluate_dialogues", lambda *_a, **_kw: [])

    report = shadow.run_shadow_exam(None, candidate_version=2)  # type: ignore[arg-type]
    assert report.active_version == 1


def test_write_shadow_report_writes_valid_json(tmp_path: Path) -> None:
    report = shadow.ShadowReport(
        active_version=1, candidate_version=2, generated_at="now", items=[]
    )
    out = tmp_path / "nested" / "shadow_report.json"
    shadow.write_shadow_report(report, out)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["active_version"] == 1
    assert data["candidate_version"] == 2
    assert data["summary"] == {}
    assert data["accepted_ids"] == []
    assert data["accept_ref"] is None


# --- main(): exit codes on pass_to_fail (EG-M4) --------------------------------------------


class _NullSession:
    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _diff(item_id: str, classification: shadow.Classification) -> shadow.ShadowDiffItem:
    return shadow.ShadowDiffItem(
        id=item_id,
        kind="v1",
        active_passed=True,
        candidate_passed=(classification != "pass_to_fail"),
        active_abstention_reason=None,
        candidate_abstention_reason=None,
        classification=classification,
    )


def _patch_run_shadow_exam(monkeypatch: pytest.MonkeyPatch, report: shadow.ShadowReport) -> None:
    monkeypatch.setattr(shadow, "run_shadow_exam", lambda *_a, **_kw: report)
    monkeypatch.setattr("rag_app.db.session.make_session_factory", lambda: (lambda: _NullSession()))


def test_main_exits_1_on_an_unaccepted_pass_to_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-corpus-shadow-gate code: `main()` always returned 0 regardless of
    `pass_to_fail` findings."""
    report = shadow.ShadowReport(
        active_version=1,
        candidate_version=2,
        generated_at="now",
        items=[_diff("regressed-item", "pass_to_fail")],
    )
    _patch_run_shadow_exam(monkeypatch, report)
    out = tmp_path / "shadow_report.json"

    rc = shadow.main(["--candidate-version", "2", "--out", str(out)])

    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["accepted_ids"] == []


def test_main_exits_0_when_every_pass_to_fail_id_is_accepted_with_a_dec_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = shadow.ShadowReport(
        active_version=1,
        candidate_version=2,
        generated_at="now",
        items=[_diff("regressed-item", "pass_to_fail")],
    )
    _patch_run_shadow_exam(monkeypatch, report)
    out = tmp_path / "shadow_report.json"

    rc = shadow.main(
        [
            "--candidate-version",
            "2",
            "--out",
            str(out),
            "--accept",
            "regressed-item",
            "--accept-ref",
            "DEC-999",
        ]
    )

    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["accepted_ids"] == ["regressed-item"]
    assert data["accept_ref"] == "DEC-999"


def test_main_exits_1_when_accept_covers_only_some_of_the_pass_to_fail_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = shadow.ShadowReport(
        active_version=1,
        candidate_version=2,
        generated_at="now",
        items=[_diff("item-a", "pass_to_fail"), _diff("item-b", "pass_to_fail")],
    )
    _patch_run_shadow_exam(monkeypatch, report)
    out = tmp_path / "shadow_report.json"

    rc = shadow.main(
        [
            "--candidate-version",
            "2",
            "--out",
            str(out),
            "--accept",
            "item-a",
            "--accept-ref",
            "DEC-999",
        ]
    )

    assert rc == 1


def test_main_exits_0_with_no_pass_to_fail_and_no_accept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = shadow.ShadowReport(
        active_version=1,
        candidate_version=2,
        generated_at="now",
        items=[_diff("item-a", "unchanged")],
    )
    _patch_run_shadow_exam(monkeypatch, report)
    out = tmp_path / "shadow_report.json"

    rc = shadow.main(["--candidate-version", "2", "--out", str(out)])

    assert rc == 0


def test_main_requires_accept_and_accept_ref_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(SystemExit):
        shadow.main(["--candidate-version", "2", "--accept", "item-a"])
