"""T15.17.2/T15.17.3/T15.17.4 (block exam-v2-gate): the exam-environment manifest wiring, the
P3 deterministic checks wired into ``gate.main()``, the per-item exam artefacts, and
DEBT-081(a)'s ``_V2_DENOMINATOR_COUNTERS`` additions.

T15.17.7 (block exam-v2-facts): ``required_facts`` wired from the golden-set item/turn into
``check_item`` (both the blocking ``_deterministic_failures*`` path and the artefact-writing
path), and DA-exam-v2-gate-1's stale-artefact pruning.

No live database/LLM: same monkeypatch style as ``test_eval_gate_cost_cap.py``/
``test_eval_gate_quarantine.py`` (``_stack_available``, ``evaluate``/``evaluate_dialogues``
replaced directly). Every test here fails on pre-exam-v2-gate code: ``_deterministic_failures``/
``_deterministic_failures_v2``/``ARTEFACTS_DIR``/``ItemResult.answer_text`` do not exist yet,
and ``_V2_DENOMINATOR_COUNTERS`` had only 3 entries. The ``required_facts``/pruning tests fail
on pre-exam-v2-facts code: ``GoldenItem``/``Turn`` had no ``required_facts`` field and nothing
pruned ``eval/artefacts/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from rag_app.config import get_settings
from rag_app.eval import gate
from rag_app.eval.dataset import Dialogue, GoldenItem, Turn
from rag_app.eval.metrics import DialogueTurnResult, ItemResult
from rag_app.eval.validate_judge import _MIN_LABELED_ITEMS, judge_prompt_sha256, labels_sha256
from rag_app.eval.validate_judge import LABELS_PATH as JUDGE_LABELS_PATH


class _NullSession:
    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


def _patch_eval_paths(monkeypatch: pytest.MonkeyPatch, eval_dir: Path) -> None:
    monkeypatch.setattr(gate, "EVAL_DIR", eval_dir)
    monkeypatch.setattr(gate, "RESULTS_PATH", eval_dir / "results.json")
    monkeypatch.setattr(gate, "THRESHOLDS_PATH", eval_dir / "thresholds.json")
    monkeypatch.setattr(gate, "BASELINE_PATH", eval_dir / "baseline_metrics.json")
    monkeypatch.setattr(gate, "JUDGE_VALIDATION_PATH", eval_dir / "judge_validation.json")
    monkeypatch.setattr(gate, "V2_RESULTS_PATH", eval_dir / "v2_results.json")
    monkeypatch.setattr(gate, "V2_BASELINE_PATH", eval_dir / "v2_baseline.json")
    monkeypatch.setattr(gate, "V2_FLOORS_PATH", eval_dir / "v2_floors.json")
    monkeypatch.setattr(gate, "QUARANTINE_PATH", eval_dir / "quarantine.json")
    (eval_dir / "thresholds.json").write_text(json.dumps({}), encoding="utf-8")
    (eval_dir / "baseline_metrics.json").write_text(json.dumps({}), encoding="utf-8")
    # L4 fix: see test_eval_gate_quarantine.py's identical comment -- a complete, CURRENT
    # report so these (unrelated) tests are not affected by the new judge-validation checks.
    (eval_dir / "judge_validation.json").write_text(
        json.dumps(
            {
                "cohen_kappa": 0.9,
                "threshold": 0.6,
                "n": _MIN_LABELED_ITEMS,
                "judge_model": get_settings().llm_model,
                "judge_prompt_sha256": judge_prompt_sha256(),
                "labels_sha256": labels_sha256(JUDGE_LABELS_PATH),
                "generated_at": "2026-12-23T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    (eval_dir / "v2_floors.json").write_text(json.dumps({"enforce": {}}), encoding="utf-8")
    (eval_dir / "quarantine.json").write_text("[]", encoding="utf-8")


def _patch_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    items: list[GoldenItem],
    v1_results: list[ItemResult],
    dialogues: list[Dialogue],
    v2_results: list[DialogueTurnResult],
) -> None:
    monkeypatch.setattr(gate, "_stack_available", lambda: True)
    monkeypatch.setattr(gate, "load_golden_set", lambda _path: items)
    monkeypatch.setattr(gate, "load_dialogues", lambda _path: dialogues)
    monkeypatch.setattr(gate, "make_session_factory", lambda: (lambda: _NullSession()))
    monkeypatch.setattr(gate, "evaluate", lambda *_a, **_kw: v1_results)
    monkeypatch.setattr(gate, "evaluate_dialogues", lambda *_a, **_kw: v2_results)
    monkeypatch.setattr(gate, "_azure_cost_guard_or_none", lambda _max_eur: None)


# --- T15.17.3: a bare "[1]" answer fails deterministically, 3/3 identical runs -------------


def test_a_bare_citation_only_answer_fails_the_gate_on_every_one_of_three_identical_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """T15.17.3's own Done-when. Fails on pre-exam-v2-gate code: nothing in ``gate.main()``
    independently re-checks the raw answer text at all -- a judge that (wrongly) scored this
    CORRECT would have let the gate PASS."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    bare = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,  # even a judge that got this WRONG must not save it
        answer_text="[1]",
    )

    for _ in range(3):
        _patch_pipeline(monkeypatch, items, [bare], [], [])
        rc = gate.main(["--max-eur", "1000"])
        out = capsys.readouterr().out
        assert rc == 1, out
        assert "EVAL GATE: FAIL" in out
        assert "deterministic[sqli-prepared]: citation-only-or-empty" in out


def test_a_real_answer_with_a_citation_never_trips_the_deterministic_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative control: proves the check above fires on EMPTINESS, not on the mere presence
    of a citation marker."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    real = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="Use parameterised queries to prevent SQL injection [1].",
    )
    _patch_pipeline(monkeypatch, items, [real], [], [])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "deterministic[" not in out


def test_an_abstained_answer_is_never_checked_deterministically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An abstention makes no claim at all -- there is nothing for the citation-only/empty
    check to flag, by design (same rule the judge-correctness skip already follows)."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    abstained = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=True,
        grounded=False,
        correct=False,
        answer_text="",
    )
    _patch_pipeline(monkeypatch, items, [abstained], [], [])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "deterministic[" not in out


# --- T15.17.3: citation-invalid ------------------------------------------------------------


def test_a_citation_pointing_outside_the_retrieved_context_fails_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    hallucinated = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],  # only ONE chunk retrieved
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="Use parameterised queries [2].",  # [2] does not exist
    )
    _patch_pipeline(monkeypatch, items, [hallucinated], [], [])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "deterministic[sqli-prepared]: citation-invalid" in out


# --- T15.17.4: per-item artefacts -----------------------------------------------------------


def test_artefact_files_are_written_one_per_item_and_self_sufficient(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """T15.17.4's own Done-when: a failed item can be diagnosed from its own artefact file
    alone -- this test reads ONLY the file, never the gate's own stdout, to prove that."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    bare = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="[1]",
    )
    dialogue = Dialogue(
        id="greeting-01",
        turns=(Turn(message="hi", expected_intent="chitchat", language="en"),),
    )
    turn_result = DialogueTurnResult(
        dialogue_id="greeting-01",
        turn_index=0,
        expected_intent="chitchat",
        observed_intent="chitchat",
        is_noisy=False,
        retrieved_docs=[],
        expected_doc=None,
        answerable=None,
        abstained=False,
        reply_text="hi there!",
        correct=None,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
    )
    _patch_pipeline(monkeypatch, items, [bare], [dialogue], [turn_result])

    rc = gate.main(["--max-eur", "1000"])
    capsys.readouterr()
    assert rc == 1

    v1_artefact = json.loads((eval_dir / "artefacts" / "sqli-prepared.json").read_text())
    assert v1_artefact["id"] == "sqli-prepared"
    assert v1_artefact["question"] == "How to prevent SQLi?"
    assert v1_artefact["ground_truth"] == "Use parameterised queries."
    assert v1_artefact["answer_text"] == "[1]"
    assert v1_artefact["deterministic_failures"] == [
        "citation-only-or-empty: answer has no real body"
    ]
    assert "env_hash" in v1_artefact and v1_artefact["env_hash"]

    v2_files = list((eval_dir / "artefacts").glob("greeting-01*.json"))
    assert len(v2_files) == 1
    v2_artefact = json.loads(v2_files[0].read_text())
    assert v2_artefact["dialogue_id"] == "greeting-01"
    assert v2_artefact["message"] == "hi"
    assert v2_artefact["reply_text"] == "hi there!"


def test_artefact_filenames_never_escape_the_artefacts_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A v2 turn id contains '#' (``gate._v2_turn_id``) -- confirms the sanitiser used for
    filenames keeps every artefact strictly inside ``directory``."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    dialogue = Dialogue(
        id="../escape",
        turns=(Turn(message="hi", expected_intent="chitchat", language="en"),),
    )
    turn_result = DialogueTurnResult(
        dialogue_id="../escape",
        turn_index=0,
        expected_intent="chitchat",
        observed_intent="chitchat",
        is_noisy=False,
        retrieved_docs=[],
        expected_doc=None,
        answerable=None,
        abstained=False,
        reply_text="hi there!",
        correct=None,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
    )
    _patch_pipeline(monkeypatch, [], [], [dialogue], [turn_result])
    gate.main(["--max-eur", "1000"])
    capsys.readouterr()
    artefacts_dir = eval_dir / "artefacts"
    for path in artefacts_dir.iterdir():
        assert path.resolve().parent == artefacts_dir.resolve()


# --- T15.17.7: required_facts wired from the golden set into the blocking checks -----------


def test_a_v1_item_missing_its_required_fact_fails_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fails on pre-exam-v2-facts code: ``GoldenItem`` has no ``required_facts`` field, so
    ``_deterministic_failures`` could never have flagged this."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="bac-rank-2021",
            question="Where does Broken Access Control rank?",
            ground_truth="Broken Access Control is A01 (first).",
            expected_doc="docA",
            version="2021",
            answerable=True,
            required_facts=("A01",),
        )
    ]
    missing_fact = ItemResult(
        id="bac-rank-2021",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="It ranks first in the list [1].",
    )
    _patch_pipeline(monkeypatch, items, [missing_fact], [], [])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "deterministic[bac-rank-2021]: missing-required-fact: ['A01']" in out


def test_a_v2_turn_missing_its_required_fact_fails_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Same as above, for a golden-set v2 turn (``Turn.required_facts``)."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    dialogue = Dialogue(
        id="rank-dlg",
        turns=(
            Turn(
                message="Where does injection rank?",
                expected_intent="security",
                language="en",
                expected_doc="docB",
                answerable=True,
                ground_truth="Injection is A03 (third).",
                required_facts=("A03",),
            ),
        ),
    )
    turn_result = DialogueTurnResult(
        dialogue_id="rank-dlg",
        turn_index=0,
        expected_intent="security",
        observed_intent="security",
        is_noisy=False,
        retrieved_docs=["docB"],
        expected_doc="docB",
        answerable=True,
        abstained=False,
        reply_text="It ranks third on the list [1].",
        correct=True,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
    )
    _patch_pipeline(monkeypatch, [], [], [dialogue], [turn_result])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "deterministic[rank-dlg#0]: missing-required-fact: ['A03']" in out


def test_an_item_whose_answer_contains_its_required_fact_never_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative control: the fact being present (even differently cased) never fails."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="bac-rank-2021",
            question="Where does Broken Access Control rank?",
            ground_truth="Broken Access Control is A01 (first).",
            expected_doc="docA",
            version="2021",
            answerable=True,
            required_facts=("A01",),
        )
    ]
    has_fact = ItemResult(
        id="bac-rank-2021",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="Broken access control is a01 (first) [1].",
    )
    _patch_pipeline(monkeypatch, items, [has_fact], [], [])
    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "deterministic[" not in out


def test_artefact_file_also_reports_the_missing_required_fact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The per-item artefact's own ``deterministic_failures`` must carry the same verdict as
    the gate's stdout -- a failed item must be diagnosable from the artefact file ALONE."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    items = [
        GoldenItem(
            id="bac-rank-2021",
            question="Where does Broken Access Control rank?",
            ground_truth="Broken Access Control is A01 (first).",
            expected_doc="docA",
            version="2021",
            answerable=True,
            required_facts=("A01",),
        )
    ]
    missing_fact = ItemResult(
        id="bac-rank-2021",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="It ranks first in the list [1].",
    )
    _patch_pipeline(monkeypatch, items, [missing_fact], [], [])
    gate.main(["--max-eur", "1000"])
    capsys.readouterr()
    artefact = json.loads((eval_dir / "artefacts" / "bac-rank-2021.json").read_text())
    assert artefact["deterministic_failures"] == ["missing-required-fact: ['A01']"]


# --- T15.17.7 / DA-exam-v2-gate-1: stale artefact files are pruned each run -----------------


def test_a_file_for_an_id_removed_from_the_golden_set_is_pruned_on_the_next_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """DA-exam-v2-gate-1's own Done-when: a file for a removed item id is gone after the next
    run. Fails on pre-exam-v2-facts code: nothing ever deleted a stale artefact file."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    artefacts_dir = eval_dir / "artefacts"
    artefacts_dir.mkdir()
    # Planted stale file: as if a PREVIOUS run had an item "old-id" that no longer exists.
    (artefacts_dir / "old-id.json").write_text("{}", encoding="utf-8")

    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    real = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="Use parameterised queries [1].",
    )
    _patch_pipeline(monkeypatch, items, [real], [], [])
    gate.main(["--max-eur", "1000"])
    capsys.readouterr()

    assert not (artefacts_dir / "old-id.json").exists()
    assert (artefacts_dir / "sqli-prepared.json").exists()


def test_pruning_never_touches_a_file_still_named_by_the_current_golden_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative control: an id that IS still in the golden set must survive, even if its
    result this run happens to be an abstention (no artefact re-written for it this call)."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    artefacts_dir = eval_dir / "artefacts"
    artefacts_dir.mkdir()
    (artefacts_dir / "sqli-prepared.json").write_text(
        json.dumps({"id": "sqli-prepared", "stale": False}), encoding="utf-8"
    )
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="How to prevent SQLi?",
            ground_truth="Use parameterised queries.",
            expected_doc="docA",
            version=None,
            answerable=True,
        )
    ]
    real = ItemResult(
        id="sqli-prepared",
        answerable=True,
        retrieved_docs=["docA"],
        expected_doc="docA",
        abstained=False,
        grounded=True,
        correct=True,
        answer_text="Use parameterised queries [1].",
    )
    _patch_pipeline(monkeypatch, items, [real], [], [])
    gate.main(["--max-eur", "1000"])
    capsys.readouterr()
    assert (artefacts_dir / "sqli-prepared.json").exists()


def test_expected_artefact_filenames_covers_v1_items_and_v2_turns() -> None:
    """Unit-level check of the helper DA-exam-v2-gate-1's pruning is built on: every v1 item
    id and every ``<dialogue id>#<turn index>`` is named."""
    items = [
        GoldenItem(
            id="sqli-prepared",
            question="q",
            ground_truth="gt",
            expected_doc=None,
            version=None,
            answerable=True,
        )
    ]
    dialogues = [
        Dialogue(
            id="dlg-1",
            turns=(
                Turn(message="a", expected_intent="chitchat", language="en"),
                Turn(message="b", expected_intent="chitchat", language="en"),
            ),
        )
    ]
    assert gate._expected_artefact_filenames(items, dialogues) == {
        "sqli-prepared.json",
        "dlg-1_0.json",
        "dlg-1_1.json",
    }


def test_prune_stale_artefacts_is_a_no_op_when_the_directory_does_not_exist_yet(
    tmp_path: Path,
) -> None:
    """Guarded against path mistakes: never crashes, never creates the directory itself, on
    the very first run before any artefact has ever been written."""
    missing_dir = tmp_path / "artefacts"
    gate._prune_stale_artefacts(missing_dir, {"anything.json"})
    assert not missing_dir.exists()


def test_prune_stale_artefacts_only_removes_files_not_in_the_expected_set(
    tmp_path: Path,
) -> None:
    directory = tmp_path / "artefacts"
    directory.mkdir()
    (directory / "keep.json").write_text("{}", encoding="utf-8")
    (directory / "stale.json").write_text("{}", encoding="utf-8")
    sub = directory / "a-subdir"
    sub.mkdir()

    gate._prune_stale_artefacts(directory, {"keep.json"})

    assert (directory / "keep.json").exists()
    assert not (directory / "stale.json").exists()
    assert sub.exists()  # never recurses into / removes a subdirectory


# --- DEBT-081(a): _V2_DENOMINATOR_COUNTERS additions ----------------------------------------


def _turn_for_counters(
    *, expected_intent: str = "security", abstained: bool = False
) -> DialogueTurnResult:
    return DialogueTurnResult(
        dialogue_id="d",
        turn_index=0,
        expected_intent=expected_intent,
        observed_intent=expected_intent,
        is_noisy=False,
        retrieved_docs=[],
        expected_doc=None,
        answerable=True,
        abstained=abstained,
        reply_text="hi",
        correct=None,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
    )


def test_clarification_rate_denominator_counter_mirrors_metrics_py() -> None:
    """Fails on pre-DEBT-081(a) code: `clarification_rate` was absent from
    ``_V2_DENOMINATOR_COUNTERS`` entirely."""
    results = [
        _turn_for_counters(expected_intent="ambiguous"),
        _turn_for_counters(expected_intent="ambiguous"),
        _turn_for_counters(expected_intent="security"),
    ]
    counter = gate._V2_DENOMINATOR_COUNTERS["clarification_rate"]
    assert counter(results) == 2  # len(ambiguous), mirroring metrics.py


def test_abstention_no_claims_rate_denominator_counter_mirrors_metrics_py() -> None:
    """Fails on pre-DEBT-081(a) code: `abstention_no_claims_rate` was absent."""
    results = [
        _turn_for_counters(abstained=True),
        _turn_for_counters(abstained=True),
        _turn_for_counters(abstained=False),
    ]
    counter = gate._V2_DENOMINATOR_COUNTERS["abstention_no_claims_rate"]
    assert counter(results) == 2  # len(abstained), mirroring metrics.py


def test_every_quarantinable_v2_metric_key_has_a_denominator_counter() -> None:
    """The structural guard DEBT-081(a) added: every QUARANTINABLE member of
    `_V2_METRIC_KEYS` must have a `_V2_DENOMINATOR_COUNTERS` entry (this assertion already
    ran once at import time; this test re-states it so a future edit that silently drops an
    entry is caught by the test suite too, not only by crashing every import)."""
    assert (gate.QUARANTINABLE_METRICS & set(gate._V2_METRIC_KEYS)) <= set(
        gate._V2_DENOMINATOR_COUNTERS.keys()
    )
