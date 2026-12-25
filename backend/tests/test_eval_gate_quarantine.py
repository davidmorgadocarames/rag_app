"""T15.17.1 (block exam-quarantine, DEC-090 D1 = A): quarantine of unstable judged eval items.

``eval/quarantine.json`` (committed, an empty JSON array by default) lets the orchestrator
exclude ONE named judged metric on ONE named item/turn from the blocking computation, for at
most 7 days, with evidence and a DEBT row -- never a deterministic check, never silently.

No live database/LLM: these are unit tests over the pure helpers (:func:`gate.load_quarantine`,
:func:`gate._check`, :func:`gate._check_v2`) plus a couple of ``main()``-level integration tests
that monkeypatch the stack/evaluate functions exactly like ``test_eval_gate_cost_cap.py`` does.
Every test here fails on the pre-exam-quarantine code: ``load_quarantine``/``QuarantineError``/
``QUARANTINABLE_METRICS`` do not exist yet, and ``_check``/``_check_v2`` took no ``results``/
``quarantine_by_metric`` arguments.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest

from rag_app.config import get_settings
from rag_app.eval import gate
from rag_app.eval.metrics import (
    DialogueTurnResult,
    ItemResult,
    compute_dialogue_metrics,
    compute_metrics,
)
from rag_app.eval.validate_judge import _MIN_LABELED_ITEMS, judge_prompt_sha256, labels_sha256
from rag_app.eval.validate_judge import LABELS_PATH as JUDGE_LABELS_PATH

# --- fixtures ----------------------------------------------------------------------------


def _item(
    *,
    id: str,
    answerable: bool = True,
    retrieved_docs: list[str] | None = None,
    expected_doc: str | None = "docA",
    abstained: bool = False,
    grounded: bool = True,
    correct: bool | None = True,
    # T15.17.3 (exam-v2-gate): a real, non-empty, validly-cited body by default -- the empty
    # "" ItemResult.answer_text default (kept for pre-T15.17.3 call sites that never touch
    # answer text) would otherwise trip the NEW `_deterministic_failures` citation-only-or-
    # empty check on every pre-existing fixture here that goes through `gate.main()`.
    answer_text: str = "Confirmed per the cited source [1].",
) -> ItemResult:
    if retrieved_docs is None:
        retrieved_docs = [expected_doc] if expected_doc else []
    return ItemResult(
        id=id,
        answerable=answerable,
        retrieved_docs=retrieved_docs,
        expected_doc=expected_doc,
        abstained=abstained,
        grounded=grounded,
        correct=correct,
        answer_text=answer_text,
    )


def _turn(
    *,
    dialogue_id: str,
    turn_index: int = 0,
    expected_intent: str = "chitchat",
    observed_intent: str = "chitchat",
    is_noisy: bool = False,
    retrieved_docs: list[str] | None = None,
    expected_doc: str | None = None,
    answerable: bool | None = None,
    abstained: bool = False,
    reply_text: str = "hi",
    correct: bool | None = None,
    clarified: bool = False,
    abstention_no_claims: bool | None = None,
    latency_s: float = 0.1,
) -> DialogueTurnResult:
    return DialogueTurnResult(
        dialogue_id=dialogue_id,
        turn_index=turn_index,
        expected_intent=expected_intent,
        observed_intent=observed_intent,
        is_noisy=is_noisy,
        retrieved_docs=retrieved_docs or [],
        expected_doc=expected_doc,
        answerable=answerable,
        abstained=abstained,
        reply_text=reply_text,
        correct=correct,
        clarified=clarified,
        abstention_no_claims=abstention_no_claims,
        latency_s=latency_s,
    )


def _valid_entry(
    *,
    id: str = "sqli-prepared",
    metric: str = "correctness",
    added_at: dt.datetime | None = None,
    expires_at: dt.datetime | None = None,
    debt_row: str = "DEBT-090",
) -> dict[str, Any]:
    now = dt.datetime.now(dt.UTC)
    added_at = added_at or (now - dt.timedelta(hours=1))
    expires_at = expires_at or (added_at + dt.timedelta(days=7))
    return {
        "id": id,
        "metric": metric,
        "evidence": ["eval-flake-2025 block review"],
        "debt_row": debt_row,
        "added_by": "orchestrator",
        "added_at": added_at.isoformat(),
        "expires_at": expires_at.isoformat(),
    }


def _write(path: Path, entries: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps(entries), encoding="utf-8")


# --- QUARANTINABLE_METRICS / NEVER_QUARANTINABLE_METRICS: explicit allow-list -------------


def test_quarantinable_and_never_quarantinable_metrics_are_disjoint() -> None:
    assert gate.QUARANTINABLE_METRICS.isdisjoint(gate.NEVER_QUARANTINABLE_METRICS)


def test_quarantinable_metrics_allow_list_is_pinned() -> None:
    """Pins the exact set so a future PR cannot silently widen it (same discipline as
    DEC-039's `_DOD_GRANDFATHERED_IDS` size pin) -- bumping it needs an explicit diff here."""
    assert gate.QUARANTINABLE_METRICS == frozenset(
        {
            "correctness",
            "faithfulness",
            "intent_accuracy",
            "follow_up_resolution",
            "conversational_reply_rate",
            "clarification_rate",
            "abstention_no_claims_rate",
        }
    )


def test_never_quarantinable_metrics_allow_list_is_pinned() -> None:
    assert gate.NEVER_QUARANTINABLE_METRICS == frozenset(
        {
            "retrieval_recall",
            "correct_abstention",
            "noisy_recall",
            "greeting_reply_p95_s",
            "router_p95_s",
            "adversarial_eval",
            # T15.17.3 (exam-v2-gate): the rule-based P3 checks (rag_app.eval.deterministic).
            "citation_only_or_empty",
            "citation_invalid",
            "missing_required_fact",
        }
    )


# --- load_quarantine: schema validation ---------------------------------------------------


def test_missing_file_is_an_empty_quarantine(tmp_path: Path) -> None:
    assert gate.load_quarantine(tmp_path / "does-not-exist.json") == []


def test_a_valid_entry_parses(tmp_path: Path) -> None:
    path = tmp_path / "quarantine.json"
    _write(path, [_valid_entry()])
    entries = gate.load_quarantine(path)
    assert len(entries) == 1
    assert entries[0].id == "sqli-prepared"
    assert entries[0].metric == "correctness"
    assert entries[0].debt_row == "DEBT-090"


def test_invalid_json_fails(tmp_path: Path) -> None:
    path = tmp_path / "quarantine.json"
    path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_a_json_object_instead_of_an_array_fails(tmp_path: Path) -> None:
    path = tmp_path / "quarantine.json"
    path.write_text(json.dumps({"entries": []}), encoding="utf-8")
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


@pytest.mark.parametrize(
    "missing_field", ["id", "metric", "evidence", "debt_row", "added_by", "added_at", "expires_at"]
)
def test_an_entry_missing_a_required_field_fails(tmp_path: Path, missing_field: str) -> None:
    entry = _valid_entry()
    del entry[missing_field]
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_with_an_empty_evidence_list_fails(tmp_path: Path) -> None:
    entry = _valid_entry()
    entry["evidence"] = []
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_with_a_malformed_debt_row_fails(tmp_path: Path) -> None:
    entry = _valid_entry(debt_row="not-a-debt-row")
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_with_a_non_iso_date_fails(tmp_path: Path) -> None:
    entry = _valid_entry()
    entry["added_at"] = "yesterday"
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_whose_expiry_is_before_its_own_added_at_fails(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    entry = _valid_entry(added_at=now, expires_at=now - dt.timedelta(hours=1))
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_whose_expiry_is_more_than_7_days_after_added_at_fails(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    entry = _valid_entry(added_at=now, expires_at=now + dt.timedelta(days=7, seconds=1))
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-malformed"):
        gate.load_quarantine(path)


def test_an_entry_with_exactly_7_days_expiry_is_valid(tmp_path: Path) -> None:
    now = dt.datetime.now(dt.UTC)
    entry = _valid_entry(added_at=now, expires_at=now + dt.timedelta(days=7))
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    assert len(gate.load_quarantine(path)) == 1


@pytest.mark.parametrize(
    "metric",
    [
        "retrieval_recall",
        "correct_abstention",
        "noisy_recall",
        "greeting_reply_p95_s",
        "router_p95_s",
        "adversarial_eval",
    ],
)
def test_a_deterministic_metric_can_never_be_quarantined(tmp_path: Path, metric: str) -> None:
    """Fails on pre-exam-quarantine code (no such check existed at all). Proves every member
    of NEVER_QUARANTINABLE_METRICS is actually rejected, not just listed."""
    entry = _valid_entry(metric=metric)
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-not-allowed"):
        gate.load_quarantine(path)


def test_an_unrecognised_metric_is_also_rejected(tmp_path: Path) -> None:
    entry = _valid_entry(metric="made_up_metric")
    path = tmp_path / "quarantine.json"
    _write(path, [entry])
    with pytest.raises(gate.QuarantineError, match="quarantine-not-allowed"):
        gate.load_quarantine(path)


# --- DA finding 2 (exam-quarantine-fix): a second entry for an already-present (id, metric)
# pair is rejected, before the stack check -- staggered entries could otherwise informally
# extend a quarantine past the intended 7-day ceiling without ever showing as one renewal.


def test_a_second_entry_for_the_same_id_and_metric_is_rejected(tmp_path: Path) -> None:
    """Fails on pre-exam-quarantine-fix code: load_quarantine validated each entry
    independently and never checked for a duplicate (id, metric) pair at all."""
    now = dt.datetime.now(dt.UTC)
    first = _valid_entry(
        id="sqli-prepared",
        metric="correctness",
        added_at=now - dt.timedelta(days=6),
        expires_at=now + dt.timedelta(days=1),
    )
    # A later-added, staggered second entry for the SAME (id, metric) -- each individually
    # valid (real evidence, <=7 days, allow-listed metric) but together would cover a longer
    # combined window than any single entry's own 7-day cap.
    second = _valid_entry(
        id="sqli-prepared",
        metric="correctness",
        added_at=now,
        expires_at=now + dt.timedelta(days=7),
    )
    path = tmp_path / "quarantine.json"
    _write(path, [first, second])
    with pytest.raises(gate.QuarantineError, match="quarantine-duplicate"):
        gate.load_quarantine(path)


def test_two_entries_for_the_same_id_but_different_metrics_are_both_allowed(
    tmp_path: Path,
) -> None:
    """Negative control: the duplicate check keys on (id, metric) together, not on id alone --
    the SAME item can legitimately be quarantined on two different metrics at once."""
    entry_a = _valid_entry(id="sqli-prepared", metric="correctness")
    entry_b = _valid_entry(id="sqli-prepared", metric="faithfulness")
    path = tmp_path / "quarantine.json"
    _write(path, [entry_a, entry_b])
    entries = gate.load_quarantine(path)
    assert len(entries) == 2


# --- _split_quarantine / _quarantined_ids_by_metric / _v2_turn_id -------------------------


def test_split_quarantine_separates_active_from_expired() -> None:
    now = dt.datetime.now(dt.UTC)
    active = gate.QuarantineEntry(
        id="a",
        metric="correctness",
        evidence=("e",),
        debt_row="DEBT-001",
        added_by="orchestrator",
        added_at=now - dt.timedelta(days=1),
        expires_at=now + dt.timedelta(days=1),
    )
    expired = gate.QuarantineEntry(
        id="b",
        metric="correctness",
        evidence=("e",),
        debt_row="DEBT-002",
        added_by="orchestrator",
        added_at=now - dt.timedelta(days=10),
        expires_at=now - dt.timedelta(days=3),
    )
    active_list, expired_list = gate._split_quarantine([active, expired], now)
    assert active_list == [active]
    assert expired_list == [expired]


def test_quarantined_ids_by_metric_groups_by_metric_name() -> None:
    now = dt.datetime.now(dt.UTC)

    def _entry(entry_id: str, metric: str) -> gate.QuarantineEntry:
        return gate.QuarantineEntry(
            id=entry_id,
            metric=metric,
            evidence=("e",),
            debt_row="DEBT-001",
            added_by="orchestrator",
            added_at=now,
            expires_at=now + dt.timedelta(days=1),
        )

    by_metric = gate._quarantined_ids_by_metric(
        [_entry("a", "correctness"), _entry("b", "correctness"), _entry("c", "faithfulness")]
    )
    assert by_metric == {"correctness": {"a", "b"}, "faithfulness": {"c"}}


def test_v2_turn_id_is_dialogue_id_hash_turn_index() -> None:
    turn = _turn(dialogue_id="greeting-03", turn_index=2)
    assert gate._v2_turn_id(turn) == "greeting-03#2"


# --- gate._check: quarantine affects ONLY its own named metric ----------------------------


_V1_THRESHOLDS = {"correctness": 0.85, "retrieval_recall": 0.85}


def test_check_without_quarantine_fails_on_the_flaky_items_metric(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gate, "_load_json", lambda _path: _V1_THRESHOLDS)
    monkeypatch.setattr(gate, "_judge_validation_failure", lambda: None)
    results = [
        _item(id="flaky", correct=False, retrieved_docs=["docA"], expected_doc="docA"),
        _item(id="ok-1", correct=True, retrieved_docs=["docB"], expected_doc="docB"),
        _item(id="ok-2", correct=True, retrieved_docs=[], expected_doc="docC"),  # retrieval miss
    ]
    metrics = compute_metrics(results)
    failures = gate._check(metrics, results, {})
    assert any("correctness" in f for f in failures)
    assert any("retrieval_recall" in f for f in failures)


def test_check_quarantine_removes_the_item_from_its_metrics_numerator_and_denominator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-exam-quarantine code: ``_check`` took no ``results``/quarantine argument
    at all, so a quarantined item could never be excluded from anything."""
    monkeypatch.setattr(gate, "_load_json", lambda _path: _V1_THRESHOLDS)
    monkeypatch.setattr(gate, "_judge_validation_failure", lambda: None)
    results = [
        _item(id="flaky", correct=False, retrieved_docs=["docA"], expected_doc="docA"),
        _item(id="ok-1", correct=True, retrieved_docs=["docB"], expected_doc="docB"),
        _item(id="ok-2", correct=True, retrieved_docs=[], expected_doc="docC"),  # retrieval miss
    ]
    metrics = compute_metrics(results)
    quarantine_by_metric = {"correctness": {"flaky"}}
    failures = gate._check(metrics, results, quarantine_by_metric)
    # correctness: "flaky" removed from both num/denom -> 2/2 = 1.0, clears the 0.85 floor
    assert not any("correctness" in f for f in failures)
    # retrieval_recall: quarantine named "correctness" only -- "flaky" still counts here, and
    # the UNRELATED deterministic miss on "ok-2" still fails on its own (2/3 < 0.85)
    assert any("retrieval_recall" in f for f in failures)


def test_check_quarantine_for_an_unmeasured_item_id_is_a_no_op(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gate, "_load_json", lambda _path: {"correctness": 0.85})
    monkeypatch.setattr(gate, "_judge_validation_failure", lambda: None)
    results = [_item(id="flaky", correct=False)]
    metrics = compute_metrics(results)
    failures_without = gate._check(metrics, results, {})
    failures_with = gate._check(metrics, results, {"correctness": {"some-other-id"}})
    assert failures_without == failures_with


# --- DA finding 1 (exam-quarantine-fix): quarantining EVERY item/turn that feeds a metric
# must never turn it into a vacuous 1.0 PASS (metrics.py's own _ratio 0/0 default) -- it must
# fail the gate instead, with the exact token ``quarantine-empties-metric``.


def test_check_quarantine_that_empties_a_metrics_denominator_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-exam-quarantine-fix code: quarantining every answerable item left
    ``_check`` recomputing ``correctness`` over an empty list, which ``_ratio`` silently
    reports as a perfect 1.0 PASS instead of a missing/undefined value."""
    monkeypatch.setattr(gate, "_load_json", lambda _path: _V1_THRESHOLDS)
    monkeypatch.setattr(gate, "_judge_validation_failure", lambda: None)
    results = [
        _item(id="a", correct=False, retrieved_docs=["docA"], expected_doc="docA"),
        _item(id="b", correct=False, retrieved_docs=["docB"], expected_doc="docB"),
    ]
    metrics = compute_metrics(results)
    quarantine_by_metric = {"correctness": {"a", "b"}}
    failures = gate._check(metrics, results, quarantine_by_metric)
    assert any("quarantine-empties-metric" in f and "correctness" in f for f in failures)


def test_check_quarantine_that_does_not_empty_the_denominator_never_trips_the_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control: quarantining SOME but not all items feeding a metric is the normal,
    intended use (already proven to pass elsewhere) and must never trip this guard."""
    monkeypatch.setattr(gate, "_load_json", lambda _path: _V1_THRESHOLDS)
    monkeypatch.setattr(gate, "_judge_validation_failure", lambda: None)
    results = [
        _item(id="flaky", correct=False, retrieved_docs=["docA"], expected_doc="docA"),
        _item(id="ok-1", correct=True, retrieved_docs=["docB"], expected_doc="docB"),
    ]
    metrics = compute_metrics(results)
    failures = gate._check(metrics, results, {"correctness": {"flaky"}})
    assert not any("quarantine-empties-metric" in f for f in failures)


# --- gate._check_v2: golden-set v2 turn quarantine (numerator AND denominator) ------------

_V2_FLOORS_CRR_ENFORCED = {
    "conversational_reply_rate": 1.0,
    "enforce": {"conversational_reply_rate": True},
}


def test_check_v2_without_quarantine_fails_on_the_flaky_turn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reproduces F78 (``conversational_reply_rate`` flipped 0.944 < 1.000 floor)."""
    monkeypatch.setattr(gate, "_load_json_any", lambda _path: _V2_FLOORS_CRR_ENFORCED)
    turns = [
        _turn(dialogue_id="greeting-01", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-02", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-03", expected_intent="chitchat", observed_intent="security"),
    ]
    metrics = compute_dialogue_metrics(turns)
    assert metrics.conversational_reply_rate < 1.0
    _info, failures = gate._check_v2(metrics, turns, {})
    assert any("conversational_reply_rate" in f for f in failures)


def test_check_v2_quarantine_removes_the_turn_from_numerator_and_denominator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-exam-quarantine code: ``_check_v2`` took no ``results``/quarantine
    argument, so a flaky turn could never be excluded."""
    monkeypatch.setattr(gate, "_load_json_any", lambda _path: _V2_FLOORS_CRR_ENFORCED)
    turns = [
        _turn(dialogue_id="greeting-01", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-02", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-03", expected_intent="chitchat", observed_intent="security"),
    ]
    metrics = compute_dialogue_metrics(turns)
    quarantine_by_metric = {"conversational_reply_rate": {gate._v2_turn_id(turns[2])}}
    info, failures = gate._check_v2(metrics, turns, quarantine_by_metric)
    assert not any("conversational_reply_rate" in f for f in failures)
    assert any("1.000" in line for line in info if "conversational_reply_rate" in line)


_V2_FLOORS_FUR_ENFORCED = {
    "follow_up_resolution": 1.0,
    "enforce": {"follow_up_resolution": True},
}


def test_check_v2_quarantine_that_empties_a_metrics_denominator_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA finding 1: quarantining EVERY turn that feeds ``follow_up_resolution`` must never
    let the metric silently report a vacuous 1.0 PASS instead of failing the gate. Fails on
    pre-exam-quarantine-fix code."""
    monkeypatch.setattr(gate, "_load_json_any", lambda _path: _V2_FLOORS_FUR_ENFORCED)
    turns = [
        _turn(
            dialogue_id="fup-01",
            expected_intent="followup",
            retrieved_docs=["docA"],
            expected_doc="docA",
        ),
        _turn(
            dialogue_id="fup-02",
            expected_intent="followup",
            retrieved_docs=[],
            expected_doc="docB",
        ),
    ]
    metrics = compute_dialogue_metrics(turns)
    quarantine_by_metric = {
        "follow_up_resolution": {gate._v2_turn_id(turns[0]), gate._v2_turn_id(turns[1])}
    }
    info, failures = gate._check_v2(metrics, turns, quarantine_by_metric)
    assert any("quarantine-empties-metric" in f and "follow_up_resolution" in f for f in failures)
    assert any("quarantine emptied" in line for line in info)


def test_check_v2_quarantine_that_does_not_empty_the_denominator_never_trips_the_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Negative control: the existing, already-proven-passing quarantine (ONE of two turns)
    never trips the new guard."""
    monkeypatch.setattr(gate, "_load_json_any", lambda _path: _V2_FLOORS_CRR_ENFORCED)
    turns = [
        _turn(dialogue_id="greeting-01", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-02", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-03", expected_intent="chitchat", observed_intent="security"),
    ]
    metrics = compute_dialogue_metrics(turns)
    quarantine_by_metric = {"conversational_reply_rate": {gate._v2_turn_id(turns[2])}}
    _info, failures = gate._check_v2(metrics, turns, quarantine_by_metric)
    assert not any("quarantine-empties-metric" in f for f in failures)


# --- main(): end-to-end wiring (no live DB/LLM, same monkeypatch style as cost_cap tests) --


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
    (eval_dir / "thresholds.json").write_text(json.dumps({"correctness": 0.85}), encoding="utf-8")
    (eval_dir / "baseline_metrics.json").write_text(json.dumps({}), encoding="utf-8")
    # L4 fix: a report missing the identity fields below now fails the judge-validation
    # check on its own (see ``gate._judge_validation_failure``) -- these tests are not
    # about THAT check, so the fixture report is built to match the CURRENT judge exactly.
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
    (eval_dir / "v2_floors.json").write_text(json.dumps(_V2_FLOORS_CRR_ENFORCED), encoding="utf-8")


def _patch_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    v1_results: list[ItemResult],
    v2_results: list[DialogueTurnResult],
) -> None:
    monkeypatch.setattr(gate, "_stack_available", lambda: True)
    monkeypatch.setattr(gate, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(gate, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(gate, "make_session_factory", lambda: (lambda: _NullSession()))
    monkeypatch.setattr(gate, "evaluate", lambda *_a, **_kw: v1_results)
    monkeypatch.setattr(gate, "evaluate_dialogues", lambda *_a, **_kw: v2_results)
    monkeypatch.setattr(gate, "_azure_cost_guard_or_none", lambda _max_eur: None)


def _flaky_v1_results() -> list[ItemResult]:
    return [
        _item(id="sqli-prepared", correct=False),
        _item(id="injection-rank-2025", correct=True),
        _item(id="bac-rank-2021", correct=True),
    ]


def _flaky_v2_results() -> list[DialogueTurnResult]:
    return [
        _turn(dialogue_id="greeting-01", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-02", expected_intent="chitchat", observed_intent="chitchat"),
        _turn(dialogue_id="greeting-03", expected_intent="chitchat", observed_intent="security"),
    ]


def test_main_fails_without_quarantine_on_the_two_known_flakes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Negative control for the PASS test below."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    (eval_dir / "quarantine.json").write_text("[]", encoding="utf-8")
    _patch_pipeline(monkeypatch, _flaky_v1_results(), _flaky_v2_results())

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "correctness" in out
    assert "conversational_reply_rate" in out


def test_main_does_not_block_on_quarantined_flaky_items(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fails on pre-exam-quarantine code: ``gate.py`` has no quarantine wiring at all, so the
    two flaky items/turns below would FAIL the gate regardless of ``eval/quarantine.json``."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    _write(
        eval_dir / "quarantine.json",
        [
            _valid_entry(id="sqli-prepared", metric="correctness", debt_row="DEBT-090"),
            _valid_entry(
                id="greeting-03#0", metric="conversational_reply_rate", debt_row="DEBT-091"
            ),
        ],
    )
    _patch_pipeline(monkeypatch, _flaky_v1_results(), _flaky_v2_results())

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "QUARANTINED sqli-prepared metric=correctness" in out
    assert "QUARANTINED greeting-03#0 metric=conversational_reply_rate" in out
    assert "EVAL GATE: PASS" in out


def test_main_fails_when_quarantine_empties_a_metrics_denominator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """DA finding 1, end-to-end: quarantining EVERY answerable item that feeds ``correctness``
    (each entry individually valid) must still FAIL the gate -- never silently PASS with a
    vacuous 1.0. Fails on pre-exam-quarantine-fix code."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    _write(
        eval_dir / "quarantine.json",
        [
            _valid_entry(id="sqli-prepared", metric="correctness", debt_row="DEBT-090"),
            _valid_entry(id="injection-rank-2025", metric="correctness", debt_row="DEBT-091"),
            _valid_entry(id="bac-rank-2021", metric="correctness", debt_row="DEBT-092"),
        ],
    )
    _patch_pipeline(monkeypatch, _flaky_v1_results(), [])

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "quarantine-empties-metric" in out
    assert "correctness" in out


def test_main_fails_on_an_expired_quarantine_entry_even_if_the_metric_itself_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    _patch_eval_paths(monkeypatch, eval_dir)
    now = dt.datetime.now(dt.UTC)
    added_at = now - dt.timedelta(days=10)
    expires_at = added_at + dt.timedelta(days=7)  # 3 days in the past
    _write(
        eval_dir / "quarantine.json",
        [
            _valid_entry(
                id="bac-rank-2021",
                metric="correctness",
                added_at=added_at,
                expires_at=expires_at,
            )
        ],
    )
    # Every item is correct -- the metric itself would PASS on its own.
    v1_results = [
        _item(id="sqli-prepared", correct=True),
        _item(id="injection-rank-2025", correct=True),
        _item(id="bac-rank-2021", correct=True),
    ]
    v2_results = [
        _turn(dialogue_id="greeting-01", expected_intent="chitchat", observed_intent="chitchat"),
    ]
    _patch_pipeline(monkeypatch, v1_results, v2_results)

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "quarantine-expired" in out
    assert "bac-rank-2021" in out
    assert "EXPIRED" in out


def test_main_fails_before_touching_the_stack_when_quarantine_json_is_malformed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    (eval_dir / "quarantine.json").write_text("not json", encoding="utf-8")
    monkeypatch.setattr(gate, "QUARANTINE_PATH", eval_dir / "quarantine.json")

    def _must_not_be_called() -> bool:
        raise AssertionError("must not reach the stack check on a malformed quarantine file")

    monkeypatch.setattr(gate, "_stack_available", _must_not_be_called)

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "quarantine-malformed" in out


def test_main_fails_when_a_deterministic_metric_is_named_in_quarantine_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    entry = _valid_entry(id="bac-rank-2021", metric="retrieval_recall")
    _write(eval_dir / "quarantine.json", [entry])
    monkeypatch.setattr(gate, "QUARANTINE_PATH", eval_dir / "quarantine.json")

    def _must_not_be_called() -> bool:
        raise AssertionError("must not reach the stack check on a not-allowed quarantine entry")

    monkeypatch.setattr(gate, "_stack_available", _must_not_be_called)

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "quarantine-not-allowed" in out


def test_main_fails_before_touching_the_stack_on_a_duplicate_quarantine_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """DA finding 2, end-to-end: a second entry for an already-present (id, metric) pair
    fails before the stack check -- same discipline as the malformed/not-allowed cases above.
    Fails on pre-exam-quarantine-fix code."""
    eval_dir = tmp_path / "eval"
    eval_dir.mkdir()
    now = dt.datetime.now(dt.UTC)
    first = _valid_entry(
        id="sqli-prepared",
        metric="correctness",
        added_at=now - dt.timedelta(days=6),
        expires_at=now + dt.timedelta(days=1),
    )
    second = _valid_entry(
        id="sqli-prepared",
        metric="correctness",
        added_at=now,
        expires_at=now + dt.timedelta(days=7),
    )
    _write(eval_dir / "quarantine.json", [first, second])
    monkeypatch.setattr(gate, "QUARANTINE_PATH", eval_dir / "quarantine.json")

    def _must_not_be_called() -> bool:
        raise AssertionError("must not reach the stack check on a duplicate quarantine entry")

    monkeypatch.setattr(gate, "_stack_available", _must_not_be_called)

    rc = gate.main(["--max-eur", "1000"])
    out = capsys.readouterr().out
    assert rc == 1, out
    assert "quarantine-duplicate" in out
