"""The per-model exam runner: pure unit level, no DB and no live model -- every
call into ``rag_app.switches.store``/``rag_app.alerts.events`` is monkeypatched so this file
only checks ``rag_app.models_catalog.exam_gate``'s own logic (env override, pass/fail
mapping, retire-on-fail, never-auto-re-enable-on-pass).

The literal done-when: a failed exam against a catalogue-pinned model flips it off (the
switch) and records an alert; a passed exam never touches the switch either way.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from rag_app.eval import gate
from rag_app.models_catalog import exam_gate
from rag_app.models_catalog.catalog import ModelEntry


def _entry(**overrides: object) -> ModelEntry:
    base: dict[str, object] = {
        "id": "m1",
        "label": "Model One",
        "engine_model_name": "m1:latest",
        "enabled": True,
        "eval_passed": True,
    }
    base.update(overrides)
    return ModelEntry(**base)  # type: ignore[arg-type]


# --- run_model_exam: env override + pass/fail mapping ---------------------------------------


def test_run_model_exam_points_llm_model_at_the_entrys_own_engine_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "some-other-model:latest")
    seen: list[str | None] = []

    def fake_runner() -> int:
        seen.append(os.environ.get("LLM_MODEL"))
        return 0

    outcome = exam_gate.run_model_exam(_entry(engine_model_name="llama3.1:8b"), runner=fake_runner)

    assert seen == ["llama3.1:8b"]
    assert outcome == exam_gate.ExamOutcome(model_id="m1", passed=True, exit_code=0)


def test_run_model_exam_restores_the_previous_llm_model_even_on_a_runner_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "original:tag")

    def failing_runner() -> int:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        exam_gate.run_model_exam(_entry(), runner=failing_runner)

    assert os.environ.get("LLM_MODEL") == "original:tag"


def test_run_model_exam_restores_an_unset_llm_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_MODEL", raising=False)

    exam_gate.run_model_exam(_entry(), runner=lambda: 0)

    assert "LLM_MODEL" not in os.environ


def test_run_model_exam_reports_a_nonzero_exit_code_as_failed() -> None:
    outcome = exam_gate.run_model_exam(_entry(id="m2"), runner=lambda: 1)
    assert outcome == exam_gate.ExamOutcome(model_id="m2", passed=False, exit_code=1)


# --- run_model_exam: candidate results-path isolation ----------------------------------------
#
# A candidate exam must never write its answers into the SAME eval/results.json /
# eval/golden_set_v2_results.json that a real active-model gate run writes (and that
# rag_app.eval.shadow trusts as the active model's own last run) -- these tests fail on code
# before this fix, where run_model_exam never touched gate.RESULTS_PATH/V2_RESULTS_PATH at all.


def test_run_model_exam_redirects_gate_results_paths_during_the_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_results = gate.RESULTS_PATH
    original_v2_results = gate.V2_RESULTS_PATH
    seen: dict[str, Path] = {}

    def runner_that_reads_gate_paths() -> int:
        seen["results"] = gate.RESULTS_PATH
        seen["v2_results"] = gate.V2_RESULTS_PATH
        return 0

    exam_gate.run_model_exam(_entry(id="candidate-1"), runner=runner_that_reads_gate_paths)

    assert seen["results"] != original_results
    assert seen["v2_results"] != original_v2_results
    assert "candidate-1" in str(seen["results"])
    assert "candidate-1" in str(seen["v2_results"])
    # restored to the original (active) paths once the call is over
    assert gate.RESULTS_PATH == original_results
    assert gate.V2_RESULTS_PATH == original_v2_results


def test_run_model_exam_restores_gate_results_paths_even_on_a_runner_exception() -> None:
    original_results = gate.RESULTS_PATH
    original_v2_results = gate.V2_RESULTS_PATH

    def failing_runner() -> int:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        exam_gate.run_model_exam(_entry(id="candidate-2"), runner=failing_runner)

    assert gate.RESULTS_PATH == original_results
    assert gate.V2_RESULTS_PATH == original_v2_results


def test_two_candidates_get_two_different_isolated_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent-looking candidate runs (one nested inside the other here, the same
    process-level effect a true overlap would have) never share a file -- each model id gets
    its own subdirectory."""
    seen: list[Path] = []

    def outer_runner() -> int:
        seen.append(gate.RESULTS_PATH)

        def inner_runner() -> int:
            seen.append(gate.RESULTS_PATH)
            return 0

        exam_gate.run_model_exam(_entry(id="candidate-b"), runner=inner_runner)
        seen.append(gate.RESULTS_PATH)  # back to candidate-a's own path, not candidate-b's
        return 0

    exam_gate.run_model_exam(_entry(id="candidate-a"), runner=outer_runner)

    assert seen[0] != seen[1]
    assert seen[0] == seen[2]


def test_candidate_model_id_with_unsafe_filesystem_characters_is_sanitised() -> None:
    seen: dict[str, Path] = {}

    def runner() -> int:
        seen["results"] = gate.RESULTS_PATH
        return 0

    exam_gate.run_model_exam(_entry(id="weird/../id:v2"), runner=runner)

    candidates_dir = gate.EVAL_DIR / "candidates"
    assert candidates_dir in seen["results"].parents
    assert ".." not in seen["results"].relative_to(candidates_dir).parts


# --- apply_exam_outcome: retire-on-fail, never-auto-re-enable-on-pass ------------------------


def test_a_failed_exam_retires_the_model_and_records_an_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    switch_calls: list[dict[str, object]] = []
    alert_calls: list[dict[str, object]] = []
    monkeypatch.setattr(exam_gate, "set_switch", lambda session, **kw: switch_calls.append(kw))
    monkeypatch.setattr(
        exam_gate, "record_security_event", lambda session, **kw: alert_calls.append(kw)
    )

    outcome = exam_gate.ExamOutcome(model_id="m1", passed=False, exit_code=1)
    exam_gate.apply_exam_outcome(
        object(),  # type: ignore[arg-type]
        outcome,
        report="public exam report",
        exam_date="2026-12-23",
    )

    assert len(switch_calls) == 1
    assert switch_calls[0]["switch_id"] == "models:retire:m1"
    assert switch_calls[0]["category"] == "models"
    assert switch_calls[0]["mode"] == "on"
    assert switch_calls[0]["admin_user_id"] is None

    assert len(alert_calls) == 1
    assert alert_calls[0]["kind"] == exam_gate.EXAM_FAILED_KIND
    assert "m1" in alert_calls[0]["dedup_key"]


def test_a_passed_exam_never_touches_the_switch_or_records_an_alert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(exam_gate, "set_switch", lambda *a, **kw: calls.append("set_switch"))
    monkeypatch.setattr(
        exam_gate, "record_security_event", lambda *a, **kw: calls.append("record_security_event")
    )

    outcome = exam_gate.ExamOutcome(model_id="m1", passed=True, exit_code=0)
    exam_gate.apply_exam_outcome(object(), outcome, report="r", exam_date="2026-12-23")  # type: ignore[arg-type]

    assert calls == []
