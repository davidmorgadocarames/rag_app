"""The per-model exam runner: pure unit level, no DB and no live model -- every
call into ``rag_app.switches.store``/``rag_app.alerts.events`` is monkeypatched so this file
only checks ``rag_app.models_catalog.exam_gate``'s own logic (env override, pass/fail
mapping, retire-on-fail, never-auto-re-enable-on-pass).

The literal done-when: a failed exam against a catalogue-pinned model flips it off (the
switch) and records an alert; a passed exam never touches the switch either way.
"""

from __future__ import annotations

import os

import pytest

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
