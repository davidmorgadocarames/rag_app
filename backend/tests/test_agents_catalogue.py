"""Unit tests for the loop-limit catalogue and for the user-facing task catalogue
(``rag_app.agents.catalogue`` / ``rag_app.agents.task_specs``)."""

from __future__ import annotations

import pytest

from rag_app.agents.catalogue import HARD_CAP, max_rounds_for
from rag_app.agents.registry import DEMO_DEPARTMENT
from rag_app.agents.task_specs import (
    CHANGE_REPORT,
    STACK_CHECKLIST,
    STUDY_NOTES,
    TASK_KINDS,
    TASK_SPECS,
    THREAT_MODEL,
    TaskSpecError,
    effective_tools,
    validate_task_specs,
    wrap_task_input,
)
from rag_app.agents.tools import VERIFY_CONTENT_AGAINST_CORPUS


def test_default_task_kind_gets_three_rounds() -> None:
    assert max_rounds_for("artifact_request") == 3


def test_quick_task_kind_gets_two_rounds() -> None:
    # "study_notes" is the one real quick kind -- the old "quick_task" placeholder is gone
    # (see rag_app.agents.task_specs). "stack_checklist" now carries per-item citations to
    # verify, so it gets the default rounds like every other task kind.
    assert max_rounds_for("study_notes") == 2
    assert max_rounds_for("stack_checklist") == 3


def test_code_fix_gets_four_rounds() -> None:
    assert max_rounds_for("code_fix") == 4


def test_hard_cap_is_never_exceeded_even_for_code_fix() -> None:
    assert max_rounds_for("code_fix") <= HARD_CAP


def test_an_unknown_task_kind_falls_back_to_the_default() -> None:
    assert max_rounds_for("some_future_task_kind") == 3


# --- the user-facing task catalogue (rag_app.agents.task_specs) -------------------------


def test_all_four_task_types_exist_and_validate() -> None:
    assert set(TASK_KINDS) == {STUDY_NOTES, CHANGE_REPORT, STACK_CHECKLIST, THREAT_MODEL}
    assert set(TASK_SPECS) == set(TASK_KINDS)
    validate_task_specs()  # must not raise


@pytest.mark.parametrize("task_kind", [STUDY_NOTES, CHANGE_REPORT, STACK_CHECKLIST, THREAT_MODEL])
def test_every_task_kind_maps_to_a_max_rounds_value_within_the_hard_cap(task_kind: str) -> None:
    assert 1 <= max_rounds_for(task_kind) <= HARD_CAP


def test_checklist_and_threat_model_expose_the_citation_slot() -> None:
    assert TASK_SPECS[STACK_CHECKLIST].citation_field == "cwe_kev_refs"
    assert TASK_SPECS[THREAT_MODEL].citation_field == "capec_refs"
    assert TASK_SPECS[STACK_CHECKLIST].citation_field in TASK_SPECS[STACK_CHECKLIST].output_fields
    assert TASK_SPECS[THREAT_MODEL].citation_field in TASK_SPECS[THREAT_MODEL].output_fields


def test_study_notes_and_change_report_carry_no_citation_slot() -> None:
    assert TASK_SPECS[STUDY_NOTES].citation_field is None
    assert TASK_SPECS[CHANGE_REPORT].citation_field is None


def test_a_task_spec_with_a_duplicate_input_field_is_rejected() -> None:
    from dataclasses import replace

    broken = {STUDY_NOTES: replace(TASK_SPECS[STUDY_NOTES], input_fields=("topic", "topic"))}
    with pytest.raises(TaskSpecError):
        validate_task_specs(broken)


def test_a_task_spec_naming_an_unregistered_tool_is_rejected() -> None:
    from dataclasses import replace

    broken = {STUDY_NOTES: replace(TASK_SPECS[STUDY_NOTES], allowed_tools=("not_a_real_tool",))}
    with pytest.raises(TaskSpecError):
        validate_task_specs(broken)


def test_a_task_spec_citing_a_field_outside_output_fields_is_rejected() -> None:
    from dataclasses import replace

    broken = {
        STACK_CHECKLIST: replace(TASK_SPECS[STACK_CHECKLIST], citation_field="not_an_output_field")
    }
    with pytest.raises(TaskSpecError):
        validate_task_specs(broken)


def test_wrap_task_input_wraps_every_value_as_untrusted_data() -> None:
    wrapped = wrap_task_input(STUDY_NOTES, {"topic": "sql injection"})
    assert wrapped["topic"].startswith("<<<study_notes:topic>>>")
    assert "sql injection" in wrapped["topic"]
    assert wrapped["topic"].endswith("<<<END study_notes:topic>>>")


def test_wrap_task_input_rejects_a_stray_or_missing_input_key() -> None:
    with pytest.raises(TaskSpecError):
        wrap_task_input(STUDY_NOTES, {"topic": "x", "extra": "y"})
    with pytest.raises(TaskSpecError):
        wrap_task_input(STUDY_NOTES, {})


def test_wrap_task_input_rejects_an_unknown_task_kind() -> None:
    with pytest.raises(TaskSpecError):
        wrap_task_input("not_a_real_task_kind", {})


def test_wrap_task_input_rejects_a_non_string_value() -> None:
    with pytest.raises(TaskSpecError):
        wrap_task_input(STUDY_NOTES, {"topic": 123})  # type: ignore[dict-item]


# --- tool allow-list composition (task-kind list vs per-request list) -------------------


def test_a_task_spec_naming_a_tool_outside_the_per_request_allow_list_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import rag_app.agents.task_specs as task_specs_mod

    # VERIFY_CONTENT_AGAINST_CORPUS is today visible in the general (no-department)
    # artifact-request row, so threat_model's own use of it is valid -- simulate a
    # narrower general row (e.g. a future row change) to prove the composition check
    # catches a task kind that would then name a tool outside it.
    monkeypatch.setattr(
        task_specs_mod, "build_allow_list", lambda *a, **k: (TASK_SPECS[STUDY_NOTES].allowed_tools)
    )
    with pytest.raises(TaskSpecError):
        validate_task_specs()


def test_effective_tools_narrows_but_never_widens_the_task_kinds_own_list() -> None:
    # threat_model's own allow-list includes VERIFY_CONTENT_AGAINST_CORPUS (simple=False);
    # the demo department's per-request row only ever names simple=True tools, so the demo
    # department must never get to call it even though the task kind names it.
    general = effective_tools(THREAT_MODEL)
    demo = effective_tools(THREAT_MODEL, DEMO_DEPARTMENT)
    assert VERIFY_CONTENT_AGAINST_CORPUS in general
    assert VERIFY_CONTENT_AGAINST_CORPUS not in demo
    # Narrowing only: the demo list is always a subset of both the task's own list and the
    # general (no-department) effective list -- never a tool outside either.
    assert set(demo) <= set(general) <= set(TASK_SPECS[THREAT_MODEL].allowed_tools)
