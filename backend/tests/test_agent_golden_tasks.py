"""``backend/eval/agent_golden_tasks.json`` has >= 3 golden tasks per user-facing agent
task kind and every item validates against its ``task_kind``'s
:class:`rag_app.agents.task_specs.TaskSpec`.

These golden tasks are DRAFTS written by the implementing agent; the user reviews them
before this work is considered final (no invented answers)."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from rag_app.agents.task_specs import (
    TASK_KINDS,
    TASK_SPECS,
    TaskSpecError,
    load_golden_tasks,
    validate_golden_task,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
GOLDEN_TASKS_PATH = REPO_ROOT / "backend" / "eval" / "agent_golden_tasks.json"


def test_the_file_exists_and_loads() -> None:
    items = load_golden_tasks(GOLDEN_TASKS_PATH)
    assert items


def test_every_task_kind_has_at_least_three_golden_tasks() -> None:
    items = load_golden_tasks(GOLDEN_TASKS_PATH)
    counts = Counter(item["task_kind"] for item in items)
    for task_kind in TASK_KINDS:
        assert counts[task_kind] >= 3, f"{task_kind!r} has only {counts[task_kind]} golden tasks"


def test_every_golden_task_id_is_unique() -> None:
    items = load_golden_tasks(GOLDEN_TASKS_PATH)
    ids = [item["id"] for item in items]
    assert len(ids) == len(set(ids))


def test_checklist_and_threat_model_items_carry_the_citation_field_as_a_list() -> None:
    items = load_golden_tasks(GOLDEN_TASKS_PATH)
    for item in items:
        if item["task_kind"] == "stack_checklist":
            assert isinstance(item["expected_output"]["cwe_kev_refs"], list)
        if item["task_kind"] == "threat_model":
            assert isinstance(item["expected_output"]["capec_refs"], list)


def test_every_cited_field_element_is_a_checkable_text_plus_sources_object() -> None:
    # A plain string gave no per-item citation a schema check could fail. Every element
    # of a cited_fields list is a {text, sources} object with a non-empty sources list --
    # the shape, not just the acceptance-criteria wording, now enforces "every <item>
    # cites at least one corpus source".
    items = load_golden_tasks(GOLDEN_TASKS_PATH)
    for item in items:
        spec = TASK_SPECS[item["task_kind"]]
        for field in spec.cited_fields:
            for element in item["expected_output"][field]:
                assert set(element) == {"text", "sources"}
                assert isinstance(element["text"], str) and element["text"]
                assert isinstance(element["sources"], list) and element["sources"]


def test_a_golden_task_missing_a_required_key_is_rejected() -> None:
    broken = {"id": "x", "task_kind": "study_notes", "input": {"topic": "x"}}
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


def test_a_golden_task_with_an_input_key_outside_its_task_kinds_spec_is_rejected() -> None:
    broken = {
        "id": "x",
        "task_kind": "study_notes",
        "input": {"topic": "x", "stray_field": "y"},
        "expected_output": {
            "summary": "s",
            "key_points": [{"text": "k", "sources": ["s"]}],
            "sources": ["s"],
        },
    }
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


def test_a_golden_task_with_a_cited_field_element_missing_sources_is_rejected() -> None:
    broken = {
        "id": "x",
        "task_kind": "study_notes",
        "input": {"topic": "x"},
        "expected_output": {
            "summary": "s",
            "key_points": ["a plain string, not a {text, sources} object"],
            "sources": ["s"],
        },
    }
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


def _valid_stack_checklist_task(cwe_kev_refs: list[str]) -> dict[str, Any]:
    return {
        "id": "x",
        "task_kind": "stack_checklist",
        "input": {"stack_description": "x"},
        "expected_output": {
            "summary": "s",
            "checklist_items": [{"text": "k", "sources": ["s"]}],
            "cwe_kev_refs": cwe_kev_refs,
            "sources": ["s"],
        },
    }


def test_a_citation_field_ref_not_matching_its_id_pattern_is_rejected() -> None:
    # The typed CWE slot must hold an id shape, never free text describing the weakness.
    with pytest.raises(TaskSpecError):
        validate_golden_task(_valid_stack_checklist_task(["a weak password hash"]))


def test_a_citation_field_ref_matching_its_id_pattern_is_accepted() -> None:
    validate_golden_task(_valid_stack_checklist_task(["CWE-521"]))


def test_a_golden_task_for_an_unknown_task_kind_is_rejected() -> None:
    broken = {
        "id": "x",
        "task_kind": "not_a_real_task_kind",
        "input": {},
        "expected_output": {},
    }
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


def test_load_golden_tasks_rejects_a_duplicate_id(tmp_path: Path) -> None:
    item = {
        "id": "dup",
        "task_kind": "study_notes",
        "input": {"topic": "x"},
        "expected_output": {
            "summary": "s",
            "key_points": [{"text": "k", "sources": ["s"]}],
            "sources": ["s"],
        },
    }
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(json.dumps({"items": [item, item]}), encoding="utf-8")
    with pytest.raises(TaskSpecError):
        load_golden_tasks(dup_path)
