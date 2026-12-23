"""T17.0.2 (block 17-tasks, DEC-177): ``backend/eval/agent_golden_tasks.json`` has >= 3
golden tasks per T17.0 task kind and every item validates against its ``task_kind``'s
:class:`rag_app.agents.task_specs.TaskSpec` (the schema check the §17.0 gate line names).

These golden tasks are DRAFTS written by the implementing agent; the user reviews them
before the block closes (no invented answers) -- see the block file."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

from rag_app.agents.task_specs import (
    TASK_KINDS,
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


def test_a_golden_task_missing_a_required_key_is_rejected() -> None:
    broken = {"id": "x", "task_kind": "study_notes", "input": {"topic": "x"}}
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


def test_a_golden_task_with_an_input_key_outside_its_task_kinds_spec_is_rejected() -> None:
    broken = {
        "id": "x",
        "task_kind": "study_notes",
        "input": {"topic": "x", "stray_field": "y"},
        "expected_output": {"summary": "s", "key_points": ["k"], "sources": ["s"]},
    }
    with pytest.raises(TaskSpecError):
        validate_golden_task(broken)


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
        "expected_output": {"summary": "s", "key_points": ["k"], "sources": ["s"]},
    }
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(json.dumps({"items": [item, item]}), encoding="utf-8")
    with pytest.raises(TaskSpecError):
        load_golden_tasks(dup_path)
