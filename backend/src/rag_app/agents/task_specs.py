"""T17.0 task catalogue (T17.0.1/T17.0.2/T17.0.3, block 17-tasks, DEC-177) -- the four
user-facing agent task types: study notes, a 2021-vs-2025 change report, a stack checklist,
a threat model draft. DATA, not code: this module names, for each task kind, its input/
output schema, its acceptance criteria, its read-only tool allow-list (DEC-153 H1
per-task-kind lists, drawn from :mod:`rag_app.agents.tools`'s single registry) and -- for
the stack checklist and the threat model only -- a typed citation slot a LATER block
(T19.4.2, 19-C1) fills with real data (checklist -> CWE/KEV refs, threat model -> CAPEC
refs). **No record tools and no CWE/CAPEC data are added here** -- the citation slot's
example value in the golden tasks is an empty list, not invented content.

Loop limits (DEC-092 C1) stay in :mod:`rag_app.agents.catalogue`, which this module reads
from (never the reverse, to avoid a cycle): ``study_notes``/``stack_checklist`` are quick
tasks (2 rounds -- bounded summarisation/cross-referencing); ``change_report``/
``threat_model`` get the default 3 rounds (synthesis across two corpus versions, or a
threat list with mitigations, has more to rework).

Untrusted-data handling (T15.4.1): :func:`wrap_task_input` wraps every free-text input value
with :func:`rag_app.guardrails.wrap_untrusted` before a future writer/researcher step ever
sees it -- the same contract every other user-supplied text in this codebase follows.

17-G / 19-C1 reference a task kind by its string constant only (``STUDY_NOTES`` etc.).
Nothing here is reachable from a live request yet (X13 dormant -- see the ADR): the router
does not emit the ``artifact_request`` intent and no job worker loads :data:`TASK_SPECS`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rag_app.agents.catalogue import HARD_CAP, max_rounds_for
from rag_app.agents.tools import (
    COMPARE_CORPUS_VERSIONS,
    GET_DOCUMENT_SECTION,
    SEARCH_CORPUS,
    TOOL_SPECS,
    VERIFY_CONTENT_AGAINST_CORPUS,
)
from rag_app.guardrails import wrap_untrusted

STUDY_NOTES = "study_notes"
CHANGE_REPORT = "change_report"
STACK_CHECKLIST = "stack_checklist"
THREAT_MODEL = "threat_model"

TASK_KINDS: tuple[str, ...] = (STUDY_NOTES, CHANGE_REPORT, STACK_CHECKLIST, THREAT_MODEL)

# Per-task-kind allow-list cap (DEC-153 H1). Deliberately its own constant, not an import of
# rag_app.agents.registry.MAX_VISIBLE_TOOLS: that one bounds a per-REQUEST allow-list (built
# from router intent x department); this one bounds a per-TASK-KIND policy. Both happen to
# be 5 today; importing one from the other would wire two independent policies together.
MAX_TOOLS_PER_TASK = 5


class TaskSpecError(ValueError):
    """A ``TASK_SPECS``/golden-task entry breaks an invariant (raised at import time, or by
    :func:`load_golden_tasks` for a golden-task file)."""


@dataclass(frozen=True)
class TaskSpec:
    """One T17.0 task type. ``citation_field`` is the typed slot T19.4.2 fills; ``None`` for
    the two task kinds that cite nothing."""

    task_kind: str
    input_fields: tuple[str, ...]
    output_fields: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    citation_field: str | None = None


TASK_SPECS: dict[str, TaskSpec] = {
    STUDY_NOTES: TaskSpec(
        task_kind=STUDY_NOTES,
        input_fields=("topic",),
        output_fields=("summary", "key_points", "sources"),
        acceptance_criteria=(
            "every key point cites at least one corpus source",
            "the summary stays within the requested topic",
        ),
        allowed_tools=(SEARCH_CORPUS, GET_DOCUMENT_SECTION),
    ),
    CHANGE_REPORT: TaskSpec(
        task_kind=CHANGE_REPORT,
        input_fields=("topic", "document_slug"),
        output_fields=("summary", "changes", "sources"),
        acceptance_criteria=(
            "every listed change names both the 2021 and the 2025 wording",
            "a line with no textual difference between versions is not listed as a change",
        ),
        allowed_tools=(COMPARE_CORPUS_VERSIONS, GET_DOCUMENT_SECTION),
    ),
    STACK_CHECKLIST: TaskSpec(
        task_kind=STACK_CHECKLIST,
        input_fields=("stack_description",),
        output_fields=("summary", "checklist_items", "cwe_kev_refs", "sources"),
        acceptance_criteria=(
            "every checklist item names the stack component it applies to",
            "every checklist item cites at least one corpus source",
        ),
        allowed_tools=(SEARCH_CORPUS, GET_DOCUMENT_SECTION),
        citation_field="cwe_kev_refs",
    ),
    THREAT_MODEL: TaskSpec(
        task_kind=THREAT_MODEL,
        input_fields=("system_description",),
        output_fields=("summary", "threats", "capec_refs", "sources"),
        acceptance_criteria=(
            "every threat names an affected asset and a mitigation",
            "every threat cites at least one corpus source",
        ),
        allowed_tools=(SEARCH_CORPUS, GET_DOCUMENT_SECTION, VERIFY_CONTENT_AGAINST_CORPUS),
        citation_field="capec_refs",
    ),
}


def _non_empty_unique(values: tuple[str, ...]) -> bool:
    return bool(values) and all(values) and len(set(values)) == len(values)


def validate_task_specs(specs: dict[str, TaskSpec] | None = None) -> None:
    """Runs at import time; raises :class:`TaskSpecError` when an invariant breaks. Never
    trims or fixes up an entry -- same "raise, don't repair" convention as
    :func:`rag_app.agents.registry.validate_registry`."""
    specs = TASK_SPECS if specs is None else specs
    for task_kind, spec in specs.items():
        label = f"task kind {task_kind!r}"
        if spec.task_kind != task_kind:
            raise TaskSpecError(f"{label}: dict key does not match TaskSpec.task_kind")
        if not _non_empty_unique(spec.input_fields):
            raise TaskSpecError(f"{label}: input_fields must be non-empty, unique names")
        if not _non_empty_unique(spec.output_fields):
            raise TaskSpecError(f"{label}: output_fields must be non-empty, unique names")
        if not spec.acceptance_criteria or any(not c for c in spec.acceptance_criteria):
            raise TaskSpecError(f"{label}: acceptance_criteria must be non-empty strings")
        if not _non_empty_unique(spec.allowed_tools):
            raise TaskSpecError(f"{label}: allowed_tools must be non-empty, unique names")
        unknown_tools = [t for t in spec.allowed_tools if t not in TOOL_SPECS]
        if unknown_tools:
            raise TaskSpecError(f"{label}: allowed_tools names unregistered tools {unknown_tools}")
        if len(spec.allowed_tools) > MAX_TOOLS_PER_TASK:
            raise TaskSpecError(
                f"{label}: {len(spec.allowed_tools)} tools exceeds the cap {MAX_TOOLS_PER_TASK}"
            )
        if max_rounds_for(task_kind) > HARD_CAP:
            # Unreachable given catalogue.max_rounds_for's own clamp -- kept as defence in
            # depth so a future catalogue change cannot silently raise this type's cap.
            raise TaskSpecError(f"{label}: max_rounds exceeds HARD_CAP")
        if spec.citation_field is not None and spec.citation_field not in spec.output_fields:
            raise TaskSpecError(f"{label}: citation_field must be one of output_fields")


validate_task_specs()


def wrap_task_input(task_kind: str, raw_input: dict[str, str]) -> dict[str, str]:
    """Wraps every input value as untrusted data (T15.4.1) before a future writer/researcher
    step ever sees it. Fails closed: ``raw_input``'s keys must match the task's
    ``input_fields`` exactly -- a stray or missing key is never silently forwarded."""
    spec = TASK_SPECS.get(task_kind)
    if spec is None:
        raise TaskSpecError(f"unknown task_kind {task_kind!r}")
    if set(raw_input) != set(spec.input_fields):
        raise TaskSpecError(
            f"{task_kind!r}: input keys {sorted(raw_input)} must match the spec's "
            f"{sorted(spec.input_fields)}"
        )
    return {
        field: wrap_untrusted(f"{task_kind}:{field}", value) for field, value in raw_input.items()
    }


_GOLDEN_TASK_KEYS = {"id", "task_kind", "input", "expected_output"}


def validate_golden_task(task: dict[str, Any], specs: dict[str, TaskSpec] | None = None) -> None:
    """One golden-task item validates against its ``task_kind``'s :class:`TaskSpec` (the
    §17.0 gate line): exact key sets for ``input``/``expected_output``, non-empty values,
    and -- for the citation field only -- a list (possibly empty: no CWE/CAPEC data lives in
    this block, see the module docstring)."""
    specs = TASK_SPECS if specs is None else specs
    missing = _GOLDEN_TASK_KEYS - set(task)
    if missing:
        raise TaskSpecError(f"golden task missing keys {sorted(missing)}")
    extra = set(task) - _GOLDEN_TASK_KEYS
    if extra:
        raise TaskSpecError(f"golden task has unexpected keys {sorted(extra)}")
    task_id = task["id"]
    if not isinstance(task_id, str) or not task_id:
        raise TaskSpecError("golden task id must be a non-empty string")
    task_kind = task["task_kind"]
    spec = specs.get(task_kind)
    if spec is None:
        raise TaskSpecError(f"{task_id!r}: unknown task_kind {task_kind!r}")
    raw_input = task["input"]
    if not isinstance(raw_input, dict) or set(raw_input) != set(spec.input_fields):
        raise TaskSpecError(f"{task_id!r}: input keys must be exactly {sorted(spec.input_fields)}")
    for field, value in raw_input.items():
        if not isinstance(value, str) or not value:
            raise TaskSpecError(f"{task_id!r}: input field {field!r} must be a non-empty string")
    output = task["expected_output"]
    if not isinstance(output, dict) or set(output) != set(spec.output_fields):
        raise TaskSpecError(
            f"{task_id!r}: expected_output keys must be exactly {sorted(spec.output_fields)}"
        )
    for field, value in output.items():
        if field == spec.citation_field:
            if not isinstance(value, list):
                raise TaskSpecError(f"{task_id!r}: citation field {field!r} must be a list")
            continue
        if isinstance(value, list):
            if not value:
                raise TaskSpecError(f"{task_id!r}: output field {field!r} list must be non-empty")
        elif not isinstance(value, str) or not value:
            raise TaskSpecError(
                f"{task_id!r}: output field {field!r} must be a non-empty string or list"
            )


def load_golden_tasks(path: Path) -> list[dict[str, Any]]:
    """Loads + validates every item of an agent-golden-tasks JSON file (schema
    ``{"schema_version": 1, "items": [...]}``), raising :class:`TaskSpecError` on the first
    invalid item or a duplicate id."""
    data = json.loads(path.read_text(encoding="utf-8"))
    items: list[dict[str, Any]] = data["items"] if isinstance(data, dict) else data
    seen_ids: set[str] = set()
    for item in items:
        validate_golden_task(item)
        if item["id"] in seen_ids:
            raise TaskSpecError(f"duplicate golden task id {item['id']!r}")
        seen_ids.add(item["id"])
    return items
