"""The user-facing agent task catalogue -- the four task types: study notes, a
change report between two document editions, a stack checklist, a threat model draft.
DATA, not code: this module names, for each task kind, its input/output schema, its
acceptance criteria, its read-only tool allow-list (per-task-kind lists, drawn from
:mod:`rag_app.agents.tools`'s single registry, and checked against the per-request
allow-list below) and -- for the stack checklist and the threat model only -- a typed
citation slot a LATER piece of work fills with real data (checklist -> CWE refs matching
``CWE-<digits>``, threat model -> CAPEC refs matching ``CAPEC-<digits>``, enforced by
``TaskSpec.citation_id_pattern`` so that later work cannot fill the slot with free text).
**No record tools and no CWE/CAPEC data are added here** -- the citation slot's example
value in the golden tasks is an empty list, not invented content.

**Tool allow-list composition:** a task kind's ``allowed_tools`` is checked against
:func:`rag_app.agents.registry.build_allow_list`'s general (no-department) row for the
artifact-request intent -- the task-kind list may never name a tool outside that row.
The list a given REQUEST actually gets to call is the intersection of the two
(:func:`effective_tools`): the task-kind list narrowed further by the requesting
department's own row (e.g. the demo department's narrower row) -- narrowing only, never
widening either list.

**Citation element shape:** the four per-item-cited output fields (``key_points``,
``changes``, ``checklist_items``, ``threats``) are lists of ``{"text": str, "sources":
[str, ...]}`` objects, never plain strings -- so "every <item> cites at least one corpus
source" is a shape a schema check can fail, not just a sentence in the criteria list. The
top-level ``sources`` field stays a flat list (the union of every item's sources), for a
quick at-a-glance citation list.

Loop limits stay in :mod:`rag_app.agents.catalogue`, which this module reads from (never
the reverse, to avoid a cycle): ``study_notes`` is the one quick task (2 rounds --
bounded summarisation); ``change_report``/``stack_checklist``/``threat_model`` get the
default 3 rounds (synthesis across two document editions, cross-referencing a stack with
per-item citations, or a threat list with mitigations, all have more to rework).

Untrusted-data handling: :func:`wrap_task_input` wraps every free-text input value with
:func:`rag_app.guardrails.wrap_untrusted` before a future writer/researcher step ever sees
it -- the same contract every other user-supplied text in this codebase follows. Every
input value must be a string; a non-string value is rejected rather than forwarded
unwrapped.

Later agent-orchestrator and record-tool work references a task kind by its string
constant only (``STUDY_NOTES`` etc.). Nothing here is reachable from a live request yet
(dormant by design -- see the ADR): the router does not emit the ``artifact_request``
intent and no job worker loads :data:`TASK_SPECS`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rag_app.agents.catalogue import HARD_CAP, max_rounds_for
from rag_app.agents.registry import ARTIFACT_REQUEST_INTENT, build_allow_list
from rag_app.agents.tools import (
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

# Per-task-kind allow-list cap. Deliberately its own constant, not an import of
# rag_app.agents.registry.MAX_VISIBLE_TOOLS: that one bounds a per-REQUEST allow-list (built
# from router intent x department); this one bounds a per-TASK-KIND policy. Both happen to
# be 5 today; importing one from the other would wire two independent policies together.
MAX_TOOLS_PER_TASK = 5

# The shape every per-item-cited output element must have (see the module docstring).
CITATION_ELEMENT_KEYS = frozenset({"text", "sources"})

# The id shape the typed CWE/CAPEC citation slot must hold once a later piece of work
# fills it -- a plain "CWE-79"-style id, never free text describing the weakness.
CWE_REF_PATTERN = re.compile(r"^CWE-\d+$")
CAPEC_REF_PATTERN = re.compile(r"^CAPEC-\d+$")


class TaskSpecError(ValueError):
    """A ``TASK_SPECS``/golden-task entry breaks an invariant (raised at import time, or by
    :func:`load_golden_tasks` for a golden-task file)."""


@dataclass(frozen=True)
class TaskSpec:
    """One user-facing task type. ``citation_field`` is the typed CWE/CAPEC slot a later
    piece of work fills; ``None`` for the two task kinds that have no such slot.
    ``citation_id_pattern`` is the id shape every element of ``citation_field`` must match
    once filled (e.g. :data:`CWE_REF_PATTERN`) -- ``None`` only when ``citation_field`` is
    also ``None``. ``cited_fields`` names the output fields whose elements must carry
    their own per-item ``sources`` (see :data:`CITATION_ELEMENT_KEYS`)."""

    task_kind: str
    input_fields: tuple[str, ...]
    output_fields: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    citation_field: str | None = None
    citation_id_pattern: re.Pattern[str] | None = None
    cited_fields: tuple[str, ...] = ()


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
        cited_fields=("key_points",),
    ),
    CHANGE_REPORT: TaskSpec(
        task_kind=CHANGE_REPORT,
        input_fields=("topic", "from_document", "to_document"),
        output_fields=("summary", "changes", "sources"),
        acceptance_criteria=(
            "every listed change names concrete wording found in both from_document and "
            "to_document",
            "a line with no textual difference between the two documents is not listed as "
            "a change",
            "every listed change cites at least one corpus source",
        ),
        allowed_tools=(SEARCH_CORPUS, GET_DOCUMENT_SECTION),
        cited_fields=("changes",),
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
        citation_id_pattern=CWE_REF_PATTERN,
        cited_fields=("checklist_items",),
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
        citation_id_pattern=CAPEC_REF_PATTERN,
        cited_fields=("threats",),
    ),
}


def _non_empty_unique(values: tuple[str, ...]) -> bool:
    return bool(values) and all(values) and len(set(values)) == len(values)


def validate_task_specs(specs: dict[str, TaskSpec] | None = None) -> None:
    """Runs at import time; raises :class:`TaskSpecError` when an invariant breaks. Never
    trims or fixes up an entry -- same "raise, don't repair" convention as
    :func:`rag_app.agents.registry.validate_registry`."""
    specs = TASK_SPECS if specs is None else specs
    general_allow_list = set(build_allow_list(ARTIFACT_REQUEST_INTENT))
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
        # A task kind may only narrow the general per-request allow-list, never add a tool
        # the router would never hand it in the first place (one allow-list composition,
        # stated once here rather than left to whatever later code calls effective_tools).
        not_visible = [t for t in spec.allowed_tools if t not in general_allow_list]
        if not_visible:
            raise TaskSpecError(
                f"{label}: allowed_tools names tools outside the per-request allow-list "
                f"{not_visible}"
            )
        if max_rounds_for(task_kind) > HARD_CAP:
            # Unreachable given catalogue.max_rounds_for's own clamp -- kept as defence in
            # depth so a future catalogue change cannot silently raise this type's cap.
            raise TaskSpecError(f"{label}: max_rounds exceeds HARD_CAP")
        if spec.citation_field is not None and spec.citation_field not in spec.output_fields:
            raise TaskSpecError(f"{label}: citation_field must be one of output_fields")
        if (spec.citation_field is None) != (spec.citation_id_pattern is None):
            raise TaskSpecError(
                f"{label}: citation_field and citation_id_pattern must be set together"
            )
        unknown_cited = [f for f in spec.cited_fields if f not in spec.output_fields]
        if unknown_cited:
            raise TaskSpecError(f"{label}: cited_fields names fields outside output_fields")


validate_task_specs()


def effective_tools(task_kind: str, department: str | None = None) -> tuple[str, ...]:
    """The tools one real request may actually call: ``task_kind``'s own allow-list
    narrowed by the requesting department's per-request allow-list
    (:func:`rag_app.agents.registry.build_allow_list`) -- an intersection, in the task
    kind's own order. Never adds a tool to either side; a department whose row forbids a
    tool the task kind names (e.g. the demo department and a non-simple tool) never gets
    to call it."""
    spec = TASK_SPECS.get(task_kind)
    if spec is None:
        raise TaskSpecError(f"unknown task_kind {task_kind!r}")
    per_request = set(build_allow_list(ARTIFACT_REQUEST_INTENT, department))
    return tuple(t for t in spec.allowed_tools if t in per_request)


def wrap_task_input(task_kind: str, raw_input: dict[str, str]) -> dict[str, str]:
    """Wraps every input value as untrusted data before a future writer/researcher step ever
    sees it. Fails closed: ``raw_input``'s keys must match the task's ``input_fields``
    exactly -- a stray or missing key is never silently forwarded -- and every value must
    be a string; a non-string value (an int, a list, ``None``...) is rejected rather than
    reaching :func:`rag_app.guardrails.wrap_untrusted` unwrapped."""
    spec = TASK_SPECS.get(task_kind)
    if spec is None:
        raise TaskSpecError(f"unknown task_kind {task_kind!r}")
    if set(raw_input) != set(spec.input_fields):
        raise TaskSpecError(
            f"{task_kind!r}: input keys {sorted(raw_input)} must match the spec's "
            f"{sorted(spec.input_fields)}"
        )
    non_str = [field for field, value in raw_input.items() if not isinstance(value, str)]
    if non_str:
        raise TaskSpecError(f"{task_kind!r}: input field(s) {sorted(non_str)} must be strings")
    return {
        field: wrap_untrusted(f"{task_kind}:{field}", value) for field, value in raw_input.items()
    }


_GOLDEN_TASK_KEYS = {"id", "task_kind", "input", "expected_output"}


def _is_citation_element(value: Any) -> bool:
    """One element of a per-item-cited output field: ``{"text": <non-empty str>,
    "sources": [<non-empty str>, ...]}``, nothing more, nothing less (see the module
    docstring)."""
    if not isinstance(value, dict) or set(value) != CITATION_ELEMENT_KEYS:
        return False
    text = value["text"]
    sources = value["sources"]
    if not isinstance(text, str) or not text:
        return False
    if not isinstance(sources, list) or not sources:
        return False
    return all(isinstance(s, str) and s for s in sources)


def validate_golden_task(task: dict[str, Any], specs: dict[str, TaskSpec] | None = None) -> None:
    """One golden-task item validates against its ``task_kind``'s :class:`TaskSpec` (the
    §17.0 gate line): exact key sets for ``input``/``expected_output``, non-empty values,
    a per-item citation element shape for every ``cited_fields`` entry, and -- for the
    citation field only -- a list (possibly empty: no CWE/CAPEC data lives in this block,
    see the module docstring)."""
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
            pattern = spec.citation_id_pattern
            bad_refs = [
                ref
                for ref in value
                if not (isinstance(ref, str) and pattern is not None and pattern.fullmatch(ref))
            ]
            if bad_refs:
                raise TaskSpecError(
                    f"{task_id!r}: citation field {field!r} has id(s) {bad_refs!r} not "
                    f"matching {pattern.pattern if pattern else '<no pattern>'!r}"
                )
            continue
        if field in spec.cited_fields:
            if not isinstance(value, list) or not value:
                raise TaskSpecError(f"{task_id!r}: cited field {field!r} must be a non-empty list")
            if not all(_is_citation_element(item) for item in value):
                raise TaskSpecError(
                    f"{task_id!r}: every element of {field!r} must be a "
                    '{"text": str, "sources": [str, ...]} object'
                )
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
