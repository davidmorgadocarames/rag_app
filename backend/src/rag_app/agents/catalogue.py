"""T17.1.2 loop-limit catalogue (DEC-092 C1) -- DATA, not code: how many writer/reviewer
rounds a task kind gets before the orchestrator gives up.

This is NOT the user-facing task catalogue (study notes / 2021-vs-2025 report / stack
checklist / threat model) -- see :mod:`rag_app.agents.task_specs`. This module
only holds the coarse ``task_kind -> max_rounds`` policy T17.1.2 and T20.2.1 (``code_fix``)
attach their own loop to; a future block adding a
genuinely new task kind only needs an entry here (``QUICK_TASK_KINDS`` membership or the
``code_fix`` special case), never a change to :mod:`rag_app.agents.graph`'s loop logic.
"""

from __future__ import annotations

# DEC-092 C1: 3 default, 2 for a quick task, 4 only for `code_fix`, hard cap 4 (always wins,
# even if a future catalogue entry mistakenly asks for more).
DEFAULT_MAX_ROUNDS = 3
QUICK_MAX_ROUNDS = 2
CODE_FIX_MAX_ROUNDS = 4
HARD_CAP = 4

CODE_FIX_TASK_KIND = "code_fix"

# The one task kind bounded enough to need only 2 rounds -- "study_notes" (bounded
# summarisation). Literal string, not an import of `rag_app.agents.task_specs`'s constant
# of the same name: task_specs depends on this module (it calls max_rounds_for), so the
# reverse import would be a cycle.
# "stack_checklist" also gets per-item citations to verify now, so -- same as
# "artifact_request"/"change_report"/"threat_model" and any other task kind -- it falls
# back to DEFAULT_MAX_ROUNDS.
QUICK_TASK_KINDS: frozenset[str] = frozenset({"study_notes"})


def max_rounds_for(task_kind: str) -> int:
    """DEC-092 C1's policy for ``task_kind``, clamped to :data:`HARD_CAP`."""
    if task_kind == CODE_FIX_TASK_KIND:
        rounds = CODE_FIX_MAX_ROUNDS
    elif task_kind in QUICK_TASK_KINDS:
        rounds = QUICK_MAX_ROUNDS
    else:
        rounds = DEFAULT_MAX_ROUNDS
    return min(rounds, HARD_CAP)
