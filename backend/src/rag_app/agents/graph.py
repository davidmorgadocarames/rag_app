"""T17.1.2 -- the orchestrator graph (planner -> researcher -> writer -> reviewer) and
T17.1.4's guardrails (allow-list enforcement via :mod:`rag_app.agents.registry`, max tool
calls, per-step timeout, budget-before-enqueue).

**T17.1.1 spike outcome (recorded here, full comparison in the ADR):** this graph is plain
Python, not LangGraph -- no Postgres checkpointer is built in this block (T17.1.5, a
different block, 17-C2, already owns that migration); a :class:`LoopResult`'s
``trajectory`` is the in-memory equivalent a future persistence layer serialises, never
plain user/answer text (same contract T17.1.6's tests check).

DEC-092 C1 loop limits: the writer/reviewer rework loop stops at
:func:`rag_app.agents.catalogue.max_rounds_for`'s cap, or earlier when a draft repeats
byte-for-byte ("no progress"). Exhaustion is an explicit `loop_limit` abstention
(`rag_app.abstention`, T15.19.3) -- never a generic error, never a result that looks
validated.

**M4 (security review 2026-12-22):** two fixes to this module. (1) :func:`research`'s
``limits.timeout_s`` used to be checked only BEFORE each call, so one call that itself ran
long had nothing to stop it -- each call now runs in a worker thread and the WAIT on it is
bounded by the remaining budget (``future.result(timeout=...)``), not just the gap between
calls. See the ADR for this approach's one disclosed boundary (the worker thread is not
actually cancelled on timeout; the shared pool caps how many such threads can be left
running, and refuses new calls once it is saturated). (2) :func:`research`'s tool output
used to be discarded -- :func:`run_agent_task` now threads it through to ``write_fn`` as
``research_context``.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import hashlib
import logging
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from rag_app.abstention import AbstentionReason, check_abstention_contract
from rag_app.agents.catalogue import max_rounds_for
from rag_app.agents.registry import call_tool
from rag_app.agents.tools import SEARCH_CORPUS, ToolContext

logger = logging.getLogger("rag_app.agents")

StepRole = Literal["planner", "researcher", "writer", "reviewer"]


@dataclass(frozen=True)
class AgentStep:
    """One trajectory step -- metadata only, NEVER plain user/draft text (T17.1.6's
    Done-when: "no plain user text in checkpoints"): role, round, tool names called, a
    draft hash, the reviewer's accept/reject decision."""

    role: StepRole
    round_no: int
    tool_calls: tuple[str, ...] = ()
    draft_hash: str | None = None
    accepted: bool | None = None


@dataclass(frozen=True)
class ReviewVerdict:
    accepted: bool
    critique: str | None = None


LoopStatus = Literal["accepted", "abstained"]


@dataclass(frozen=True)
class LoopResult:
    status: LoopStatus
    trajectory: tuple[AgentStep, ...]
    rounds_used: int
    draft: str | None = None
    abstention_reason: AbstentionReason | None = None


@dataclass(frozen=True)
class GraphLimits:
    """T17.1.4 guardrails enforced per research step (the loop's own round cap comes from
    the task catalogue, not here)."""

    max_tool_calls: int = 10
    timeout_s: float = 30.0


class StepBudgetExceededError(RuntimeError):
    """A research step asked for more tool calls, or ran longer, than `GraphLimits` allow."""


# M4 / DA-SAB-2: a timed-out tool call cannot be cancelled (Python threads are not
# interruptible), so its thread keeps running -- possibly holding a DB connection -- after
# the caller has given up on it. One small executor is shared per process and a slot is
# freed only when the worker thread ACTUALLY finishes, so repeated timeouts can never pile
# up more than this many orphaned threads: once every slot is taken, `research` refuses
# (fail closed) instead of starting another thread. The live caller (a future job worker)
# must use process/async cancellation instead -- see the ADR's disclosed boundary.
MAX_INFLIGHT_TOOL_CALLS = 4
_TOOL_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=MAX_INFLIGHT_TOOL_CALLS, thread_name_prefix="agent-tool"
)
_TOOL_SLOTS = threading.BoundedSemaphore(MAX_INFLIGHT_TOOL_CALLS)


def _submit_tool_call(*args: Any, **kwargs: Any) -> concurrent.futures.Future[str]:
    slots = _TOOL_SLOTS
    if not slots.acquire(blocking=False):
        raise StepBudgetExceededError("tool worker pool saturated by unfinished calls")
    try:
        # copy_context: the worker sees the caller's contextvars (e.g. the request's
        # TimingRecorder, rag_app.timing) instead of an empty context.
        future = _TOOL_POOL.submit(contextvars.copy_context().run, call_tool, *args, **kwargs)
    except BaseException:
        slots.release()
        raise
    future.add_done_callback(lambda _f: slots.release())
    return future


def _hash_draft(draft: str) -> str:
    return hashlib.sha256(draft.encode("utf-8")).hexdigest()


def plan_sub_queries(standalone_query: str, router_sub_queries: Sequence[str] | None) -> list[str]:
    """T17.1.2 planner step. Reuses the router's ``sub_queries`` (15.19 multi-request) when
    present; multi-request is not merged yet, so this falls back to the single standalone
    query -- the planner never splits a query on its own (DEC-094)."""
    if router_sub_queries:
        return list(router_sub_queries)
    return [standalone_query]


def check_budget_before_enqueue(estimated_tool_calls: int, budget_remaining: int) -> bool:
    """T17.1.4: "budget before enqueue" -- the caller (a future job-creation endpoint) must
    check this BEFORE a task ever starts, not discover the shortfall mid-run."""
    return estimated_tool_calls <= budget_remaining


def research(
    sub_queries: Sequence[str],
    allow_list: tuple[str, ...],
    ctx: ToolContext,
    limits: GraphLimits,
    *,
    started_at: float | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Researcher step (T17.1.2): calls ``search_corpus`` for each sub-query through
    :func:`rag_app.agents.registry.call_tool` (so an out-of-allow-list call refuses the SAME
    way an unknown tool does), stopping with :class:`StepBudgetExceededError` once
    ``limits.max_tool_calls`` is exceeded or ``limits.timeout_s`` is exceeded -- including
    DURING a single call (M4), not only checked before the next one starts: each call runs
    on the shared, bounded tool pool (:data:`MAX_INFLIGHT_TOOL_CALLS`) and the wait on it is
    bounded by the remaining budget; a saturated pool refuses with the same error.

    Returns ``(tool_names, tool_outputs)`` -- M4 fixed a bug where the second half was
    computed and then thrown away; the caller (:func:`run_agent_task`) feeds it to the
    writer."""
    started_at = started_at if started_at is not None else time.monotonic()
    tool_names: list[str] = []
    tool_outputs: list[str] = []
    for i, query in enumerate(sub_queries):
        if i >= limits.max_tool_calls:
            raise StepBudgetExceededError("max_tool_calls exceeded")
        remaining = limits.timeout_s - (time.monotonic() - started_at)
        if remaining <= 0:
            raise StepBudgetExceededError("timeout_s exceeded")
        future = _submit_tool_call(SEARCH_CORPUS, allow_list, ctx, query=query)
        try:
            output = future.result(timeout=remaining)
        except concurrent.futures.TimeoutError as exc:
            # The thread itself is not cancelled, only the caller's wait on it is bounded;
            # it keeps its pool slot until it finishes (see _submit_tool_call).
            raise StepBudgetExceededError("timeout_s exceeded mid-call") from exc
        tool_names.append(SEARCH_CORPUS)
        tool_outputs.append(output)
    return tuple(tool_names), tuple(tool_outputs)


def run_writer_reviewer_loop(
    task_kind: str,
    write_fn: Callable[[str | None], str],
    review_fn: Callable[[str], ReviewVerdict],
) -> LoopResult:
    """T17.1.2 writer -> reviewer rework loop (DEC-092 C1). ``write_fn(critique)`` drafts (or
    redrafts from the previous round's critique, ``None`` on round 1); ``review_fn(draft)``
    accepts or rejects with a critique. Stops at
    :func:`rag_app.agents.catalogue.max_rounds_for`, or earlier when a draft repeats
    byte-for-byte ("no progress"). Exhaustion -> ``loop_limit`` abstention."""
    max_rounds = max_rounds_for(task_kind)
    trajectory: list[AgentStep] = []
    previous_hash: str | None = None
    critique: str | None = None
    draft = ""
    for round_no in range(1, max_rounds + 1):
        draft = write_fn(critique)
        draft_hash = _hash_draft(draft)
        trajectory.append(AgentStep(role="writer", round_no=round_no, draft_hash=draft_hash))
        # T17.1.4 "audit per step": metadata only, never the draft/critique text itself.
        logger.info(
            "agent_round", extra={"role": "writer", "round_no": round_no, "task_kind": task_kind}
        )
        if draft_hash == previous_hash:
            return _abstained_result(trajectory, round_no, draft)
        verdict = review_fn(draft)
        trajectory.append(AgentStep(role="reviewer", round_no=round_no, accepted=verdict.accepted))
        logger.info(
            "agent_round",
            extra={"role": "reviewer", "round_no": round_no, "accepted": verdict.accepted},
        )
        if verdict.accepted:
            result = LoopResult(
                status="accepted", trajectory=tuple(trajectory), rounds_used=round_no, draft=draft
            )
            assert check_abstention_contract(False, result.abstention_reason)
            return result
        critique = verdict.critique
        previous_hash = draft_hash
    return _abstained_result(trajectory, max_rounds, draft)


def _abstained_result(trajectory: list[AgentStep], rounds_used: int, draft: str) -> LoopResult:
    result = LoopResult(
        status="abstained",
        trajectory=tuple(trajectory),
        rounds_used=rounds_used,
        draft=draft,
        abstention_reason="loop_limit",
    )
    assert check_abstention_contract(True, result.abstention_reason)
    return result


def run_agent_task(
    task_kind: str,
    standalone_query: str,
    router_sub_queries: Sequence[str] | None,
    allow_list: tuple[str, ...],
    ctx: ToolContext,
    write_fn: Callable[[str | None, str], str],
    review_fn: Callable[[str], ReviewVerdict],
    limits: GraphLimits | None = None,
) -> LoopResult:
    """The full graph (T17.1.2): planner -> researcher -> writer/reviewer. Not reachable
    from the live chat endpoint yet (X13 dormant -- see the ADR); ``write_fn``/``review_fn``
    are the fake-LLM seams T17.1.6's tests inject.

    ``write_fn(critique, research_context)`` -- M4 fix: ``research_context`` is the
    researcher step's own tool output (joined), so the writer actually sees what was
    retrieved. Before this fix it was computed by :func:`research` and never passed
    anywhere; the writer only ever saw the previous round's critique."""
    limits = limits or GraphLimits()
    sub_queries = plan_sub_queries(standalone_query, router_sub_queries)
    planner_step = AgentStep(role="planner", round_no=0)
    research_tools, research_outputs = research(sub_queries, allow_list, ctx, limits)
    researcher_step = AgentStep(role="researcher", round_no=0, tool_calls=research_tools)
    research_context = "\n\n".join(output for output in research_outputs if output)

    def _write_with_research(critique: str | None) -> str:
        return write_fn(critique, research_context)

    loop_result = run_writer_reviewer_loop(task_kind, _write_with_research, review_fn)
    return LoopResult(
        status=loop_result.status,
        trajectory=(planner_step, researcher_step, *loop_result.trajectory),
        rounds_used=loop_result.rounds_used,
        draft=loop_result.draft,
        abstention_reason=loop_result.abstention_reason,
    )
