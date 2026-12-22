"""Unit tests for ``rag_app.agents.graph`` (T17.1.2 graph + T17.1.4 guardrails).

Fake-LLM trajectories only -- no live LLM, no database (T17.1.6)."""

from __future__ import annotations

import dataclasses

import pytest

from rag_app.abstention import is_valid_abstention_reason
from rag_app.agents import graph
from rag_app.agents.registry import ToolNotAllowedError, build_allow_list
from rag_app.agents.tools import SEARCH_CORPUS, ToolContext

# --- run_writer_reviewer_loop: limits stop the job (Done-when) -----------------------------


def test_an_always_rejecting_reviewer_stops_at_the_catalogue_cap_and_marks_the_result() -> None:
    calls = {"n": 0}

    def write_fn(_critique: str | None) -> str:
        calls["n"] += 1
        return f"draft-{calls['n']}"  # a new draft every round -- never hits the dedup path

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=False, critique="not good enough")

    result = graph.run_writer_reviewer_loop("artifact_request", write_fn, review_fn)

    assert result.status == "abstained"
    assert result.rounds_used == 3  # DEFAULT_MAX_ROUNDS
    assert result.abstention_reason == "loop_limit"
    assert is_valid_abstention_reason(result.abstention_reason)


def test_an_identical_draft_stops_the_loop_early_as_no_progress() -> None:
    def write_fn(_critique: str | None) -> str:
        return "the exact same draft every time"

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=False, critique="try again")

    result = graph.run_writer_reviewer_loop("artifact_request", write_fn, review_fn)

    assert result.status == "abstained"
    assert result.abstention_reason == "loop_limit"
    # Round 1 drafts, round 2 redrafts identically -> stops at round 2, never reaching the
    # catalogue's 3-round cap (fails on old code with no dedup check: would run all 3).
    assert result.rounds_used == 2


def test_the_loop_accepts_as_soon_as_the_reviewer_approves() -> None:
    def write_fn(_critique: str | None) -> str:
        return "a good draft"

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=True)

    result = graph.run_writer_reviewer_loop("artifact_request", write_fn, review_fn)

    assert result.status == "accepted"
    assert result.rounds_used == 1
    assert result.abstention_reason is None


def test_code_fix_gets_four_rounds_before_abstaining() -> None:
    calls = {"n": 0}

    def write_fn(_critique: str | None) -> str:
        calls["n"] += 1
        return f"draft-{calls['n']}"

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=False, critique="still wrong")

    result = graph.run_writer_reviewer_loop("code_fix", write_fn, review_fn)
    assert result.rounds_used == 4


def test_the_trajectory_never_carries_plain_draft_or_user_text() -> None:
    """T17.1.6's Done-when: "no plain user text in checkpoints". ``AgentStep`` only has
    metadata fields -- asserted structurally, not just by convention."""
    field_names = {f.name for f in dataclasses.fields(graph.AgentStep)}
    assert field_names == {"role", "round_no", "tool_calls", "draft_hash", "accepted"}

    def write_fn(_critique: str | None) -> str:
        return "a secret user-visible draft nobody should see in the trajectory"

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=True)

    result = graph.run_writer_reviewer_loop("artifact_request", write_fn, review_fn)
    for step in result.trajectory:
        assert "secret" not in repr(step)


# --- research: unknown/out-of-allow-list tool refused, guardrail limits ---------------------


def test_research_refuses_a_tool_outside_the_allow_list() -> None:
    ctx = ToolContext(session=None)
    with pytest.raises(ToolNotAllowedError):
        graph.research(["a query"], allow_list=(), ctx=ctx, limits=graph.GraphLimits())


def test_research_runs_search_corpus_when_allowed() -> None:
    ctx = ToolContext(session=None)
    allow_list = (SEARCH_CORPUS,)
    limits = graph.GraphLimits()
    tool_calls = graph.research(["q1", "q2"], allow_list=allow_list, ctx=ctx, limits=limits)
    assert tool_calls == (SEARCH_CORPUS, SEARCH_CORPUS)


def test_research_raises_once_max_tool_calls_is_exceeded() -> None:
    ctx = ToolContext(session=None)
    allow_list = (SEARCH_CORPUS,)
    limits = graph.GraphLimits(max_tool_calls=1)
    with pytest.raises(graph.StepBudgetExceededError):
        graph.research(["q1", "q2"], allow_list=allow_list, ctx=ctx, limits=limits)


def test_research_raises_once_the_timeout_is_exceeded() -> None:
    ctx = ToolContext(session=None)
    allow_list = (SEARCH_CORPUS,)
    limits = graph.GraphLimits(timeout_s=0.0)
    with pytest.raises(graph.StepBudgetExceededError):
        graph.research(["q1"], allow_list=allow_list, ctx=ctx, limits=limits, started_at=0.0)


# --- planner: reuses the router's sub_queries when present (changes-since-plan item 1) ------


def test_plan_sub_queries_reuses_the_routers_sub_queries_when_present() -> None:
    assert graph.plan_sub_queries("ignored", ["a", "b", "c"]) == ["a", "b", "c"]


def test_plan_sub_queries_falls_back_to_the_standalone_query_when_absent() -> None:
    assert graph.plan_sub_queries("the only query", None) == ["the only query"]
    assert graph.plan_sub_queries("the only query", []) == ["the only query"]


# --- budget-before-enqueue (T17.1.4) ---------------------------------------------------------


def test_check_budget_before_enqueue_allows_within_budget() -> None:
    assert graph.check_budget_before_enqueue(3, budget_remaining=5) is True


def test_check_budget_before_enqueue_refuses_over_budget() -> None:
    assert graph.check_budget_before_enqueue(6, budget_remaining=5) is False


# --- the full graph composition --------------------------------------------------------------


def test_run_agent_task_builds_the_full_planner_researcher_writer_reviewer_trajectory() -> None:
    ctx = ToolContext(session=None)
    allow_list = build_allow_list("artifact_request")

    def write_fn(_critique: str | None) -> str:
        return "final draft"

    def review_fn(_draft: str) -> graph.ReviewVerdict:
        return graph.ReviewVerdict(accepted=True)

    result = graph.run_agent_task(
        "artifact_request", "standalone query", None, allow_list, ctx, write_fn, review_fn
    )
    roles = [step.role for step in result.trajectory]
    assert roles == ["planner", "researcher", "writer", "reviewer"]
    assert result.status == "accepted"
