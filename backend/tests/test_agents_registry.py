"""Unit tests for ``rag_app.agents.registry`` (T17.1.8, DEC-094 F1: single tool registry +
per-request allow-list of at most 5 visible tools)."""

from __future__ import annotations

import pytest

from rag_app.agents import registry
from rag_app.agents.tools import TOOL_SPECS, ToolContext
from rag_app.switches import store as switches_store

# --- the table test (Done-when): every intent x department maps to <= 5 tools -------------


@pytest.mark.parametrize("intent", list(registry.known_intents()))
@pytest.mark.parametrize("department", [None, registry.DEMO_DEPARTMENT, "engineering"])
def test_every_intent_times_department_maps_to_at_most_five_tools(
    intent: str, department: str | None
) -> None:
    allow_list = registry.build_allow_list(intent, department)
    assert len(allow_list) <= registry.MAX_VISIBLE_TOOLS
    assert len(set(allow_list)) == len(allow_list)  # no duplicates


def test_the_chat_intent_gets_no_tools_at_all() -> None:
    """DEC-094: "the plain chat never gets model-chosen retrieval" -- not even one tool."""
    assert registry.build_allow_list(registry.CHAT_INTENT) == ()
    assert registry.build_allow_list(registry.CHAT_INTENT, registry.DEMO_DEPARTMENT) == ()


def test_an_unknown_intent_gets_no_tools_fail_closed() -> None:
    assert registry.build_allow_list("some-future-intent-nobody-registered") == ()


def test_the_demo_department_only_ever_sees_simple_tools() -> None:
    allow_list = registry.build_allow_list(
        registry.ARTIFACT_REQUEST_INTENT, registry.DEMO_DEPARTMENT
    )
    assert allow_list  # at least one simple tool exists today
    for name in allow_list:
        assert TOOL_SPECS[name].simple is True


def test_a_normal_department_can_see_non_simple_tools_too() -> None:
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT, "engineering")
    assert any(not TOOL_SPECS[name].simple for name in allow_list)


# --- call_tool refusal (Done-when: "unknown tool refused") ---------------------------------


def test_call_tool_refuses_a_tool_outside_the_allow_list() -> None:
    ctx = ToolContext(session=None)
    allow_list = registry.build_allow_list(registry.CHAT_INTENT)  # empty
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("search_corpus", allow_list, ctx, query="x")


def test_call_tool_refuses_a_name_that_is_not_registered_at_all() -> None:
    ctx = ToolContext(session=None)
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("delete_everything", ("delete_everything",), ctx)


def test_call_tool_runs_an_allowed_registered_tool() -> None:
    ctx = ToolContext(session=None)
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT)
    result = registry.call_tool("search_corpus", allow_list, ctx, query="anything")
    assert "<<<search_corpus>>>" in result


def test_call_tool_refuses_a_tool_switched_off_by_the_admin_emergency_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(switches_store, "is_tool_switched_off", lambda _session, _tool_id: True)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    allow_list = registry.build_allow_list(registry.ARTIFACT_REQUEST_INTENT)
    with pytest.raises(registry.ToolNotAllowedError):
        registry.call_tool("search_corpus", allow_list, ctx, query="anything")
