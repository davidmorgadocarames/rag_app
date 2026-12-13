"""``rag_app.switches.tools`` (T17.8.2: "every MCP/agent tool registers in the switches
registry"). No real agent/MCP tool exists yet (Phase 17) -- proven extensible with a
throwaway fake tool id, same "a new entry is a registration call" contract
``rag_app.api.registry`` already proved for routers. Pure, no DB needed."""

from __future__ import annotations

import pytest

from rag_app.switches import store
from rag_app.switches.tools import (
    ToolRegistrationConflict,
    known_tool_ids,
    register_switchable_tool,
    reset_registered_tools_for_tests,
    tool_label,
)


@pytest.fixture(autouse=True)
def _reset() -> None:
    reset_registered_tools_for_tests()
    yield
    reset_registered_tools_for_tests()


def test_register_switchable_tool_is_listed() -> None:
    register_switchable_tool("fake_tool", "Fake tool (test only)")
    assert "fake_tool" in known_tool_ids()
    assert tool_label("fake_tool") == "Fake tool (test only)"


def test_register_switchable_tool_is_idempotent_for_an_identical_re_registration() -> None:
    register_switchable_tool("fake_tool", "Fake tool (test only)")
    register_switchable_tool("fake_tool", "Fake tool (test only)")  # no raise
    assert known_tool_ids() == ("fake_tool",)


def test_register_switchable_tool_rejects_a_genuine_id_collision() -> None:
    register_switchable_tool("fake_tool", "Fake tool (test only)")
    with pytest.raises(ToolRegistrationConflict):
        register_switchable_tool("fake_tool", "A different label")


def test_unknown_tool_label_is_none() -> None:
    assert tool_label("never_registered") is None


def test_the_per_tool_switch_id_builder_matches_the_registered_id() -> None:
    """Proves the registry and the enforcement switch_id builder
    (``rag_app.switches.store.agent_tools_tool_id``) agree on the same id shape -- a future
    tool only ever needs to pick ONE id and use it for both."""
    register_switchable_tool("fake_tool", "Fake tool (test only)")
    assert store.agent_tools_tool_id("fake_tool") == "agent_tools:tool:fake_tool"
