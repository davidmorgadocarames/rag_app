"""The agent-tool switch registry (T15.14.1's "Agent tools (per tool / all; registry
extensible for Phase 17)"; T17.8.2: "every MCP/agent tool registers in the switches
registry").

No agent/MCP tool exists in this codebase yet (Phase 17) -- this module is the registration
point a FUTURE tool calls so the admin "Agent tools" panel can list it and the per-tool/
all-tools emergency switch (``rag_app.switches.store.is_tool_switched_off``) can gate it,
with NO change needed here or in ``rag_app.api.admin_switches`` when that tool is added --
exactly the same "a new entry is a registration call, not an edit to this module" contract
``rag_app.api.registry``'s router registry already established for routers. Proven
extensible today by ``backend/tests/test_switches_tools_registry.py`` registering a
throwaway fake tool id, not a real one (there is nothing real to register against yet)."""

from __future__ import annotations

_REGISTERED_TOOL_IDS: dict[str, str] = {}  # tool_id -> a short human label


class ToolRegistrationConflict(RuntimeError):
    """The same ``tool_id`` was registered twice with a different label."""


def register_switchable_tool(tool_id: str, label: str) -> None:
    """Idempotent for an identical re-registration (same shape as ``rag_app.api.registry.
    register_router``'s own contract -- a module importable more than once in a process must
    never raise on its own repeated side effect); raises :class:`ToolRegistrationConflict`
    for a genuine id collision (same id, different label)."""
    existing = _REGISTERED_TOOL_IDS.get(tool_id)
    if existing is not None and existing != label:
        raise ToolRegistrationConflict(
            f"tool_id {tool_id!r} already registered with a different label ({existing!r})"
        )
    _REGISTERED_TOOL_IDS[tool_id] = label


def known_tool_ids() -> tuple[str, ...]:
    """Every registered tool id, for the admin "Agent tools" panel to list -- never used to
    decide what is actually mounted (Phase 17's own tool dispatch does that); this is purely
    "what CAN the per-tool switch target today"."""
    return tuple(sorted(_REGISTERED_TOOL_IDS))


def tool_label(tool_id: str) -> str | None:
    return _REGISTERED_TOOL_IDS.get(tool_id)


def reset_registered_tools_for_tests() -> None:
    _REGISTERED_TOOL_IDS.clear()
