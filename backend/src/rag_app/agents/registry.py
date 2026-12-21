"""T17.1.8 -- single tool registry + per-request allow-list (DEC-094 F1, user 2026-12-08).

**Architecture (DEC-094 package P1):** every capability is registered ONCE in
:data:`rag_app.agents.tools.TOOL_SPECS` -- the single registry, used in-process by the
orchestrator (this module) today and, once T17.4.1 builds the MCP server, over ``/api/mcp``
by external clients too (same implementations, no duplicate registration). The CODE (never
the model) builds a per-request allow-list of **at most 5 visible tools** from the router
intent and the user's department; **the plain chat never reaches this module at all** --
retrieval there stays the deterministic retrieve -> answer -> groundedness pipeline (DEC-094:
"the plain chat never gets model-chosen retrieval").

DEC-092 C5: the **demo department** sees only ``simple=True`` tools (:data:`rag_app.agents.
tools.ToolSpec.simple`).

Nothing calls :func:`build_allow_list`/:func:`call_tool` from the live router yet (X13
dormant -- see the ADR): the ``artifact_request`` intent below is not emitted by
``rag_app.assistant.router`` today, so this module is exercised only by its own unit tests
and by :mod:`rag_app.agents.graph` until a later block (17-C2/17-D1) wires a live caller.
"""

from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from rag_app.agents.tools import TOOL_SPECS, ToolContext, ToolSpec
from rag_app.switches import store as switches_store

logger = logging.getLogger("rag_app.agents")

MAX_VISIBLE_TOOLS = 5

# The chat intent never gets any tool (deterministic pipeline, DEC-094). The one agentic
# intent this block's graph serves today; future intents (e.g. `draft`, `code_fix`) are
# added by their own blocks as one more dict entry here, never a change to this module's
# logic.
CHAT_INTENT = "chat"
ARTIFACT_REQUEST_INTENT = "artifact_request"

DEMO_DEPARTMENT = "demo"

_INTENT_TOOLS: dict[str, tuple[str, ...]] = {
    CHAT_INTENT: (),
    ARTIFACT_REQUEST_INTENT: tuple(TOOL_SPECS),
}


class ToolNotAllowedError(RuntimeError):
    """A tool outside the current request's allow-list was called."""


def known_intents() -> tuple[str, ...]:
    return tuple(_INTENT_TOOLS)


def build_allow_list(intent: str, department: str | None = None) -> tuple[str, ...]:
    """At most :data:`MAX_VISIBLE_TOOLS` tool names, decided by code (never the model) from
    ``intent`` and ``department``. An unknown intent gets no tools (fail closed, same
    convention as ``rag_app.authz``'s "an unknown permission denies every role")."""
    candidates = _INTENT_TOOLS.get(intent, ())
    if department == DEMO_DEPARTMENT:
        candidates = tuple(name for name in candidates if TOOL_SPECS[name].simple)
    allow_list = candidates[:MAX_VISIBLE_TOOLS]
    assert len(allow_list) <= MAX_VISIBLE_TOOLS
    return allow_list


def call_tool(
    name: str,
    allow_list: tuple[str, ...],
    ctx: ToolContext,
    /,
    **kwargs: object,
) -> str:
    """Refuses any ``name`` not in ``allow_list`` (unknown-tool / out-of-allow-list refusal,
    T17.1.6's Done-when) and any tool switched off via the Agent-tools emergency switch
    (checked only when ``ctx.session`` is a real session -- a pure-fixture unit test with
    ``session=None`` skips the switch check, same "session=None is a valid fixture" contract
    :mod:`rag_app.agents.tools` documents)."""
    if name not in allow_list:
        raise ToolNotAllowedError(f"tool {name!r} is not in this request's allow-list")
    spec: ToolSpec | None = TOOL_SPECS.get(name)
    if spec is None:
        raise ToolNotAllowedError(f"tool {name!r} is not registered")
    session: Session | None = ctx.session
    if session is not None and switches_store.is_tool_switched_off(session, name):
        raise ToolNotAllowedError(f"tool {name!r} is switched off")
    # T17.1.4 "audit per step": a structured, content-free log line (tool name + kwarg keys
    # only, never a value -- a value could be a user claim/query). The durable, persisted
    # `audit_events` row is deferred to the block that also adds a migration (17-C2) -- see
    # the block file's "Deviations".
    logger.info("agent_tool_call", extra={"tool": name, "kwarg_keys": tuple(sorted(kwargs))})
    return spec.run(ctx, **kwargs)
