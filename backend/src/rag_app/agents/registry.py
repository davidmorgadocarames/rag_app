"""T17.1.8 -- single tool registry + per-request allow-list (DEC-094 F1, user 2026-12-08).

**Architecture (DEC-094 package P1):** every capability is registered ONCE in
:data:`rag_app.agents.tools.TOOL_SPECS` -- the single registry, used in-process by the
orchestrator (this module) today and, once T17.4.1 builds the MCP server, over ``/api/mcp``
by external clients too (same implementations, no duplicate registration). The CODE (never
the model) builds a per-request allow-list of **at most 5 visible tools** from the router
intent and the user's department; **the plain chat never reaches this module at all** --
retrieval there stays the deterministic retrieve -> answer -> groundedness pipeline (DEC-094:
"the plain chat never gets model-chosen retrieval").

DEC-153 (user 2026-12-21): a tool is visible only where the code-owned table
``_VISIBLE_TOOLS`` names it (intent x department); a row over the cap fails at import
instead of being sliced. DEC-092 C5: a **demo department** row may name only
``simple=True`` tools. External MCP clients see only ``exposure="external"`` tools
(:func:`external_tool_names`, cap :data:`MAX_EXTERNAL_TOOLS`).

Nothing calls :func:`build_allow_list`/:func:`call_tool` from the live router yet (X13
dormant -- see the ADR): the ``artifact_request`` intent below is not emitted by
``rag_app.assistant.router`` today, so this module is exercised only by its own unit tests
and by :mod:`rag_app.agents.graph` until a later block (17-C2/17-D1) wires a live caller.

**M4 (security review 2026-12-22):** :func:`call_tool` validates ``kwargs`` against the
called tool's ``ToolSpec.args_model`` (a pydantic schema, ``rag_app.agents.tools``) BEFORE
``ToolSpec.run`` ever sees them -- a schema violation raises :class:`ToolArgumentError`, a
clear, structured refusal distinct from :class:`ToolNotAllowedError` (that one is about
WHICH tool, this one is about the SHAPE of its arguments). A spec with no ``args_model``
is refused outright (DA-SAB-3, fail closed) -- every tool that can be called must declare
its argument schema; ``test_agents_tools.py`` checks every shipped entry has one.
"""

from __future__ import annotations

import logging

from pydantic import ValidationError
from sqlalchemy.orm import Session

from rag_app.agents.tools import (
    COMPARE_CORPUS_VERSIONS,
    GET_DOCUMENT_SECTION,
    SEARCH_CORPUS,
    TOOL_SPECS,
    VERIFY_CONTENT_AGAINST_CORPUS,
    ToolContext,
    ToolSpec,
)
from rag_app.switches import store as switches_store

logger = logging.getLogger("rag_app.agents")

# DEC-094: what OUR model may see per request. Applies to the in-process agent only.
MAX_VISIBLE_TOOLS = 5
# DEC-153 H5 (user 2026-12-21): external MCP clients choose with their own model, so
# `/api/mcp` may list up to 8 `exposure="external"` tools -- a separate, larger cap.
MAX_EXTERNAL_TOOLS = 8

CHAT_INTENT = "chat"
ARTIFACT_REQUEST_INTENT = "artifact_request"

DEMO_DEPARTMENT = "demo"
# Table key for "any department without its own row". The demo department never falls
# back to it (fail closed): demo sees only what a demo row names.
ANY_DEPARTMENT = "*"

# DEC-153 H1: the code-owned visibility table, intent x department -> NAMED tools. A tool
# is visible only where a row names it -- registering a tool in TOOL_SPECS makes it
# visible nowhere until its own block adds it here. No row is ever sliced: a row longer
# than MAX_VISIBLE_TOOLS fails `validate_registry()` at import time (so in every test run
# and in CI), it is never truncated at request time.
_VISIBLE_TOOLS: dict[tuple[str, str], tuple[str, ...]] = {
    # The chat never gets a tool (deterministic pipeline, DEC-094).
    (CHAT_INTENT, ANY_DEPARTMENT): (),
    (CHAT_INTENT, DEMO_DEPARTMENT): (),
    (ARTIFACT_REQUEST_INTENT, ANY_DEPARTMENT): (
        SEARCH_CORPUS,
        GET_DOCUMENT_SECTION,
        COMPARE_CORPUS_VERSIONS,
        VERIFY_CONTENT_AGAINST_CORPUS,
    ),
    # DEC-092 C5: demo rows may name only simple=True tools (checked by validate_registry).
    (ARTIFACT_REQUEST_INTENT, DEMO_DEPARTMENT): (SEARCH_CORPUS, GET_DOCUMENT_SECTION),
}


class ToolTableError(ValueError):
    """The visibility table or the registry breaks a cap/invariant (raised at import)."""


class ToolNotAllowedError(RuntimeError):
    """A tool outside the current request's allow-list was called."""


class ToolArgumentError(ValueError):
    """M4: a model-supplied tool argument fails the tool's registered schema (wrong type,
    too long, missing, or an unexpected extra key). Raised by :func:`call_tool` BEFORE
    ``ToolSpec.run`` ever sees the kwargs (fail closed) -- distinct from
    :class:`ToolNotAllowedError`, which is about the tool identity, not its arguments'
    shape."""


def validate_tool_table(
    table: dict[tuple[str, str], tuple[str, ...]], specs: dict[str, ToolSpec]
) -> None:
    """Every row: registered names only, no duplicates, at most MAX_VISIBLE_TOOLS, and a
    demo row names only simple tools. Raises :class:`ToolTableError` -- never trims."""
    for (intent, department), names in table.items():
        row = f"({intent!r}, {department!r})"
        unknown = [name for name in names if name not in specs]
        if unknown:
            raise ToolTableError(f"{row} names unregistered tools {unknown}")
        if len(set(names)) != len(names):
            raise ToolTableError(f"{row} names a tool twice")
        if len(names) > MAX_VISIBLE_TOOLS:
            raise ToolTableError(f"{row} names {len(names)} tools; the cap is {MAX_VISIBLE_TOOLS}")
        if department == DEMO_DEPARTMENT:
            not_simple = [name for name in names if not specs[name].simple]
            if not_simple:
                raise ToolTableError(f"{row} names non-simple tools {not_simple}")


def external_tool_names(specs: dict[str, ToolSpec] | None = None) -> tuple[str, ...]:
    """The hook block 17-F's ``tools/list`` uses: registered tools with
    ``exposure="external"`` only (internal ones are never listed to external clients).
    17-F still narrows this per principal (e.g. demo) on top; it never widens it."""
    registry = TOOL_SPECS if specs is None else specs
    return tuple(name for name, spec in registry.items() if spec.exposure == "external")


def validate_registry(
    table: dict[tuple[str, str], tuple[str, ...]] | None = None,
    specs: dict[str, ToolSpec] | None = None,
) -> None:
    """Runs at import time; raises :class:`ToolTableError` when a cap is exceeded."""
    registry = TOOL_SPECS if specs is None else specs
    validate_tool_table(_VISIBLE_TOOLS if table is None else table, registry)
    external = external_tool_names(registry)
    if len(external) > MAX_EXTERNAL_TOOLS:
        raise ToolTableError(
            f"{len(external)} external tools; the external cap is {MAX_EXTERNAL_TOOLS}"
        )


validate_registry()


def known_intents() -> tuple[str, ...]:
    return tuple(dict.fromkeys(intent for intent, _department in _VISIBLE_TOOLS))


def build_allow_list(intent: str, department: str | None = None) -> tuple[str, ...]:
    """The tool names the table row for ``intent`` x ``department`` names -- decided by
    code, never the model. An unknown intent gets no tools, and the demo department gets
    no tools unless a demo row exists (fail closed, same convention as ``rag_app.authz``'s
    "an unknown permission denies every role")."""
    if department is not None and (intent, department) in _VISIBLE_TOOLS:
        return _VISIBLE_TOOLS[(intent, department)]
    if department == DEMO_DEPARTMENT:
        return ()
    return _VISIBLE_TOOLS.get((intent, ANY_DEPARTMENT), ())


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
    # M4: validated BEFORE `run` ever sees the kwargs (fail closed) -- a schema violation
    # never reaches the tool body, where it could do unbounded work (e.g. a rerank per
    # sentence of an oversized `content`) before failing.
    # DA-SAB-3: no schema = refused, never passed through unvalidated (fail closed).
    if spec.args_model is None:
        raise ToolArgumentError(f"tool {name!r} declares no argument schema")
    try:
        validated = spec.args_model(**kwargs)
    except ValidationError as exc:
        raise ToolArgumentError(
            f"tool {name!r} got invalid arguments ({exc.error_count()} error(s))"
        ) from exc
    kwargs = validated.model_dump()
    # T17.1.4 "audit per step": a structured, content-free log line (tool name + kwarg keys
    # only, never a value -- a value could be a user claim/query). The durable, persisted
    # `audit_events` row is deferred to the block that also adds a migration (17-C2) -- see
    # the block file's "Deviations".
    logger.info("agent_tool_call", extra={"tool": name, "kwarg_keys": tuple(sorted(kwargs))})
    return spec.run(ctx, **kwargs)
