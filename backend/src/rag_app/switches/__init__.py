"""Emergency switches + feature rollout (T15.14.1, block 15-switches-be).

See ``rag_app.switches.store`` for the persisted table's read/write API and
``rag_app.switches.tools`` for the agent-tool switch registry (T17.8.2: "every MCP/agent
tool registers in the switches registry" -- built now, used from Phase 17 on).

``docs/adr/adr_phase15_switches.md`` has the design + this block's own self-reported
boundaries (which categories are actually enforced in the request path today vs. only
stored/checkable)."""

from __future__ import annotations
