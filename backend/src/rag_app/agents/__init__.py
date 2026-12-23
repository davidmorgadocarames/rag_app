"""Phase 17 agent orchestrator (block 17-C1: task catalogue + agent orchestrator).

Sub-modules:

- :mod:`rag_app.agents.catalogue` -- T17.1.2's loop-limit DATA.
- :mod:`rag_app.agents.task_specs` -- T17.0's user-facing task catalogue (study notes /
  2021-vs-2025 report / stack checklist / threat model: input/output schema, acceptance
  criteria, per-task-kind tool allow-list, citation slot; block 17-tasks).
- :mod:`rag_app.agents.tools` -- T17.1.3's four read-only tools.
- :mod:`rag_app.agents.registry` -- T17.1.8's single tool registry + per-request allow-list
  (DEC-094 F1).
- :mod:`rag_app.agents.graph` -- T17.1.2's planner/researcher/writer/reviewer graph +
  T17.1.4's guardrails.

Nothing here is reachable from the live chat endpoint yet (X13 dormant): the router does
not emit an ``artifact_request`` intent and no job worker calls :func:`rag_app.agents.graph.
run_agent_task` yet -- see ``docs/adr/adr_phase17_agents.md``.
"""

from __future__ import annotations
