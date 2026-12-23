# ADR phase 17 — Agent orchestrator (task catalogue + tools + allow-list)

- **Status:** In progress. Created at block **17-C1** (task catalogue + agent orchestrator:
  T17.1.1–T17.1.4, T17.1.6, T17.1.8). T17.1.5 (checkpointer storage, its own Alembic
  migration) and T17.1.7 (OTel agent spans to Langfuse Cloud) are added by **17-C2**. Wiring
  a live caller (job worker, router intent) is added by 17-C2/17-D1. Do not read this file
  as a complete phase-17 agents ADR until those blocks land.
- **Status update:** the user-facing task catalogue (study notes / 2021-vs-2025 report /
  stack checklist / threat model: input/output schema, acceptance criteria, tool
  allow-list, golden tasks) is added below (Decision 6).
- **Branch:** `blk/17-C1`.
- **Related:** `docs/ABSTENTION_CONTRACT.md` (the `loop_limit` reason code this block's loop
  attaches on exhaustion); `docs/adr/adr_phase17_docgen_bucket.md`; DEC-094, DEC-092 C1/C5
  (the architecture/loop-limit/demo-department decisions this ADR implements).

## Context

Phase 17 needs an agent orchestrator for multi-step tasks (study notes, a 2021-vs-2025
report, a stack checklist, a threat model draft, later `code_fix` and document generation) —
a writer that drafts, a reviewer that checks, and a bounded rework loop, backed by read-only
corpus tools. Two separate design questions had to be answered before writing the graph:
**(1)** what runs the graph (T17.1.1's spike) and **(2)** how a tool call is exposed and
constrained so neither a compromised prompt nor an over-eager model can retrieve data or run
a tool the current request should never see (DEC-094, LLM06).

## Decision 1 (T17.1.1) — plain Python graph, not LangGraph, in this block

The spike's two candidates were: (a) LangGraph with its Postgres checkpointer, persisting
full graph state after every node; (b) a small custom, in-memory step runner, with its own
checkpointer schema compared against LangGraph's `setup()` output in a temporary DB.

**Finding:** T17.1.5 (checkpointer **storage**, its own Alembic migration) is explicitly a
different block (17-C2) in this plan — 17-C1 has nothing to persist to Postgres yet. Adding
`langgraph` + `langgraph-checkpoint-postgres` as new third-party dependencies in THIS block
would mean: a new hash-locked lock-file entry (`requirements-dev.lock.txt`, DEBT-008's
`--require-hashes` discipline), a cached-venv rebuild (DA-B-4) for every tree that touches
this package until the main venv picks it up, and a Postgres `setup()` schema this block
cannot even exercise against a real DB tier within its own `--fast` gate — all to support a
checkpointer nothing calls yet.

**Decision:** build the graph as plain Python (`rag_app.agents.graph`): a
`run_writer_reviewer_loop` function + an `AgentStep`/`LoopResult` dataclass trajectory, no
new runtime dependency. The trajectory is the in-memory shape a future persistence layer
(17-C2) serialises; its fields are metadata only (role, round number, tool names called, a
draft hash, accept/reject) — the SAME "no plain user text in checkpoints" property a
LangGraph Postgres checkpointer would also have to satisfy, proven here structurally
(`test_the_trajectory_never_carries_plain_draft_or_user_text`, asserting the exact
`dataclasses.fields` of `AgentStep`). If 17.5's evaluation harness later finds the graph
needs LangGraph's own scheduling/branching power (e.g. conditional edges beyond a linear
rework loop), that is a 17-C2 decision with its own spike, not a retrofit here.

**Self-reported boundary:** this graph is linear (planner → researcher → writer ⇄ reviewer);
it does not implement LangGraph's conditional-edge/parallel-branch model. T17.0's user-facing
tasks (study notes, 2021-vs-2025 report, checklist, threat model) are themselves linear
single-document tasks, so this is not a known gap today — only a boundary to watch if a
future task genuinely needs branching.

## Decision 2 (T17.1.2) — loop limits are DATA, not code (DEC-092 C1)

`rag_app.agents.catalogue.max_rounds_for(task_kind)` returns 3 by default, 2 for a "quick"
task kind, 4 only for `code_fix`, clamped to a hard cap of 4 regardless. The loop
(`run_writer_reviewer_loop`) stops the moment a draft repeats byte-for-byte as the previous
one ("no progress", a SHA-256 hash comparison, never a text diff that could be fooled by
whitespace) — this is checked BEFORE the round counter, so an endlessly-identical reviewer
rejection cannot exhaust rounds it was never going to use productively. Exhaustion — by cap
or by "no progress" — always returns `abstention_reason="loop_limit"`
(`rag_app.abstention`, T15.19.3), checked at the point of return with
`check_abstention_contract`, never a generic error or a result indistinguishable from an
accepted draft.

**Self-reported boundary:** `loop_limit` had zero real producers before this block
(`docs/ABSTENTION_CONTRACT.md`'s own "Self-reported boundary" section already said so,
2026-12-19). This block is the first real producer for the agent-loop half of that
boundary; T20.2.1 (`code_fix`) remains the second, not yet built.

## Decision 3 (T17.1.8, DEC-094 F1) — single tool registry + per-request allow-list

Every capability is a `ToolSpec` registered once in `rag_app.agents.tools.TOOL_SPECS`
(`search_corpus`, `get_document_section`, `compare_corpus_versions`,
`verify_content_against_corpus` — DEC-093 names; `generate_document`/`draft_document` are
added by their own later blocks as one more dict entry, never a change to the registry
logic). `rag_app.agents.registry.build_allow_list(intent, department)` is CODE, never the
model, returning one row of a code-owned visibility table, intent × department → **named**
tools (DEC-153):

- a tool is visible only where a row names it: registering a new tool makes it visible
  nowhere until its own block adds it to a row (no auto-inclusion);
- no row is ever sliced: `validate_registry()` runs at import time (so in every test run
  and in CI) and raises `ToolTableError` when a row names more than 5 tools, names an
  unregistered tool or the same tool twice, or when a demo row names a non-`simple` tool
  (DEC-092 C5);
- the `chat` intent gets **zero** tools (DEC-094: "the plain chat never gets model-chosen
  retrieval" — the existing deterministic retrieve → answer → groundedness pipeline is
  untouched by this block);
- `artifact_request` names the four corpus tools for any department, and only
  `search_corpus` + `get_document_section` for the demo department, which never falls back
  to the any-department row;
- an unknown intent gets zero tools — fail closed, the same convention
  `rag_app.authz`'s "an unknown permission denies every role" already uses.

**Exposure (DEC-153).** Every `ToolSpec` has `exposure` = `internal` (the default — fail
closed) or `external`; an unknown value raises at construction. Only `external` tools may
be listed to external MCP clients: `registry.external_tool_names()` is the function block
17-F's `tools/list` uses (17-F narrows it further per principal, never widens it). The cap
of 5 applies to **our** model per request; external clients choose with their own model, so
the external list has its own cap of 8 (`MAX_EXTERNAL_TOOLS`, checked by
`validate_registry()`). The four corpus tools are `external` (DEC-153 inventory rows 1–4).

**Scope seam for tool SQL (DEC-153).** `get_document_section` and `compare_corpus_versions`
read `documents`/`chunks` only through `tools._scoped_chunk_rows`, which requires a
`ToolScope` built by code from the principal (missing → `ToolScopeMissingError`, never an
unfiltered read) and adds the active-corpus filter the retrieval path already uses (before
this fix both tools read every loaded corpus version). Its `_department_clause(scope)` hook
is the single place 21-B/21-C plug the department filter; it is empty today because no
corpus row carries a department yet. A department parameter whose name clashes with a tool
parameter (or with the seam's own `corpus_version` binding) raises instead of silently
overwriting one of them. A static test fails if any `execute`/`scalars`/`scalar`/`stream`/
`exec_driver_sql` call in the tools module sits outside the seam.
`search_corpus`/`verify_content_against_corpus` go through `rag_app.reranking.retrieve` and
get the department filter where 21-C adds it to `hybrid_search`.

**`compare_corpus_versions` compares corpus versions.** `from_version`/`to_version` are
`corpus_versions.version` integers (DEC-153 inventory row 3: one document between
versions), not the per-document `chunks.version` edition tag — that tag is one value per
manifest item, so a same-slug diff on it always had one empty side. Each side is one seam
read with an explicit per-read `corpus_version`; because that value can come from a model
argument, the seam first checks it against the registered `corpus_versions` rows (a non-int
or unknown version raises `UnknownCorpusVersionError` before any chunk is read; the tool
turns it into the same "source not available" text a missing document gets). The
department hook still applies to both sides. **Boundary (known, accepted):** an explicit
version may be an *inactive* registered one — that is the point of a comparison (e.g. the
DEC-149 superset, same slug under corpus versions 1 and 2) — so this tool can show text of a
corpus version retrieval no longer answers from. Corpus versions are not per-principal
today; if 21-B/21-C ever make them so, that rule belongs in `_department_clause` (or a
sibling check in the seam), not in the tool. The registration check is a second small query
per side; it is not cached.

`call_tool` refuses a name outside the current allow-list (including one that is not
registered at all) and, when a real `Session` is supplied, a tool the admin's per-tool
emergency switch (`rag_app.switches.store.is_tool_switched_off`, T15.14.1) has switched off
— the switch-registry registration itself happens at import time
(`register_switchable_tool`), so the admin "Agent tools" panel lists these four the moment
this module is imported, with zero code change to that panel.

Every tool's return value is wrapped with `rag_app.guardrails.wrap_untrusted` (T15.4.1) —
tool output is untrusted data, same as any other retrieved context.

**Residual risk (disclosed):** `search_corpus` delegates to the real, shared-reranker
`rag_app.reranking.retrieve` (so does `verify_content_against_corpus`); the other two run
real SQL against `documents`/`chunks` through the scope seam (no schema change) but this block's own tests exercise their CONTRACT with a fake
session, not a live-Postgres integration test — nothing calls them from a live endpoint yet
(see Decision 4), so this is deferred rather than hidden.
`verify_content_against_corpus`'s in-process variant here is a cheap, deterministic
word-overlap heuristic (supported/unsupported only, no "contradicted" verdict) — the richer,
LLM-judged three-verdict version T17.4.7 (block 17-F) exposes over MCP is a SEPARATE,
compatible implementation behind the same tool name, not a change to this one.

## Decision 4 — ships dormant (X13): no router wiring in this block

T17.1.2 names a router intent `artifact_request`. Changing
`rag_app.assistant.router` is outside this block's declared source-file scope
(`backend/src/rag_app/agents/**` only, flagged low-confidence ahead of time) and was raised
with the planning process before any file outside that scope was created. Nothing in this
block mounts a route, a job, or a router branch that reaches `rag_app.agents.graph.
run_agent_task` from a live request — it is exercised only by this block's own unit tests.
This is deliberate X13 dormant shipping, not an oversight: the job worker that will
actually invoke the orchestrator entry point belongs to a later block (the agents
themselves are not needed to build the job queue). Consequently the router's p95 ≤ 1.5 s
floor (§14) is untouched by this block — nothing was added to the router's intent enum.

## Decision 5 — "audit per step" is a log line here, not a persisted event (T17.1.4)

`rag_app.audit`'s `EVENT_TYPES` vocabulary lives outside this block's touches. Each tool
call and each writer/reviewer round emits one `logging.getLogger("rag_app.agents")`
structured log line (tool name, round number, accept/reject — never a query, a claim, or a
draft's text). A durable, persisted `audit_events` row with a new event type is deferred to
17-C2, which already touches a migration and can add the event type in the same block.

## Guardrails (T17.1.4)

- **Allow-list:** see Decision 3.
- **Max steps:** the writer/reviewer loop is capped by the task catalogue (Decision 2); the
  researcher step (`rag_app.agents.graph.research`) is capped by `GraphLimits.
  max_tool_calls`, raising `StepBudgetExceededError` once exceeded.
- **Timeout:** `GraphLimits.timeout_s`, checked before each tool call in `research`.
- **Budget before enqueue:** `rag_app.agents.graph.check_budget_before_enqueue(estimated,
  remaining)` — a future job-creation endpoint must call this BEFORE a task starts, not
  discover the shortfall mid-run.
- **Token budget per LLM call:** NOT re-implemented here. `write_fn`/`review_fn` are
  caller-injected (the fake-LLM seam these tests use); a future real implementation uses
  `Settings.effective_bound`, the same convention every other LLM call site in this codebase
  already follows (e.g. `rag_app.agentic.reformulate`) — re-deriving that bound here would
  duplicate, not add, a control.

## Self-reported boundary — no answer cache

This agent pipeline never reads or writes the Phase 15 answer cache (the retrieval-keyed
cache a single-turn chat answer goes through after permission-filtered retrieval): the two
are structurally disjoint by construction, not by omission — `rag_app.agents.tools.
search_corpus` calls the SAME retrieval primitive the cache sits in front of, but the agent
graph calls it from inside a planner→researcher→writer→reviewer loop that produces an
artifact, never a cached single-turn answer. Stated explicitly here (rather than left
implicit) per the rule that a design note must name what it deliberately does not do, not
only what it builds.

## Decision 6 — the user-facing task catalogue

`rag_app.agents.task_specs` adds the four task kinds `study_notes`, `change_report`
(a diff between two document editions, e.g. two OWASP Top 10 years), `stack_checklist`,
`threat_model`, each a `TaskSpec`: its input fields, the output artifact's required keys,
a short acceptance-criteria list the reviewer step (Decision 2's loop) applies, and its
own read-only tool allow-list drawn from this block's single tool registry
(`rag_app.agents.tools.TOOL_SPECS`, an explicit per-task-kind list; capped at 5,
`MAX_TOOLS_PER_TASK`, the same cap `rag_app.agents.registry`'s per-request allow-list uses
today, kept as an independent constant to avoid wiring two different policies together).
`validate_task_specs()` runs at import time (same "raise, never trim" convention as
`rag_app.agents.registry.validate_registry`): every input/output field name is non-empty
and unique, every allowed tool is registered, every task kind's `max_rounds_for` stays
within `HARD_CAP`, and -- the composition rule below -- every allowed tool is also in the
general (no-department) per-request allow-list.

**Change report compares two document editions, not two corpus versions.** The default
corpus names two edition pairs that share a topic under a different slug per edition (an
OWASP Top 10 category moving between editions, e.g. injection's category code or a
category's notable weaknesses list changing) -- never the SAME document slug reloaded
under a different `corpus_versions` row, which is what the tools-layer corpus-version diff
answers instead (a different, lower-level question: "did this exact document change
between two index loads"). `change_report`'s input is `topic` + `from_document` +
`to_document` (two slugs the writer step reads with `search_corpus`/`get_document_section`
and diffs itself), not a single slug fed into the corpus-version tool.

**Tool allow-list composition:** a task kind's `allowed_tools` must be a subset of the
general per-request allow-list (`rag_app.agents.registry.build_allow_list` with no
department) -- it may only narrow that list, never add a tool the router would never hand
any request in the first place. The list one real REQUEST may call is a further
intersection with the requesting department's own row (`effective_tools`): a department
whose row forbids a tool the task kind names (e.g. the demo department, which only ever
gets `simple=True` tools) never gets to call it even though the task kind lists it.

**Loop limits:** `study_notes` is the one real `QUICK_TASK_KINDS` member (2 rounds) --
bounded summarisation needs less rework than synthesis. `change_report`,
`stack_checklist` and `threat_model` all get the default 3 rounds -- comparing two
document editions, cross-referencing a stack with a per-item citation to verify, or
listing threats with mitigations, all have more to get wrong on a first draft than a
bounded summary. This replaces the old `"quick_task"` placeholder
`rag_app.agents.catalogue` carried from its own first version.

**Citation slot (typed, not filled here):** `stack_checklist.cwe_kev_refs` and
`threat_model.capec_refs` are output fields this block declares but leaves empty — **no
record tools and no CWE/CAPEC data are added in this block.** A later piece of work
populates them, using record tools a later piece of work also adds; the golden tasks in
`backend/eval/agent_golden_tasks.json` show the field as an empty list for exactly that
reason, never an invented citation.

**Per-item citations are a checkable shape, not just acceptance-criteria wording.** Every
output field whose acceptance criterion reads "every X cites at least one corpus source"
(`study_notes.key_points`, `change_report.changes`, `stack_checklist.checklist_items`,
`threat_model.threats`, named by `TaskSpec.cited_fields`) is a list of
`{"text": str, "sources": [str, ...]}` objects, never a plain string -- `sources` must be a
non-empty list. A plain string or a missing/empty `sources` list fails
`validate_golden_task` directly; the criterion is no longer only prose a reviewer has to
remember to check.

**Untrusted-data handling:** `wrap_task_input` wraps every raw input value with
`rag_app.guardrails.wrap_untrusted` before a future writer/researcher step ever sees it —
the input fields of a `study_notes`/`change_report`/`stack_checklist`/`threat_model` request
are free text a user supplies (a topic, two document slugs, a stack description, a system
description), same untrusted-data contract as every other user-supplied text in this
codebase. It also fails closed on a key mismatch (a stray or missing input key raises
instead of being silently forwarded or silently dropped) and on a non-string value (an
int, a list, `None`...), which is rejected rather than reaching `wrap_untrusted` unwrapped.

**Golden tasks:** `backend/eval/agent_golden_tasks.json` has >= 3 items per task kind, each
validated against its kind's `TaskSpec` by `load_golden_tasks`/`validate_golden_task` (exact
input/output key sets, non-empty values, the per-item citation element shape above, the
citation field a list). Every `change_report` item's listed change and every item's source
slugs were checked by the implementing agent against the real fetched text of the two
documents named (e.g. an OWASP Top 10 category's rank or notable-weaknesses-list wording
between two editions) -- no invented change, and no source slug cited for a topic that
document does not actually cover. **These are drafts the implementing agent wrote** — the
user reviews them before this work is considered final (no invented "expected" answers).

**Residual risk (disclosed):** these task kinds are referenced by name only — nothing in
this block builds a writer/reviewer prompt, calls `rag_app.agents.graph.run_agent_task` with
one of them, or exercises the allow-list against a live tool call; that wiring is later work
(dormant by design, same as Decision 4).

## What is NOT in this block

T17.1.5 (checkpointer persistence + its migration) and T17.1.7 (OTel spans to Langfuse) —
17-C2. A live router/job caller — 17-C2/17-D1 (Decision 4). The MCP-exposed, LLM-judged
`verify_content_against_corpus` with a "contradicted" verdict — T17.4.7 (block 17-F).

Record tools and real CWE/CAPEC citation data for the checklist/threat-model task kinds,
and any live writer/reviewer prompt or researcher step for a user-facing task kind, are
added by later work (Decision 6).
