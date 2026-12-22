# ADR — Agent tool bounds (security review 2026-12-22, M4 + L7)

- **Status:** Done. Block `agent-tool-bounds` (branch `blk/sec-agent-bounds`).
- **Related:** `docs/adr/adr_phase17_agents.md` (the graph/registry/tools this ADR bounds
  further, not replaces); `status/proposals/2026-12-22_revision-seguridad-next.md` M4/L7
  (the findings this block fixes); DEC-153 (exposure flags, the scope seam this block does
  not change).
- **Scope:** `backend/src/rag_app/agents/tools.py`, `agents/registry.py`, `agents/graph.py`,
  plus one small, necessary change outside this block's declared `touches` --
  `rag_app.indexing.activate_corpus_version` (see "Deviation" below).

## Context

M4 found four gaps in the dormant (X13) agent-tool stack, all exploitable once a live
caller exists (the in-process graph today; external MCP clients over `/api/mcp`, 17-F,
tomorrow — every one of these four tools is already `exposure="external"`):

1. No schema or size bound on a model-supplied tool argument — `call_tool` passed
   `**kwargs` straight to `ToolSpec.run`.
2. `verify_content_against_corpus` reranks one claim PER SENTENCE of `content`, with no cap
   — an unbounded `content` starves the shared, concurrency-capped reranker (T11.4.1).
3. `GraphLimits.timeout_s` was only checked BEFORE each tool call in `research` — a single
   call that itself ran long had nothing bounding it.
4. `research`'s tool output was computed and discarded; `run_agent_task` never passed it to
   the writer — a functional bug, not just a security gap.

L7 found a fifth, narrower gap: `compare_corpus_versions` accepted ANY row ever inserted
into `corpus_versions` (via `register_corpus_version`), including a shadow-exam candidate
that has never been promoted — the corpus-change process's own rule ("nothing is active
until the shadow exam passes") was enforced everywhere else but this one tool.

## Decision 1 (M4) — per-tool pydantic argument schemas, validated in `call_tool`

Every `ToolSpec` now carries an optional `args_model: type[BaseModel] | None`. The four
shipped tools each get one (`SearchCorpusArgs`, `GetDocumentSectionArgs`,
`CompareCorpusVersionsArgs`, `VerifyContentAgainstCorpusArgs`, all in `agents/tools.py`),
each `extra="forbid"` (reject an unexpected key — same mass-assignment defence as the API's
`StrictModel`, not reused directly to keep `rag_app.agents` free of an `rag_app.api`
import) with a `max_length` on every string field and `strict=True` on the two int fields
(`from_version`/`to_version` — a numeric string or a bool must never coerce into a version
number; Python's `bool` is an `int` subclass, the exact confusion `_scoped_chunk_rows`
already guarded against at the tool-body layer — this is the SAME guard one layer earlier).

`registry.call_tool` validates `kwargs` against `spec.args_model` (when one is declared)
BEFORE calling `spec.run` — a violation raises `ToolArgumentError` (a new, distinct
exception from `ToolNotAllowedError`: that one is about WHICH tool, this one is about the
SHAPE of its arguments), and `spec.run` never executes. A spec with no `args_model` (only
ad-hoc test fixtures) is passed through unvalidated — no behaviour change for those.

**Boundary:** this bounds *shape* (type, length, unexpected keys), not *content* — a
`query` within the length cap can still be a prompt injection; that is `wrap_untrusted`'s
and the retrieval pipeline's job, unchanged by this block.

## Decision 2 (M4) — `verify_content_against_corpus` caps claims, not just characters

`VerifyContentAgainstCorpusArgs.content` has a `max_length` (20,000 chars) as a coarse
backstop, but the real cost driver is the number of SENTENCES `content` splits into, which
the schema cannot see (splitting happens inside the tool body). `MAX_VERIFY_CLAIMS = 20`
truncates the claim list inside `verify_content_against_corpus` itself, after splitting,
and the output says `(truncated at 20 claims)` when it does — same "clear error/signal
back", not a silent drop.

## Decision 3 (M4) — `get_document_section`'s `section` is escaped before ILIKE

`_escape_ilike` backslash-escapes `%`, `_` and the backslash itself before `section` is
wrapped in `%...%` and bound as `:section`. Postgres's `LIKE`/`ILIKE` default escape
character is already backslash, so no `ESCAPE` clause is needed. This closes the one
remaining unescaped-wildcard gap M4 named in the same file the other three fixes touch.

## Decision 4 (M4) — the step timeout is enforced DURING a call, not just between calls

`research`'s loop used to check `time.monotonic() - started_at > limits.timeout_s` only
before starting the NEXT call — a single slow call (the last one, or the only one) had
nothing bounding it from the inside. Each `call_tool(...)` now runs in a
`concurrent.futures.ThreadPoolExecutor(max_workers=1)` and the loop waits on it with
`future.result(timeout=remaining)`, where `remaining` is the budget left from
`limits.timeout_s`. A slow call that overruns raises `StepBudgetExceededError` as soon as
the remaining budget is exhausted, not only on the next iteration (which may never come).

**Self-reported boundary (disclosed, not hidden):** `future.result(timeout=...)` bounds
the CALLER's wait, not the callee — Python has no portable way to pre-empt a running
thread executing synchronous code. On timeout, `pool.shutdown(wait=False)` returns
immediately (so the caller is never blocked waiting for the orphaned call to finish), but
the underlying worker thread keeps running until the slow call itself returns or raises. If
that call still holds `ctx.session` (a SQLAlchemy `Session`, not thread-safe) when the
researcher step's caller reuses the SAME `ctx` from another thread afterwards, that is a
real hazard. This is acceptable **only** because this whole stack is X13 dormant — nothing
calls `run_agent_task` from a live request yet. The block that wires a live caller
(17-C2/17-D1, per `adr_phase17_agents.md`'s Decision 4) must either (a) give each task its
own `ToolContext`/session, never reused after a step returns (the natural shape for a
per-task job worker), or (b) replace the thread-wrapper with a real cancellable deadline
passed down into `rag_app.reranking.retrieve` itself (the M4 proposal's own alternative
suggestion). This ADR records the boundary now so that block does not have to rediscover it.

## Decision 5 (M4) — the researcher's output now reaches the writer

`research` returns `tuple[tuple[str, ...], tuple[str, ...]]` (tool names AND their text
output) instead of just the names — the second half used to be computed and discarded.
`run_agent_task`'s `write_fn` signature becomes `Callable[[str | None, str], str]`
(critique, `research_context` — the joined tool outputs); `run_writer_reviewer_loop` itself
is UNCHANGED (`Callable[[str | None], str]`) — `run_agent_task` wraps `write_fn` in a
closure that captures `research_context`, so the loop's own unit tests (which call it
directly, with no research step at all) need no signature change.

## Decision 6 (L7) — `compare_corpus_versions` reads active-or-previously-active only

The explicit-version read in `_scoped_chunk_rows` checked an argument against "every row in
`corpus_versions`" (`SELECT version FROM corpus_versions`, no `WHERE`). It now checks
against `SELECT version FROM corpus_versions WHERE active OR retired_at IS NOT NULL`.

**No new migration.** `corpus_versions.retired_at` already exists (migration 0019) and was
never written anywhere — this block repurposes it rather than adding a `promoted_at`
column (the proposal's own suggested alternative), since the existing column already means
exactly "no longer active" and a migration was avoidable. `rag_app.indexing.
activate_corpus_version` now sets `retired_at = COALESCE(retired_at, now())` on the row it
deactivates (first deactivation only — `COALESCE` keeps the earliest timestamp, so
reactivating and deactivating the same version again does not move it) and clears
`retired_at` on the row it activates (an active row is, by definition, not retired — this
is what makes "activate the previous version" (the rollback case
`activate_corpus_version`'s own docstring already describes) a real, readable rollback
through `compare_corpus_versions`, not a version that stays refused forever once it is no
longer the CURRENT active one).

**Deviation (F59):** `rag_app.indexing` and `backend/tests/test_indexing.py` are outside
this block's declared `touches` (`agents/tools.py`, `agents/registry.py`, `agents/graph.py`,
`backend/tests/test_agents_*.py`, this ADR). Reusing the existing `retired_at` column
instead of adding a migration was the smaller change, but it still requires
`activate_corpus_version` (the only code that ever flips `active`) to write it — there is
no way to satisfy L7's actual security property (comparisons across a version that was
legitimately active in the past keep working; a never-promoted candidate does not) by
editing `agents/tools.py` alone. Recorded in `status/blocks/sec-agent-bounds.md` BEFORE the
change was made, per F59; the orchestrator adds the file to `PARALLEL_PLAN.md`'s graph.

## X13 — stays dormant

None of this block's changes mount a route, a job, or a router branch. The four tools are
still reachable only from this module's own unit tests and from `rag_app.agents.graph`
until a later block wires a live caller (17-C2/17-D1) — the security controls added here
(argument schemas, the verify-claims cap, the in-call timeout, the L7 version filter) are
NOT dormant themselves (per X13's own rule: "security controls are never dormant") — they
are live and tested now, so the live caller inherits them for free once it exists.
