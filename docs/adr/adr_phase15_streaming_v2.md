# ADR phase 15 — Streaming v2 backend (block 15-stream-be, T15.13.1)

- **Status:** Done for T15.13.1's own scope: SSE events with an id + monotonic sequence
  number, ~50 ms token batching, Stop as its own POST (a cancel flag checked between
  pipeline events), Last-Event-ID replay with no duplicates, an `EventStore` interface + a
  Postgres implementation, a durable (resumable, idempotent) task, and a real TTFT
  measurement. **Dormant (X13, DEC-076)** — `rag_app.api.features.stream_v2`'s router is
  registered `stage="dormant"`; none of its three routes exist in the normal (prod) shape.
  The existing `POST /chat/stream` (T11.2.16, `rag_app.api.conversations`) is **unchanged**
  and keeps working exactly as before. The DA-15-D-1 streaming canary/PII look-behind fix
  (see "Security control fixed alongside this block" below) is a SEPARATE, non-dormant
  change to that existing path.
- **Branch:** `blk/15-stream-be` (`next`-based worktree, DEC-074/075).
- **Related:** `docs/adr/adr_phase15_security_advanced.md` (the canary/PII streaming
  look-behind fix, DA-15-D-1/-2); `docs/security/THREAT_MODEL.md` LLM-02; `docs/
  BACKEND_SCHEMA.md` §8 (migration 0015); PARALLEL_PLAN.md's `15-stream-be`/DEC-085 (17-D1
  owns the single Postgres job queue — this block's durable-task/lease shape is designed so
  17-D1 and 17-D3 can reuse the SAME contract, never a second, competing queue); 16b-0's req
  F (format-versioned envelopes from day one, `v` on every event/task).

## Context

The existing `/chat/stream` (T11.2.16) streams over SSE but has no event id/sequence number,
no Last-Event-ID replay, no separate Stop endpoint (a disconnect is the only way to stop a
turn today), and no durable server-side state a client could reconnect to after a network
drop mid-answer. T15.13.1 asks for a v2 streaming contract with those properties, built as
an EventStore the FUTURE Valkey implementation (16b-valkey-events) and the Phase 17 job
queue (17-D1/17-D3, DEC-085) can also build on — the interface has to be right before a
second implementation or a second consumer exists, not after.

## Decision

**`EventStore` as a `Protocol`, Postgres as the only implementation today.**
`rag_app.streaming.events.EventStore` declares `create_task`/`get_task`/`append_event`/
`events_since`/`request_cancel`/`set_status`/`try_acquire_lease`/`renew_lease`.
`PostgresEventStore` (migration 0015: `stream_tasks`/`stream_events`) is the only adapter
today — Postgres on every target, no paid Redis/Valkey dependency (DEC-085's own note).
`backend/tests/test_stream_events.py`'s `run_event_store_contract_tests` is written to be
re-run, unchanged, against a future `ValkeyEventStore` (16b-valkey-events, X12) — "is this a
correct EventStore" is defined once, not reinvented per adapter.

**Sequence allocation is one atomic `UPDATE ... RETURNING` per task** (`stream_tasks.
next_seq`), the same X10 shape `usage_daily`/`daily_token_budget` already use — never a
SELECT followed by a separate UPDATE, so two concurrent appenders for the same task (should
never happen by construction of the lease, but is still correct if it did) cannot collide on
`seq`. `stream_events`'s `UNIQUE (task_id, seq)` constraint makes a `Last-Event-ID` reconnect
duplicate-free BY CONSTRUCTION, not merely by convention: a repeated insert at an already-used
`seq` is a constraint violation, never a silent double-write.

**Durable task = resumable + idempotent via a lease, not (yet) a cross-process queue.**
`stream_tasks.lease_owner`/`lease_expires_at` let a different worker claim a task once the
previous owner's lease expires — the primitive DEC-085 asks this block to shape so 17-D1's
real job queue can build cross-worker resumption on top later. This block's own worker
still runs on the SAME process that accepted the request (a plain `threading.Thread`, the
same pattern `api.conversations.chat_stream` already uses) — see "Known limitations" below
for what that does and does not cover.

**~50 ms batching (`rag_app.streaming.batching.TokenBatcher`).** Time-based, not
size-based: a steady trickle of single characters still flushes on a ~50 ms cadence rather
than waiting indefinitely for a size threshold. Pure and clock-injectable — the runner
checks the clock once per pipeline event, the same point it already needs for the cancel
check, so no background timer thread is needed.

**Stop = its own POST, checked between pipeline events.** `POST /stream/v2/{task_id}/stop`
sets `stream_tasks.cancel_requested`; `rag_app.streaming.runner.run_stream_chat_task` reads
it between `generation.answer_question_stream`'s own yielded events — never mid-delta, the
same granularity `api.conversations._pipeline_events` already uses for a client disconnect.
On cancel: the batcher's remaining buffer is flushed once (nothing already generated is
lost), a `stopped` event carries the literal frozen text `"stopped by user"`, and the task
moves to `status="stopped"` — never `"done"`.

**Real TTFT.** `time.perf_counter()` is read once at task start and once at the runner's
first `StreamToken` — the SAME two points `rag_app.timing.mark_first_token` uses for the
existing path — and recorded as `ttft_ms` on the task's terminal (`done`) event. Real,
measured, not estimated; see "Known limitations" for where it is NOT yet exposed.

**Ownership: via the owning conversation, never a bare `user_id` on the task.**
`stream_tasks.conversation_id` → `conversations.id` (`ON DELETE CASCADE`), the SAME shape
`messages.conversation_id` already uses — no parallel source of truth for "who owns this".
`GET /stream/v2/{task_id}` and `POST /stream/v2/{task_id}/stop` both resolve ownership by
loading the task, then its conversation, then comparing `conversation.user_id` to the
caller — a 404, never a 403 (no existence leak), matching `api.conversations.
_get_owned_conversation`'s own contract. Both routes call `declare_owned_route` so the
generated ownership-coverage walker (T15.1.1) picks them up automatically.

**Erasure (X3) via cascade, not a batched `PurgeStep`.** `stream_tasks.conversation_id` is a
real FK to `conversations.id`, caught by `erasure.X3_FK_SCAN_SQL` regardless of the column's
name — covered by a new `erasure.X3_EXEMPTIONS` entry rather than a `PurgeStep`: `ON DELETE
CASCADE` means the EXISTING leaf-first `messages`/`conversations` steps already remove every
`stream_tasks` row (and, transitively, its own `stream_events` via a second cascade) the
moment the owning conversation is purged — there is no `:uid`-scoped batch to write; the
cascade is unconditional on the parent row's own deletion. `stream_events.task_id` targets
`stream_tasks`, not `users`/`conversations`/`messages`, so it is outside the FK-TARGET scan's
scope by design.

**Self-registered via `rag_app.api.features` (15-modular), not a hand-edited `app.py`.**
Despite the plan's literal path (`backend/src/rag_app/api/stream.py`), the router lives at
`rag_app.api.features.stream_v2` so `rag_app.api.registry.discover_feature_modules()` mounts
it with zero edits to `app.py` — the whole point of 15-modular, a hard dependency of this
block. See the block report's "files outside touches" for this deviation.

## Security control fixed alongside this block (DA-15-D-1/-2, not itself part of streaming v2)

The streaming canary/PII look-behind fix (`generation._StreamGuard`) applies to the
EXISTING `/chat/stream` path and is covered in full in
`docs/adr/adr_phase15_security_advanced.md`'s "Known limitations" and
`docs/security/THREAT_MODEL.md` LLM-02 — not repeated here. It ships non-dormant (security
controls are never dormant, X13) and is independent of whether streaming v2 itself ever
launches.

## Known limitations (self-reported, written at design time per the DA-13-J2-1 rule)

- **No message persistence yet.** `run_stream_chat_task` does not write the turn's question/
  answer into `conversations`/`messages` — it only writes `EventStore` rows. A client of v2
  today has no history across a page reload beyond what `events_since` can replay for an
  in-flight task; wiring persistence (reusing `api.conversations`'s own encrypt/`_persist_
  message` helpers) is scoped for whichever block actually launches this feature (its
  `launch_target`, to be set when that happens), not invented speculatively here.
- **Single-process worker, not yet a cross-process queue.** The lease exists so 17-D1's real
  job queue can build cross-worker resumption on top (DEC-085's own ask) — but THIS block's
  worker is a plain thread on the SAME process that accepted the request, same as the
  existing `/chat/stream`. A process restart mid-turn loses that turn's in-memory pipeline
  state (the EventStore rows already written survive; nothing resumes the LLM call itself).
  Real cross-process resumption is 17-D1/17-D3's own scope, not duplicated here.
- **Last-Event-ID replay is poll-based, not push-based.** `GET /stream/v2/{task_id}` polls
  `events_since` every `POLL_SECONDS` (0.05 s) rather than using Postgres `LISTEN`/`NOTIFY`
  or a push mechanism — simple and correct, at the cost of a small, bounded latency floor
  per poll. 16b-valkey-events (X12) is expected to use Valkey's own pub/sub for a push-based
  equivalent; this adapter does not need to match that latency, only the `EventStore`
  contract.
- **No dedicated retention sweep for `stream_tasks`/`stream_events` yet.** Rows are removed
  only via the `conversations` erasure cascade (see "Decision" above) or never, while a
  conversation stays open — a long-lived conversation with many v2 turns accumulates rows
  with no independent TTL. Low risk while the feature is dormant (unreachable from any live
  request); a documented follow-up (see `DEBT_REGISTER.md`) before launch, same shape as
  `login_lockouts`/`signup_invites`'s own age-based sweeps.
- **TTFT is recorded on the event, not yet a Prometheus metric.** `ttft_ms` is a real,
  measured value on every `done` event (`backend/tests/test_stream_runner.py` asserts it),
  but is not yet wired into `metrics.py` as its own histogram/label — a dormant feature's
  own metric is not yet exposed on the metrics port; a documented follow-up for whichever
  block launches this feature, not a silent gap.
- **One error code for every pipeline failure (`generation_failed`).** Unlike
  `api.conversations`'s `ERROR_RETRIEVAL`/`ERROR_GENERATION` split, this dormant MVP does not
  yet distinguish failure stages on the `error` event — acceptable for a feature nobody can
  reach yet; revisit before launch.
- **No `rag_app.features.REGISTRY` entry.** Mirrors the `dummy-feature` precedent exactly: a
  feature with no route mounted in the prod shape needs no `FeatureEntry` for the `registry`
  gate step's tag cross-check (that check only inspects the prod-shape app) — add one when
  this feature is actually launched, not before.
