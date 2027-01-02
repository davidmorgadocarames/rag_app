# ADR phase 17 — Generic async job queue + worker (block 17-D1, T17.2.1-3)

- **Status:** Done, **dormant** (X13, DEC-076). One `jobs` table (migration 0027),
  `rag_app.jobs.queue`/`rag_app.jobs.worker`, four dormant HTTP routes
  (`rag_app.api.features.jobs`). Nothing in the normal (prod) shape mounts a route or runs
  a worker against a real job — the first real producer (16b-roles-be's `chat_generation`)
  is not built yet.
- **Branch:** `blk/17-D1` (from `next` @ `fc0e5c7`).
- **Related:** `rag_app.streaming.events`/`rag_app.api.features.stream_v2` (15-stream-be —
  the lease/SSE-polling shapes this block reuses); the future **17-D2** (k3d KEDA scaling +
  connection budget + job erasure, depends on this block), **17-D3** (resumable per-job
  event table + idempotency keys), **16b-roles-be** (first real producer: `chat_generation`
  tasks), **17-tex-sandbox** (future producer: the LaTeX compiler job).

## Context

Phase 17 needs long-running work (an agentic chat turn, a document-generation job, a LaTeX
compile) to leave the request process entirely — one worker process claims it, runs it, and
reports progress/cancellation back, independent of which API replica accepted the request.
DEC-085 decided this is **one** shared mechanism: every later producer enqueues through the
same `jobs` table rather than inventing its own queue, scaler or lease.

No concrete producer exists yet in this block (16b-roles-be, the first one, is a later,
hard-dependent block) — per X13 the mechanism ships complete and tested, but unreachable in
production (a plain 404 on every route, no worker wired into any deployment target) until a
later block both builds a real caller and a promotion flips the registration.

## Decision

**One `jobs` table, `FOR UPDATE SKIP LOCKED` claim, `pg_notify` wake-up.**
`rag_app.jobs.queue.claim_next` atomically claims the OLDEST eligible row — a fresh `queued`
row (not cancelled, past its back-off `next_run_at`) OR a `starting`/`running` row whose
lease already expired — in one `UPDATE ... WHERE id = (SELECT ... FOR UPDATE SKIP LOCKED)`
statement; two workers polling at the same instant can never claim the same row (proved
against a real Postgres instance in `test_jobs_queue.py`'s
`test_claim_next_skip_locked_never_claims_a_row_locked_by_another_transaction`, which holds
an uncommitted row lock on one connection and shows a second connection's `SKIP LOCKED`
query skips it entirely). `enqueue()` issues `pg_notify('jobs_queue', ...)` so an idle
worker (`rag_app.jobs.worker.listen_for_wakeup`, `LISTEN jobs_queue` on a dedicated
connection) wakes up immediately instead of only polling; a missed notification is never
fatal — the worker's own bounded poll (`run_worker_loop`'s `poll_seconds`) is the fallback.

**Lease staleness is decided only by the row's own `lease_expires_at`**, the exact contract
`rag_app.streaming.events.PostgresEventStore.try_acquire_lease` already uses
(DA-15-stream-be-fix-1) — never by what a caller requests. A worker killed mid-job leaves its
lease to expire on its own; `claim_next` then reclaims the SAME row (never a duplicate),
`attempts` increments, and the harness decides retry-with-back-off vs `failed` once
`MAX_ATTEMPTS` is exceeded (`test_jobs_worker.py`'s
`test_a_crashed_worker_lease_expires_and_a_retry_runs_exactly_once_more`).

**Encrypted payload.** A job's input is user content — `enqueue()` Fernet-encrypts
`payload` with the OWNING user's per-user data key before it is ever written (same scheme
as `messages.content_encrypted`); the worker decrypts it only after successfully claiming
the job (`load_payload`).

**Status machine: `queued -> starting -> running -> done / failed / cancelled`.** `starting`
(claimed, handler not yet invoked) is distinct from `running` (the handler's own choice,
`mark_running`) so that cancelling an UNCLAIMED job is free — `request_cancel` moves a
`queued` row straight to `cancelled`, no lease involved — while a CLAIMED job instead gets
`cancel_requested = true`, read by the running worker BETWEEN the handler's own steps
(`JobContext.is_cancelled`, the exact granularity `stream_tasks.cancel_requested` already
uses for a client disconnect).

**Progress/SSE is a live indicator, not a replay log.** `revision` increments on every
status/progress change and is the literal SSE `id:` line
(`rag_app.api.features.jobs._sse_event`); a client reconnecting with `Last-Event-ID` gets
the CURRENT state once, if it is newer — never a backlog of every intermediate tick. This is
deliberately coarser than `stream_v2`'s full per-`seq` replay: the per-job event table that
replays missed OUTPUT chunks after a disconnect is **17-D3's own T17.2.7**, a genuinely
different need (resumable job OUTPUT, not a progress percentage).

**Worker harness: same image, different command.** `rag_app.jobs.worker` has no FastAPI
import (mirrors the existing `rag_app.job_features` split for the unrelated periodic-purge
jobs) — `run_worker_loop` is a plain claim/dispatch/retry loop a future `SECRAG_ROLE=worker`
process (16b-roles-be) runs as its entire job; nothing in this block wires a command or a
deployment target to it yet.

**Erasure (X3).** `user_id` is a real, direct FK to `users.id`; a leaf-first `PURGE_STEPS`
entry deletes a dead account's job rows outright (disposable operational state, never a
security record) — defence in depth alongside `ON DELETE CASCADE`, same shape as
`doc_token_buckets`'/`daily_token_budget`'s own steps.

## Self-reported boundaries (written alongside the design)

- **No genuine multi-thread race test for `claim_next` itself.** The SKIP LOCKED proof uses
  two explicit, manually-held transactions (deterministic) rather than real concurrent
  threads racing `claim_next`'s own commit — the underlying Postgres mechanism is the same
  either way, but a flakier, genuinely-concurrent stress test is not included here.
- **No handler exists yet.** This block ships the queue/worker/HTTP harness only; the first
  real `kind` handler (16b-roles-be's `chat_generation`) is a later, hard-dependent block.
  `test_jobs_worker.py` exercises the harness with throwaway test handlers (echo, always-
  fail, cancel-on-request) rather than a production workload.
- **The worker is not wired into any deployment target.** No compose service, k8s
  Deployment or `SECRAG_ROLE=worker` command runs `rag_app.jobs.worker` anywhere yet — that is
  16b-roles-k8s's/16b-roles-be's own scope (both depend on this block).
- **`error` is plain text, not encrypted.** Only `payload` (the job's input) is Fernet-
  encrypted, per T17.2.1's own wording. A handler's `JobFailed(error=...)` message is
  expected to be a short, user-safe string (never a raw exception/traceback — the full
  exception is logged server-side via `logger.exception`, never stored on the row) — the
  same "never log/store the secret-shaped detail" discipline the rest of the codebase
  already follows, but there is no runtime check forcing a handler to comply.
- **SSE progress polls the database**, the same shape `stream_v2` already uses, not a true
  push over the HTTP connection — acceptable at this poll interval (0.2 s) for a progress
  indicator, same trade-off `stream_v2` already made and already ships with.

## Fix round 1 (DA-17-D1 findings, 2026-12-22)

- **DA-17-D1-1 (blocker) resolved — the cancel/retry race.** `rag_app.jobs.queue.
  requeue_with_backoff` now refuses to requeue a job whose `cancel_requested` flag is
  already set: in the SAME atomic UPDATE it finishes the job `cancelled` instead (lease
  released), regardless of how many retry attempts remain. Previously, a handler that
  raised a plain, unrelated exception (e.g. a transient timeout) WHILE a separate
  `request_cancel` call had already set the flag mid-run — never itself observed by the
  handler via `JobContext.is_cancelled` — put the row back to `status='queued'` with
  `cancel_requested` still true. No branch of `claim_next`'s WHERE clause ever matches such
  a row again (not `queued AND NOT cancel_requested`, and no longer `starting`/`running`
  either), so it was stuck forever: unclaimable, never terminal. Enforced inside `queue.py`
  itself (not by a check in the worker's call site) so every current and future caller is
  safe by construction. Checked separately: `request_cancel` on a job that is `queued` but
  never yet claimed already transitioned it straight to `cancelled` (no lease involved) —
  that path needed no change.
- **Second partial index.** Migration 0027 (same file, still unmerged) gained
  `ix_jobs_lease_reclaim ON jobs (lease_expires_at) WHERE status IN ('starting',
  'running')`, covering `claim_next`'s stale-lease-reclaim branch — previously only the
  `queued` branch had an index (`ix_jobs_claimable`), and the reclaim branch fell back to a
  sequential scan.
- **SSE fresh-connection state.** `rag_app.api.features.jobs._follow` now emits the job's
  current state on the very first poll even when its `revision` is still `0` (not yet
  claimed) and no `Last-Event-ID` was sent (`since_revision == 0`) — previously a client
  connecting immediately after `POST /jobs` saw nothing at all until the job's first claim
  bumped `revision` past `0`. A genuine reconnect with a real `Last-Event-ID` keeps the
  strict `>` comparison (never replays a state the client already has).
