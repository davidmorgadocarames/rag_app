# ADR phase 17 — Per-account document-request token bucket (block docgen-bucket, T17.3b.6)

- **Status:** Done, **dormant** (X13, DEC-076). One `doc_token_buckets` table (migration
  0023), `GET /admin/doc-bucket/{user_id}` + `PUT /admin/doc-bucket/{user_id}/{channel}`,
  an admin "Doc bucket" dashboard section. Nothing in the normal (prod) shape mounts either
  route or shows the section — the only planned consumers, `17-doc-gen`'s enqueue path and
  `17-mcp-docgen`'s MCP tool, are not built yet.
- **Branch:** `blk/docgen-bucket` (from `next` @ `cbff7d4`).
- **Related:** `PHASE_PLANNING.md` §17.3b ("Token bucket" item); `PARALLEL_PLAN.md` block
  `docgen-bucket`; `rag_app.quota.doc_bucket`'s own module docstring (full formula); the
  future `17-doc-gen` (enqueue check) and `17-mcp-docgen` (MCP tool) blocks, both declared
  as hard dependents on this one.

## Context

Document generation (CV, article, technical-report, e-mail draft — `17.3b`) will run an
LLM call plus, for most templates, a sandboxed LaTeX compile: real cost per request, worth
capping independently of the existing global daily-answer cap (`rag_app.usage_cap`) and the
per-user daily LLM-token budget (`rag_app.token_budget`) — neither of those is per-REQUEST-
TYPE or per-CHANNEL, and a stolen MCP personal access token should never be able to drain
an account's own web-chat allowance (or vice versa).

The consuming features (`17-doc-gen`, `17-mcp-docgen`) are planned for later blocks in this
sub-phase and are not built yet. Per X13 ("unfinished features merge into `next` and ship
DORMANT"), this block ships the bucket mechanism and its admin surface complete and tested,
but unreachable in production until a later block both builds a real caller and a
promotion flips the registration.

## Decision

**Two independent buckets per account**, keyed `(user_id, channel)` with `channel ∈
{"web", "mcp"}` — never one shared counter. A burst through one channel cannot touch the
other (PARALLEL_PLAN's own acceptance test for this block).

**Atomicity without a row lock the caller manages.** `rag_app.quota.doc_bucket.consume()`
is one SQL statement — `INSERT ... ON CONFLICT (user_id, channel) DO UPDATE ... WHERE
<lazily-refilled tokens> >= 1 RETURNING ...` — the exact template already used by
`rag_app.usage_cap.reserve_answer` (the global daily cap) and
`rag_app.alerts.events.record_security_event`. Postgres takes the row's lock for the
`UPDATE` and re-evaluates the `WHERE` clause against the row's latest committed version, so
two concurrent requests racing the last token can never both succeed. Proved against a real
database with a real `ThreadPoolExecutor` (not mocked) in `test_doc_bucket.py`'s
`test_concurrent_consume_never_overdraws_the_bucket`: 25 threads against a bucket that can
satisfy 3 of them yield exactly 3 successes, every run.

**Lazy refill, no cron.** Each row stores a `refill_anchor` timestamp instead of a
precise "last refilled at" instant. Every read/write computes
`whole_intervals = floor((now - refill_anchor) / refill_seconds)`, clamps
`tokens + whole_intervals` to `capacity`, and — only on a write — advances `refill_anchor`
by exactly `whole_intervals * refill_seconds` seconds, never the full elapsed time, so a
fractional interval already in progress is never lost. Nothing runs on a timer; refill is
purely a function of two stored timestamps and `now`.

**Defaults by account type are code constants** (`demo`: 5 tokens, +1 every 5h; `normal`:
20 tokens, +1 every 72 min — PHASE_PLANNING's own numbers), used only the first time a row
is created. `21-B` (the demo-department account-type signal) is a soft, not-yet-landed
dependency: every caller gets the `normal` profile until it lands — a documented limitation,
not a silent gap (PARALLEL_PLAN's own note on this block already says so).

**Admin override is a plain upsert that never resets usage.** `PUT
/admin/doc-bucket/{user_id}/{channel}` sets `capacity`/`refill_seconds` directly — creating
a full bucket if the account never used that channel, or only changing the limits if it
did (the current `tokens`/`refill_anchor` are left alone). Audited through the existing
`rag_app.admin_audit.record_admin_action` (writes both `admin_actions` and the generic
security audit log in the same call) — no new audit table, same discipline every other
admin mutation in this codebase already follows (e.g. `rag_app.switches.store.set_switch`).

**429 contract, ready for a future caller.** `consume()` returns a `ConsumeResult`
(`allowed`, `tokens_remaining`, `capacity`, `retry_after_seconds`, `next_token_at`) rather
than raising itself — the same layering `rag_app.usage_cap`/`rag_app.token_budget` already
use (a service module carries no FastAPI import; the route that calls it decides the HTTP
shape). The future `17-doc-gen`/`17-mcp-docgen` caller builds
`HTTPException(429, DOC_BUCKET_EXHAUSTED_MESSAGE, headers={"Retry-After":
str(result.retry_after_seconds)})` — the same `Retry-After` header shape every other 429 in
this codebase uses (the lockout routes in `rag_app.api.auth`/`rag_app.api.admin`).
`test_doc_bucket.py` exercises this exact shape end to end even with no route wired to it
yet.

**Burst → one deduped alert, not one per hit.** Every refused `consume()` call records ONE
`rag_app.alerts.record_security_event_safe(kind="doc_bucket_exhausted",
dedup_key="doc_bucket_exhausted")` occurrence — a storm-wide dedup key, same convention as
`account_lockout`/`mfa_lockout`: the hourly purge cycle sends one deduped e-mail per storm,
never one per request.

**Erasure (X3).** `user_id` is a real, direct FK to `users.id`; a leaf-first
`PURGE_STEPS` entry deletes a dead account's bucket rows outright (a pure usage counter,
never a security record) — defence in depth alongside `ON DELETE CASCADE`, same shape as
`daily_token_budget`'s own step.

## Self-reported boundaries (written alongside the design)

- **No real account-type signal yet.** Every account gets the `normal` profile's defaults
  (20 tokens, 72 min) until `21-B` lands and threads the demo-department flag through
  `consume()`'s `account_type` parameter — not a bug, the documented soft dependency this
  block was built against (PARALLEL_PLAN's own note).
- **No "reset to default" admin action.** An admin can only set NEW, explicit limits — to
  revert to the account type's defaults, they re-enter the known numbers (20/4320 for
  `normal`, 5/18000 for `demo`). Ladder reasoning (DEC-100): nothing in T17.3b.6's Done-when
  asked for a revert path, and the smallest complete solution does not add one speculatively.
  A follow-up `DELETE` endpoint (clear the override, fall back to defaults) is a reasonable
  addition once a real admin workflow actually asks for it.
- **The admin "Doc bucket" panel has no mockup** (same precedent `SwitchesPanel.tsx`/
  `AccountsPanel.tsx`/`InactiveAccountsPanel.tsx` already set) — reuses their card/form
  shapes rather than inventing new UI, appended after the existing sections.
- **Dormant means genuinely unreachable, not merely hidden.** Both routes are registered
  `stage="dormant"` (`rag_app.api.features.doc_bucket`) and the admin-panel section is
  filtered out of the nav unless `previewAll` (`AdminDashboard.tsx`'s `SECTION_DEFS`) — a
  request to either route gets a plain 404 in the normal shape, proved in
  `test_doc_bucket_api.py` and the frontend `bffRoutesFeatures.ts` guard in
  `bffRoutes.test.ts`. Flipping both registrations to `"launched"` (a reviewed commit) is
  the only change a future promotion needs once a real consumer exists — the `launch_target`
  for both is the block that lands `17-doc-gen` (the first real `consume()` call site on the
  web channel).
- **Concurrency proof scope.** The real-thread test proves no overdraw for one account's one
  channel under concurrent load on a single Postgres instance — it does not simulate a
  network partition or a Postgres failover mid-transaction; those are out of scope for a
  token-bucket row the same way they are for `usage_cap.reserve_answer`'s own, older proof.
