# ADR phase 15 — Live requests panel backend (block 15-reqpanel-be, T15.15.1)

- **Status:** Done for T15.15.1's declared scope — one `request_log` table (migration
  0021, renumbered from 0020 onto `next`'s actual head, dsar-export's 0020 `data_exports`,
  at update-merge time, DEC-075), metadata-only (never request/response content), filters
  (`GET /admin/requests`)
  and three admin actions (`POST /admin/requests/{id}/actions`: suspend user, block IP,
  switch off a feature), admin-only, step-up (MFA) gated, audited, 7-day retention
  (DEC-106). **Updated by block `reqpanel-wire` (T15.15.3, DEC-129, see below):** chat,
  login and MFA step-up now write rows through the real routes; the "block IP" action's
  switch is still not enforced anywhere — see "Self-reported boundaries" below, written at
  the same time as the design, not after.
- **Branch:** `blk/15-reqpanel-be` (worktree-policy-v2, from `next` @ `85b073b`).
- **Related:** `docs/adr/adr_phase15_switches.md` (the machinery every action here reuses);
  `rag_app.db.models.RequestLog`'s own docstring (full schema rationale);
  `rag_app.request_log.store` (the implementation); `rag_app.api.admin_requests` (the API).

## Context

PARALLEL_PLAN's `15-reqpanel-be` entry asks for "a metadata-only request log … short
retention + purge step, filters API, actions (suspend user, block IP via HMAC list, switch
off feature)" with actions explicitly instructed to "call the merged 15-switches-be code".
Two other blocks ran in the same window as this one: `15-switches-wire` (declared touches:
`switches/**`, `api/admin_switches.py`, `api/deps.py`, `api/app.py`, `api/conversations.py`,
`test_switches_api.py`, `test_switches_store.py`) and `inactive-accounts` (declared touches
include `purger.py`) — the project's parallel-worktree concurrency rule forbids editing
either block's declared files while they run, which directly shapes two of the decisions
below.

## Decision

**One table, metadata only, same "never content" discipline as `audit_events`.**
`request_log` (0021) carries time, an opaque `user_id` (no FK, same shape as
`AuditEvent.user_id`), `kind`/`result` (free-form short labels, not a closed vocabulary —
a future call site names its own request kind), `latency_ms`/`tokens`, `suspicion_reason`
and `ip_hmac` (never a raw address). `rag_app.request_log.store.record_request`'s own
parameter list has no content-shaped field at all — proven structurally in
`test_request_log_store.py`, not just asserted by convention.

**Actions reuse `rag_app.switches.store` by IMPORTING it, never editing it.** "Suspend
user" (`accounts:suspend_user:<uuid>`) and "switch off a feature" (`rollout:<feature_id>`)
call the two builder functions that already exist there — no file edit needed. "Block IP"
needs a switch id that does not exist yet (`accounts:block_ip:<ip_hmac>`); rather than add
a builder function to `rag_app.switches.store` (declared by the concurrently-running
`15-switches-wire`), `rag_app.api.admin_requests` builds the id string inline and calls
`set_switch` directly — same category (`accounts`), same validation path, zero behaviour
difference from a "real" builder function, and no collision with a running sibling's files.

**Retention is a standalone CLI + role, not a `purger.py` edit.** `inactive-accounts`
declares `purger.py` in its own touches and is running concurrently; folding the 7-day
sweep (DEC-106) into `Purger._run_locked` would collide with it. `rag_app.request_log.store`
instead ships its own `retain`/`loop` CLI and `secrag_retention` grant — the exact same
shape `rag_app.audit`'s own retention sweep already uses for `audit_events` (a role that
pre-dates this block, created once in `db/roles.sql`).

**The router is a file outside `rag_app.api.features/`, discovered via a one-line shim** —
same "a new feature is a new file" contract `rag_app.api.admin_switches`/
`rag_app.api.features.switches` already established (T15.10.1): `rag_app.api.admin_requests`
is the declared file, `rag_app.api.features.reqpanel` is the one-line
`from rag_app.api import admin_requests` shim.

## Self-reported boundaries (written alongside the design, DA-13-J2-1's lesson)

- **"Block IP" has no real-request-path enforcement yet.** The action sets
  `accounts:block_ip:<ip_hmac>` (a real write, a real audit row) but nothing in a request
  path checks it — `api/deps.py`'s client-IP resolution is the natural call site, and it is
  not in this block's own declared touches (and may be another block's at any given time).
  A follow-up block wires the real check once that file is free to edit, same deferral
  shape `15-switches-be` itself used for Chat/General.
- **`/admin/switches`' own `enforced` field cannot say so yet either.** Honestly reporting
  "block IP" as not-yet-enforced (the same `enforced: bool` field `15-switches-be`'s fix
  round 1 added) needs one line in `rag_app.api.admin_switches.NOT_YET_ENFORCED_PREFIXES`
  — that file is `15-switches-wire`'s right now. Recommended next step: `15-switches-wire`
  (already touching exactly that file/tuple for Chat/General) adds
  `"accounts:block_ip:"` to the tuple as part of its own close-out.
- **No request path writes a `request_log` row yet.** This block ships the store, the API
  and the retention sweep — populating the log from real chat/login/etc. traffic means
  touching each of those request paths' own files, none of which are in this block's
  declared touches (and several are concurrently owned). The panel is fully functional
  against rows written directly through `rag_app.request_log.store.record_request` (proven
  end-to-end by this block's own tests); wiring real call sites is a follow-up.
- **The retention sweep is not yet wired into a compose service or a k8s CronJob.** Same
  shape as `audit-retention-cronjob.yaml` shipping suspended ahead of `audit_events`
  existing — the CLI/role exist and are tested (`test_request_log_store.py`'s retention
  tests call the sweep function directly), but no scheduler invokes them yet.

## Update (T15.15.3, block `reqpanel-wire`, DEC-129) — wiring real request paths

**`record_request_safe` (new, in `rag_app.request_log.store`) is the one failure-tolerant
entry point every real path below calls.** Its own short-lived session off a lazily built,
process-wide pooled engine (built once under a lock, same shape as
`rag_app.api.conversations._stream_session_factory`) — never a fresh engine per call, which
would add real connection-setup overhead to every single chat turn or login. Any exception
(DB down, pool exhausted) is caught and logged by class name only, never re-raised: the
request it describes finishes exactly as it would without this call existing at all.

- **Chat** (`rag_app.api.conversations.chat_stream`, `POST /chat/stream` — today's only chat
  route; v1 and v2 share the same backend turn shape, DEC-125): the SSE generator
  (`_chat_events`) sets a mutable `result_holder` at each of its own existing exit points
  (blocked/key-unavailable/storage-failed/retrieval-failed/generation-failed/interrupted/ok);
  `_chat_events_with_metrics` wraps it in one `try/finally` so exactly one row is written
  per real turn, whatever the exit path, read back from `result_holder` — never duplicated,
  never skipped. `rag_app.assistant.core.record_chat_request` is the ONE place that fixes
  `kind="chat"` and forwards to `record_request_safe`, so a future v2 chat route reuses it
  rather than re-deriving the same mapping (this is what DEC-125 asked for: "new chat logic
  lives in assistant/core.py so it is shared by v1 and the future v2").
- **Login** (`rag_app.api.auth.login`): a `record_request_safe` call next to each existing
  `audit.record_event` call, on the SAME five outcomes that route already distinguishes
  (`locked`, `invalid_credentials`, `account_suspended`, `general_lockdown`, `success`).
  `suspicion_reason="repeated_failures"` is set ONLY on the `locked` branch — the ONE place
  an existing guard (the per-email lockout counter) has already decided this address crossed
  its own threshold; an ordinary single wrong password carries no suspicion label. The
  per-IP spraying guard (`rag_app.spray_guard`) raises its own 429 AFTER this row is already
  written for the current attempt, so a sprayed attempt's own row never gets a special
  suspicion label either — a disclosed limitation, not a bug: the spray guard's decision is
  about the attacker's PATTERN across many different accounts/addresses, not about any one
  attempt in isolation, and it already has its own real-time 429 + rate-limit-block audit
  row independent of this log.
- **MFA step-up** (`rag_app.api.admin.mfa_step_up`, `POST /account/mfa/step-up` — the actual
  re-authentication gate; enroll/confirm are account-setup, not an attack-relevant surface,
  and are out of this row's scope): same shape as login, on its three outcomes (`locked`,
  `failure`, `success`), `suspicion_reason="repeated_failures"` only on `locked` (the
  per-account MFA-lockout guard already decided).
- **Agent-tool calls:** no real call site exists anywhere in this tree yet (`agent_tools:`
  today is only an emergency-switch id prefix, X13 dormant — the pipeline it would gate does
  not exist). Per this row's own instructions, the hook is a documented paragraph in
  `rag_app.request_log.store`'s own module docstring: the future call site should call
  `record_request_safe(kind="agent_tool", ...)`.

**`backend/src/rag_app/api/admin.py` was not in this block's original declared `touches`**
(MFA step-up lives there, not in `auth.py`) — added to `PARALLEL_PLAN.md`'s `touches` for
`reqpanel-wire` before editing it (living graph rule), checked against every currently
`running` sibling (no collision). `python tools/ops/dag.py validate` then reports exactly
one new `ERROR` (`reqpanel-wire` ~ `21-B`, both touching `admin.py` verbatim) — `21-B` is
`status: todo`, deep in Phase 21 behind `21-0`, not scheduled anywhere near this block's own
short lifetime; see this block's own `status/blocks/reqpanel-wire.md` "Needs the user's
decision" for the orchestrator's options.

### Self-reported boundary (this update)

**Latency budget:** not re-measured with a dedicated micro-benchmark in this block — the
existing `gate.sh --full` `latency` step already exercises `/chat/stream` under this new
code on every run, and the write itself is one more INSERT on an already-pooled connection
(the same marginal cost `rag_app.audit.record_event`'s own writes already add on these same
paths), so no new, separate timing test was written; the gate's own `latency` step is the
real check this row's own "latency budget unchanged" wording actually points at.
