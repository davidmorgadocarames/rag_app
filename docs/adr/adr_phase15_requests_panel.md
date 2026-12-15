# ADR phase 15 — Live requests panel backend (block 15-reqpanel-be, T15.15.1)

- **Status:** Done for T15.15.1's declared scope — one `request_log` table (migration
  0021, renumbered from 0020 onto `next`'s actual head, dsar-export's 0020 `data_exports`,
  at update-merge time, DEC-075), metadata-only (never request/response content), filters
  (`GET /admin/requests`)
  and three admin actions (`POST /admin/requests/{id}/actions`: suspend user, block IP,
  switch off a feature), admin-only, step-up (MFA) gated, audited, 7-day retention
  (DEC-106). No request path yet writes a row, and the "block IP" action's switch is not
  yet enforced anywhere — see "Self-reported boundaries" below, written at the same time
  as the design, not after.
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
