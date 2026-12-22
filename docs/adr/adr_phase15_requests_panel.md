# ADR phase 15 — Live requests panel backend (block 15-reqpanel-be, T15.15.1)

- **Status:** Done for T15.15.1's declared scope — one `request_log` table (migration
  0021, renumbered from 0020 onto `next`'s actual head, dsar-export's 0020 `data_exports`,
  at update-merge time, DEC-075), metadata-only (never request/response content), filters
  (`GET /admin/requests`)
  and three admin actions (`POST /admin/requests/{id}/actions`: suspend user, block IP,
  switch off a feature), admin-only, step-up (MFA) gated, audited, 7-day retention
  (DEC-106). **Updated by block `reqpanel-wire` (T15.15.3, DEC-129, see below):** chat,
  login and MFA step-up now write rows through the real routes. **Updated by block
  `block-ip-enforce` (DEBT-104, see below): "block IP" is now enforced for real** in a
  global request-path middleware — the gap this ADR's "Self-reported boundaries" section
  originally flagged is closed.
- **Branch:** `blk/15-reqpanel-be` (worktree-policy-v2, from `next` @ `85b073b`).
- **Related:** `docs/adr/adr_phase15_switches.md` (the machinery every action here reuses);
  `rag_app.db.models.RequestLog`'s own docstring (full schema rationale);
  `rag_app.request_log.store` (the implementation); `rag_app.api.admin_requests` (the API).

## Context

The project plan's `15-reqpanel-be` entry asks for "a metadata-only request log … short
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

- **"Block IP" has no real-request-path enforcement yet.** ~~The action sets
  `accounts:block_ip:<ip_hmac>` (a real write, a real audit row) but nothing in a request
  path checks it~~ **Closed by DEBT-104 (block `block-ip-enforce`) — see the "Update
  (DEBT-104)" section below.**
- **`/admin/switches`' own `enforced` field cannot say so yet either.** ~~Honestly reporting
  "block IP" as not-yet-enforced~~ **Closed alongside the point above — `accounts:block_ip:`
  removed from `NOT_YET_ENFORCED_PREFIXES`, `enforced: true` for real now.**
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
  its own threshold; an ordinary single wrong password carries no suspicion label.
  **Fixed in fix round 1 (DA-reqpanel-wire-2), see below:** originally the per-IP spraying
  guard (`rag_app.spray_guard`) raised its own 429 AFTER this row was already written for
  the current attempt, so a sprayed attempt's own row never got a special suspicion label —
  the row now waits for the guard to run first.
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
(MFA step-up lives there, not in `auth.py`) — added to the project plan's `touches` for
`reqpanel-wire` before editing it (living graph rule), checked against every currently
`running` sibling (no collision). `python tools/ops/dag.py validate` then reports exactly
one new `ERROR` (`reqpanel-wire` ~ `21-B`, both touching `admin.py` verbatim) — `21-B` is
`status: todo`, deep in Phase 21 behind `21-0`, not scheduled anywhere near this block's own
short lifetime; see this block's own "Needs the user's
decision" report section for the orchestrator's options.

### Self-reported boundary (this update)

**Latency budget:** not re-measured with a dedicated micro-benchmark in this block — the
existing `gate.sh --full` `latency` step already exercises `/chat/stream` under this new
code on every run, and the write itself is one more INSERT on an already-pooled connection
(the same marginal cost `rag_app.audit.record_event`'s own writes already add on these same
paths), so no new, separate timing test was written; the gate's own `latency` step is the
real check this row's own "latency budget unchanged" wording actually points at.

## Update (fix round 1 — DA-reqpanel-wire-1/2/3) — the log write never waits, the spray row is flagged, every SSE exit point is tested

**DA-reqpanel-wire-1 (high): `_log_session_factory`'s own pool was the SAME SQLAlchemy
default (`QueuePool(pool_size=5, max_overflow=10, timeout=30.0)`) `make_engine()` gives
every other caller.** Under exactly the traffic this feature targets (a login/MFA/chat
burst from one source), that pool could block a real request for up to 30 s before the
(already-swallowed) `TimeoutError` fired — the request never broke, but DEC-129 promises it
is never *slowed* either. Fixed: `_log_session_factory` now builds its own `create_engine`
call directly (not `make_engine()`) with a small, short-timeout pool
(`_LOG_POOL_SIZE=2`, `_LOG_MAX_OVERFLOW=3`, `_LOG_POOL_TIMEOUT_SECONDS=1.0` — see
`rag_app.request_log.store`'s own "Fix round 1" docstring section); exhaustion now fails in
~1 s instead of ~30 s, and the dropped write is counted
(`rag_app.metrics.REQUEST_LOG_WRITE_FAILED_TOTAL`, unlabelled) rather than only logged.
Proven by `test_record_request_safe_returns_quickly_when_its_own_pool_is_exhausted`
(`backend/tests/test_request_log_wiring.py`): holds every connection the pool can give out,
times the call, asserts it returns in well under the old 30 s bound and that the metric
incremented — this assertion is false against the pre-fix code (it would take ~30 s).

**Per-process connection budget (as of this fix, reviewed together per the DA's own ask —
not yet touching F97's separate, not-yet-merged `DB_POOL_SIZE`/`DB_MAX_OVERFLOW` env-based
fix on `blk/15-switches-fe`):**

| Pool | Module | `pool_size` | `max_overflow` | `pool_timeout` | Max connections |
| --- | --- | --- | --- | --- | --- |
| API request session | `rag_app.api.deps` | 5 (default) | 10 (default) | 30 s (default) | 15 |
| Chat stream session | `rag_app.api.conversations._stream_sessions` | 5 (default) | 10 (default) | 30 s (default) | 15 |
| v2 stream session (dormant) | `rag_app.api.stream_v2._sessions` | 5 (default) | 10 (default) | 30 s (default) | 15 |
| Request-log write (this fix) | `rag_app.request_log.store._log_sessions` | 2 | 3 | 1 s | 5 |

Four pools, 50 connections worst case for one API process today (unchanged by this fix
except the last row, which existed before this fix too — only its size/timeout shrank).
F97's own fix (once merged) makes the first three configurable via env, not this one on
purpose: this pool's small size and short timeout are the point, not a knob to widen.

**DA-reqpanel-wire-2 (medium): a spray-guard-blocked login attempt's row now carries
`suspicion_reason="ip_spray_blocked"`.** `rag_app.api.auth.login`'s `invalid_credentials`
branch now calls `spray_guard.record_spray_failure` BEFORE writing the `request_log` row
(previously after) — `result` stays `"invalid_credentials"` (the password really was wrong)
but the row gets the suspicion label exactly when the guard's own 429 fires, same "the guard
that already decided gets to label the row" convention the `locked` branch's own
`suspicion_reason="repeated_failures"` already uses. Proven by
`test_a_spray_guard_blocked_attempt_is_flagged_suspicious`: `SPRAY_GUARD_CAPACITY` ordinary
failures (random, never-reused emails, so the per-email lockout never fires) then one more
that trips the guard — only that last row carries the label.

**DA-reqpanel-wire-3 (low): one test per non-"ok" `_chat_events` exit point.** Previously
only `ok` and the chat failure-tolerance case were covered at the `request_log` level; added
one test each for `blocked` (daily answer cap), `key_unavailable`, `storage_failed`,
`retrieval_failed`, `generation_failed` and `interrupted` — each reusing the exact failure
injection `test_chat_stream.py` already proved for that failure, checked at the
`request_log` row level instead of the SSE error-event level.

## Update (T15.15.2, block 15-reqpanel-fe) — the admin "Requests" section

No mockup exists for this panel (same "no mockup, reuse the existing style" precedent
Audit/Accounts/Switches/Inactive accounts already set): `RequestsPanel.tsx` reuses their
exact `Th`/`ErrorLine`/`StatusBadge`/table/confirm-button shapes. A filter form exposes
exactly the six filters `GET /admin/requests` accepts (kind, result, user_id,
suspicious_only, since, until); each row offers only the actions the backend can actually
apply to it ("Suspend user" only when `user_id` is set, "Block IP" only when `ip_hmac` is
set — both honestly hidden rather than offered and then 400ing; "Switch off feature" is
always offered, with its own inline feature-id field), each confirm-then-act, same shape as
`SwitchesPanel.tsx`'s own "Clear" button. `resultTone` (`lib/adminRequests.ts`) never masks
a flagged row: any row with a `suspicion_reason` always reads "crit", whatever its `result`
text says — the panel's one honesty rule, mirroring `enforced`'s own "read verbatim, never
re-derive" discipline in the Switches section.

**Live refresh (DEC-123, 2026-12-13 17:41: "Azure frozen = final, only hermetic close" —
drop the Azure-polling fallback; SSE only).** This panel has no dedicated backend SSE
endpoint of its own (self-reported boundary: out of this block's declared, frontend-only
touches — adding one is backend scope). Rather than add a `setInterval` poll, it reuses the
SAME generic `/admin/stream` connection `AdminDashboard.tsx` already opens
(`rag_app.api.admin.admin_stream`, already on the BFF allow-list, already running in SSE
mode for every local/e2e stack) purely as a liveness "tick": a `snapshot`/`heartbeat` frame
(its own features/erasure/alerts payload is ignored entirely here) triggers a fresh
`GET /admin/requests` with whatever filters are current. This is a SEPARATE `EventSource`
from `AdminDashboard.tsx`'s own one, opened only while the Requests section is mounted and
closed on unmount/navigation away — `admin_stream`'s own `max_connections` cap (10) easily
covers one admin having both open at once. On any error or a server-sent `closed` event
(session/role/MFA step-up lost), the connection is torn down and reopened after an
EXPLICIT, increasing backoff (`reconnectDelayMs`, `lib/adminRequests.ts`:
1s/2s/5s/10s/15s, then holds) — never the browser's own constant ~3s default retry, so a
genuinely lost session can never hammer the backend with constant reconnect attempts.

**A real request-log-specific SSE endpoint remains a reasonable follow-up, not built here**
(same "self-reported, not a blocker" shape as this ADR's own earlier boundaries): it would
let the backend push only a CHANGED row instead of the client re-fetching the whole
filtered page on every tick, at the cost of a new backend route this block's own,
frontend-only touches never covered.

**Unit tests + e2e.** The pure, DOM-free logic (`filtersToQuery`, `resultTone`,
`reconnectDelayMs`) lives in `lib/adminRequests.ts` + `lib/adminRequests.test.ts`, the same
C5 extraction pattern `lib/adminSwitches.ts` already established — `lib/api/requests.ts`
itself stays thin network wiring, same shape as `lib/api/inactiveAccounts.ts`. The real
rendering/clicking/SSE wiring is proven by `frontend/e2e/requests-panel.spec.ts`: a
dedicated e2e admin + throwaway user (never shared with another spec's own real MFA
enrolment/login traffic, DEBT-051/DEC-041), seeded request rows generated by driving the
real `/auth/login` route directly (5 free failures + a 6th that trips the lockout,
`suspicion_reason="repeated_failures"`), filtered by the exact user id and by
kind+result, then all three actions exercised for real (including proving the suspend is
real: a subsequent correct-password login attempt is refused 403 afterwards).

## Update (fix round 1) — since/until actually wired, "Block IP" honesty note (DEBT-104)

**DA-15-reqpanel-fe-1 (high) — fixed.** The "Update (T15.15.2)" section above, and this
block's own block file, claimed a filter form exposing "exactly the six filters" including
`since`/`until` — true of `RequestLogFilters`/`filtersToQuery`/the backend contract, but
`FiltersForm` never actually rendered a `since`/`until` input, so the claim was false at the
time it was written. Fixed: two `datetime-local` inputs ("Since"/"Until"), wired through the
already-tested `filtersToQuery` via `lib/adminSwitches.ts`'s own generic
`expiryInputToIso`/`isoToExpiryInput` helpers (reused, not duplicated — they are local-time
`datetime-local`<->ISO converters, not switches-specific despite living in that file).
`requests-panel.spec.ts` now asserts a `since` set to the future narrows a 6-row result to
0, and back to 6 once set to the past; same for `until` from the other side — proving the
inputs are really wired through, not merely accepted and silently ignored.

**DA-15-reqpanel-fe-2 (medium) — fixed.** "Block IP" is a real, audited
`switches.store.set_switch` write, but `accounts:block_ip:*` is explicitly in
`admin_switches.NOT_YET_ENFORCED_PREFIXES` (15-reqpanel-be's own fix) — nothing in a request
path checks it yet. The panel used to show the same generic "Confirm block?" → success flow
as the REAL "Suspend user" action, giving an admin no way to learn this from the panel
itself (the same dishonesty shape 15-reqpanel-be's own ADR already flagged once, reproduced
one layer up in the UI). Fixed: reusing `SwitchesPanel.tsx`'s own `enforcedTone`/
`enforcedLabel` honesty badge (`tone="off"`, `label="Not yet enforced"` — the exact
convention the Switches section already uses for this same, real gap) plus a short neutral
note ("Recorded for audit only — not yet enforced in any request path."), shown in the
confirm step AND left visible after a successful call. Tracked for the real enforcement as
DEBT-104 (`api/deps.py`, not this block's touches). `requests-panel.spec.ts` asserts the
note's exact text in both places.

## Update (DEBT-104, block `block-ip-enforce`) — request-path enforcement, for real

**Where it sits.** A global ASGI middleware (`rag_app.api.app._add_ip_block_enforcement`),
registered so it runs BEFORE `_add_security_headers` is reached on the way out (i.e. it is
the INNER of the two — a blocked response still carries the same security headers every
other response does) and, more importantly, before FastAPI routing, authentication, rate
limiting or any handler on every mounted route — including a `stage="dormant"` route
(`POST /stream/v2/chat`), since the middleware runs before the router decides a route even
exists. The two k8s/Docker probe paths (`/health`, `/health/ready`) are exempt by literal
path match: an admin blocking an unrelated IP must never affect whether kubelet/compose
decides to keep routing traffic to this pod.

**Resolving the IP and building the switch id.** The client IP is resolved via the EXISTING
trusted-proxy mechanism, `rag_app.api.deps._client_ip` (reused unchanged — not
re-implemented): once `CLIENT_IP_HMAC_KEYS` is configured, only a fresh, correctly
HMAC-signed `X-SecRAG-Client-IP` (the BFF's own signature over `client_ip|method|path|
timestamp`) is trusted; a missing, forged or stale signature falls back to the raw
connection address. A plain `X-Forwarded-For` header is never read directly anywhere in
this backend — an untrusted hop cannot evade its own block (claiming to be some unblocked
IP) or frame another IP (claiming to be a genuinely-blocked one), because the resolved
identity never depends on that header at all. The resolved IP is then HMAC'd the exact same
way the switch id itself was built (`rag_app.switches.store.accounts_block_ip_id`, moved
there from `rag_app.api.admin_requests` once that module was free to edit — no behaviour
change, see that function's own docstring), so the check and the write agree on the id by
construction, not by convention.

**Caching: refreshed on change and on expiry, never per request.** Checking a DB-backed
switch on literally every request (including every 404 and every health probe) would be a
real regression — it would also violate this codebase's own global test-suite rule that a
non-`db`-marked test never reaches a live database
(`backend/tests/conftest.py::_non_db_tests_never_reach_a_live_database`). Unlike every other
switch (read straight off the DB inside whichever route already had a session open for
other reasons), this one keeps a small in-process `dict[ip_hmac, expires_at]` in
`rag_app.api.deps`, refreshed in exactly three places, never on a timer:

1. **On switch change:** `rag_app.api.admin_requests`'s "block IP" action and
   `rag_app.api.admin_switches`'s generic set/clear routes (an admin can also block/unblock
   through the plain Switches panel, not only the Requests panel) call
   `refresh_block_ip_cache(session)` with their OWN already-committed session right after
   the commit — no extra connection, immediate effect for the very next request.
2. **On expiry:** an entry's own `expires_at` is compared against `datetime.now()` at LOOKUP
   time (`request_ip_is_blocked`) — an expiry needs no cache refresh to take effect.
3. **At process start:** `load_block_ip_cache_at_startup`, called once from the app's
   `lifespan`, right after `startup_checks` has already proven the DB reachable — a process
   that restarts (or scales back up from zero on Azure) must not "forget" a block that was
   already active before it existed. `TestClient` used without `with` never runs the
   lifespan at all (Starlette only starts it on `__enter__`, the same fact
   `test_security_headers.py`'s own module docstring already relies on), so a plain unit
   test's cache simply never gets populated from a real database — exactly the "touch
nothing, fail open" state every non-`db` test needs; `backend/tests/test_block_ip_
enforce.py` seeds/clears the cache directly instead, the same pattern `test_wake.py`'s
own `_reset_wake_rate_limiter` fixture already uses for a different process-wide
singleton in the same module.

A refresh failure at either of the two real-DB call sites (a transient outage) is logged and
leaves the cache exactly as it was — the same "never turn an availability problem into every
request failing closed" trade `_record_rate_limit_block`'s own best-effort audit write
already makes in this file.

**Self-reported boundary, concurrent multi-replica (DA-block-ip-enforce-1, fix round 1).**
This same cache has no shared state ACROSS multiple backend processes running at once, not
only across a restart — on a future multi-replica bump (16-D/KEDA, already forward-looking
in `deploy/k8s/base/backend/deployment.yaml`'s own comments) a block written via one
replica's write path would be invisible to the N-1 other replicas actually serving requests,
silently enforcing on only one of them. No live bug today: every target (Azure
`secrag-backend`, the k8s overlay, `backend/Dockerfile`'s `uvicorn` with no `--workers`)
runs exactly one replica, and no code change is needed — the gate's own
`gate_check_replicas_preflight` step already fails `step_manifests` loudly if either k8s
overlay is rendered above one replica, the same structural backstop RISK-03/DEBT-010 rely on.
Added to `docs/security/THREAT_MODEL.md`'s single-replica-limitation list alongside
`RateLimiter`/`SignupTracker`/`EmailAbuseLimiter`/`spray_guard`.

**Self-reported boundary: an admin can lock themselves out.** Enforcement runs before
authentication, so an admin who blocks the IP they are currently connecting from (directly,
or indirectly if several admins share a NAT/VPN egress address) cannot reach `/admin/switches`
or `/admin/requests` from that address to undo it either — the same global check refuses
every route, admin ones included, with no exemption. Mitigations: (1) always set
`expires_at` when blocking an IP from the Requests panel (both the panel and this ADR
recommend it; a permanent block has no self-service recovery path); (2) the generic
recovery, if one is needed, is a direct database statement run by whoever holds DB access —
`DELETE FROM switches WHERE switch_id = 'accounts:block_ip:<hmac>';` (or `UPDATE switches
SET mode = 'off' WHERE switch_id = ...`) — same shape as any other switch an admin locks
themselves out of (e.g. `general:lockdown`, which exempts the admin role instead; `block_ip`
deliberately does not, because an IP-level block has no notion of "role" to exempt — it runs
before `CurrentUserDep` resolves one at all). Recorded as a runbook follow-up (not yet a
written runbook step) rather than a code change: weakening "every route, no exceptions" to
add a self-unblock path would reopen exactly the kind of bypass an IP block exists to close.

**Narrowed (security review 2026-12-22 M2, block `sec-last-admin`).** The most direct case
of this boundary -- the acting admin submitting "block IP" against a request-log row that
names their OWN current connection address -- is now refused (409) at WRITE time, before
`set_switch` ever runs: `rag_app.api.admin_requests.admin_requests_action` compares the
target row's `ip_hmac` against `rag_app.api.deps.current_client_ip_hmac(request)` (the SAME
hmac the enforcement middleware itself would compute for that connection). The residual
boundary above is unchanged for every OTHER path there (a different admin blocking it, a
shared NAT/VPN address, or the admin's own address changing between submitting the action
and the next request) -- this is a write-time guard against the single most likely
self-inflicted case, not a general recovery mechanism.

**Still open after that narrowing (DA-sec-last-admin-5, self-reported).** (1) The generic
`POST /admin/switches` route has no such self-check: an admin can still type
`accounts:block_ip:<their own hmac>` directly there and lock themselves out -- only the
Requests panel action is guarded (the generic route is the raw "I know what I am doing"
tool; the recovery is the database statement above). (2) The self-check is only as good as
the IP resolution: with `CLIENT_IP_HMAC_KEYS` unset (or a missing/forged/stale BFF
signature), `_client_ip` falls back to the raw connection address. Behind the BFF that is
the BFF's own address for EVERY user, so every request-log row and the acting admin share
one `ip_hmac`: the panel's "block IP" is then refused (409) for every row -- fail-safe
(it would otherwise block every user at once), but the action is unusable until the signed
client-IP header is configured. Direct-to-backend deployments without the BFF resolve real
connection addresses and are unaffected.

**Tests:** `backend/tests/test_block_ip_enforce.py` — blocked IP refused (generic `{"detail":
"forbidden"}` body, no detail leak) on `/auth/login`, `/chat/stream`, `/admin/switches`
(incl. with no credentials at all, proving the block runs before authentication) and the
dormant `/stream/v2/chat` (preview-all shape); an unrelated IP and a never-blocked IP pass
through to real routing; an expired entry passes, a not-yet-expired one still blocks; both
health probes stay reachable even when the probe's own connection address is blocked; a
forged `X-Forwarded-For` can neither evade nor frame; the cache's refresh/startup-load
functions are unit-tested directly (success, DB-failure-keeps-last-known-set, never-raises);
and one `db`-marked end-to-end test blocks and then unblocks a real IP through the generic
`/admin/switches` API against a real database, with no manual cache seeding anywhere in that
test.
