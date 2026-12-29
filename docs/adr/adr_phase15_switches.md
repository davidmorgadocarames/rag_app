# ADR phase 15 — Emergency switches + feature rollout (blocks 15-switches-be, 15-switches-wire, T15.14.1)

- **Status:** Done. One `switches` table (migration 0018) backing six emergency-switch
  categories (Chat, Agent tools, Accounts, E-mail, Models, General) and feature rollout
  (off/percentage/groups/on), admin-only, step-up (MFA) gated, audited, with optional
  auto-expiry; `GET/POST /admin/switches` + `DELETE /admin/switches/{switch_id}`.
  Real request-path enforcement now covers **four** of the six categories (Accounts,
  E-mail, Chat, General) — `15-switches-wire` (T15.14.1) wired the remaining two, Chat and
  General, once the `guardrail-fix-1` overlap on `api/deps.py`/`api/app.py` cleared. Agent
  tools and Models still have no real target to gate (see "Self-reported boundaries").
- **Branches:** `blk/15-switches-be` (worktree-policy-v2, from `next` @ `bfd808e`);
  `blk/15-switches-wire` (from `next` @ `4474739`, DA-15-switches-be-2-r1 folded in).
- **Related:** `docs/adr/adr_phase15_dormant_mechanism.md` (the `rollout` validation
  boundary this block completes); `rag_app.db.models.Switch`'s own docstring (full schema
  rationale); `rag_app.switches.store`/`rag_app.switches.tools` (the implementation);
  `rag_app.rollout` (now DB-backed); T17.8.2 (agent tools register here from Phase 17 on).

## Context

The dormant-code cascade (`15-dormant`, 2026-12-03) left two explicit follow-ups for this
block: a real admin-facing kill-switch panel for ops emergencies (chat, tools, accounts,
e-mail, models, a general lockdown), and the PERSISTENT store behind `rag_app.rollout`'s
in-memory placeholder — its own module docstring already said "15-switches-be replaces
this with a real table", naming the exact risk of building a second, drifting schema for
the same "admin flips something off/on, audited, maybe time-boxed" concept if a second
table were invented instead.

Two other blocks ran in the same window as this one (`guardrail-fix-1`:
`generation.py`/`assistant/**`/`api/app.py`/`api/deps.py`/`features.py`/`metrics.py`;
`corpus-profile`: `corpus/**`) — the project's parallel-worktree concurrency rule forbids
editing either block's files while they are running, which directly shapes what could be
wired for real here (see below).

## Decision

**One table, not six.** `switches` (0018) covers both the five plain on/off emergency
categories and rollout's four-value enum in the same row shape (`category`, `mode`,
`percentage`, `groups`) — exactly what the dormant cascade's own note asked for. `mode="on"`
means the emergency action is CURRENTLY ENGAGED (chat IS paused, creation IS frozen, a
user/tool/model IS suspended/off, lockdown IS active) rather than the more literal
"on means allowed" reading, because that is the natural result of an admin flipping a UI
toggle ON to engage an emergency measure; a missing or expired row always reads as "off"
(business as usual).

**Expiry is read-time, not a sweep.** `rag_app.switches.store.is_engaged`/`rollout_mode`
treat a row past its `expires_at` as absent — correctness never depends on a cleanup job
running; a stale expired row sitting in the table changes nothing (see "Self-reported
boundaries" for the one consequence of this choice).

**Audit reuses the existing admin-action log**, never a bespoke switches-audit table:
`rag_app.admin_audit.record_admin_action` already writes both `admin_actions` and the
generic security audit log in one call — adding a seventh table for the same purpose would
only fragment the existing audit trail.

**Rollout validation gained a `dev_only` refusal, not just the pre-existing `stage`
check** (`rag_app.rollout.validate_rollout_target`): X13 says "switches/rollout can never
turn on a dormant or dev-only feature" — the pre-15-switches-be placeholder only enforced
the first half.

**The router is a file outside `rag_app.api.features/`, discovered via a one-line shim.**
This block's own declared file is `rag_app.api.admin_switches` (not under the
auto-discovered package); `rag_app.api.features.switches` is a one-line
`from rag_app.api import admin_switches` shim so `discover_feature_modules()` still picks
it up with zero edits to `rag_app.api.app` (owned by `guardrail-fix-1` throughout this
block's run) — see "Deviations" in the 15-switches-be block review for why this extra
file was not pre-declared.

**Fix round 1 (DA-15-switches-be-1): suspension is checked at login AND per-request.**
`rag_app.api.auth.login` refusing a suspended account only closed the door at sign-in —
sessions here are DB-backed with idle/absolute timeouts up to hours (no JWT, T15.2.5), so a
session created before the suspend switch flips kept full access until it expired on its
own. `get_current_user()` now repeats the same `is_user_suspended` check on every request,
next to the pre-existing `must_change_password` check (same file, same pattern); a DB error
during the check propagates (fails closed), unlike the non-security `email:pause_sends`
check.

**Fix round 1 (DA-15-switches-be-2): the API reports which switches are actually live.**
Every `SwitchOut` (both `GET /admin/switches` and the `POST` response) now carries an
`enforced: bool` field. Originally `false` for `chat:*`/`general:*` switch ids
(`admin_switches.NOT_YET_ENFORCED_PREFIXES`) — an admin setting `chat:pause_all` during a
live incident saw `enforced: false` in the same response that confirmed the write, instead
of a plain "done" that implied the emergency action was already in effect.

**`15-switches-wire` (T15.14.1): Chat and General are wired into real request paths.**
Once `guardrail-fix-1`'s hold on `api/deps.py`/`api/app.py` cleared (the project's
parallel-worktree concurrency rule forbids editing another running block's files, the exact
constraint the "Self-reported boundaries" section below named at the time), this follow-up
block added the two missing call sites:

- **Chat** (pause all / one user): `rag_app.api.deps.require_chat_not_paused`, a new
  FastAPI dependency reading `rag_app.switches.store.is_chat_paused_for`, added to every
  real chat entry point — `POST /chat/stream` (`rag_app.api.conversations`) and the dormant
  `POST /stream/v2/chat` (`rag_app.api.features.stream_v2`, X13: a dormant feature's own
  security enforcement is never itself dormant, proven in both the prod and preview-all
  shapes). It reads `request.state.user_id` rather than taking `CurrentUserDep` directly —
  `rag_app.api.deps` cannot import `rag_app.api.auth` (a cycle: `auth` already imports
  `SessionDep` etc. from `deps`) — relying on the SAME ordering guarantee
  `rate_limit_chat` (right above it in the same file) already relies on: a route's own
  `require_permission`/`CurrentUserDep` sub-dependency always resolves first. **Status code:
  503** (`"chat is paused"`) — this codebase's own convention for a retryable, not-the-
  caller's-fault unavailability (`GET /health/ready`'s `"database unreachable"`, the erasure
  path's lock-timeout 503), which fits an admin-engaged pause better than a 4xx: the request
  itself was not malformed or forbidden by the caller's own identity, the SERVICE is
  temporarily paused and the same call will succeed once it is lifted. **Self-reported
  boundary:** the check runs once at request dispatch; a chat answer already streaming when
  an admin engages the pause keeps running to completion (seconds, local model); only new
  requests are refused; interrupting in-flight generators is out of scope (future work if
  ever needed).
- **General** (lockdown: admins only): `rag_app.api.auth.get_current_user` and `login()`
  both now check `rag_app.switches.store.is_general_lockdown_active`, exempting
  `user.role == "admin"`. `get_current_user` is the single choke point every authenticated
  route resolves (DA-15-switches-be-1-r1's own re-check already proved this for the
  suspend check right next to it — no websocket/SSE route, no refresh-token endpoint, every
  route including the admin ones goes through it), so this one check covers "every
  non-admin authenticated route" without a second, route-group-specific dependency; `login()`
  gets the same check so a lockdown started before a login attempt also refuses a brand-new
  session, not only an already-open one. An admin role is exempt in both places, so the
  admin switches API itself — and an admin's own login — always stays reachable to lift the
  lockdown; `GET /health`/`/health/ready` are unauthenticated and never touch
  `get_current_user` at all, so they are unaffected by construction, not by a special case.
  **Status code: 403** (`"general lockdown is active"`) — the same choice this file's own
  adjacent checks already made for an authenticated-but-refused account (`"account
  suspended"`, `"password change required"`): the caller IS who they say they are, they are
  simply not allowed to do anything else right now. `423 Locked` was considered (closer to
  the literal word "lockdown") but rejected: nothing else in this codebase uses it, and 403
  keeps this one consistent with every other "authenticated, refused" outcome in the same
  file rather than introducing a one-off status code for a single switch.
- **Both switches FAIL CLOSED** (security controls, X13: "security controls are never
  dormant" extends to "never fail open" here) — neither check has an `except` around its
  store read, so a DB error propagates as a plain 500, never silently lets a paused chat
  turn or a locked-down caller through. This differs deliberately from the non-security
  `email:pause_sends` check (fails open, see below) — an unreachable store means "we cannot
  tell" for an emergency switch, and "cannot tell" must never default to "proceed".
- **`DA-15-switches-be-2-r1` (bugs-now, folded into this block):**
  `admin_switches.NOT_YET_ENFORCED_PREFIXES` loses `"chat:"`/`"general:"` (now real) and
  gains `"agent_tools:"`/`"models:"` — the module's own docstring already said THOSE two
  have "no real target to gate yet" (Phase 17's agent/MCP tools, `15-model-be`'s model
  catalogue), yet the original tuple only listed chat/general, so disabling an agent tool or
  retiring a model reported `enforced: true` though nothing reads either switch outside
  tests. `enforced` is now tested per category (`test_switches_api.py`'s parametrized
  `test_admin_switches_set_reports_whether_the_switch_is_actually_enforced`): chat, general,
  accounts and e-mail read `true`; agent_tools reads `false`. Rollout's own `enforced` is
  no longer a flat per-category answer — see "Rollout enforcement" below: it depends on the
  TARGET feature's `switchable` flag, and `models:` was moved off this list entirely
  (`is_model_retired` is read for real now).

## Rollout enforcement (2026-12-24)

A follow-up review found the gap this section closes: `validate_rollout_target`
and `rollout_eligible_feature_ids` accepted/offered **every** launched, non-`dev_only`
feature id — including `identity-mfa`, `privacy-asynchronous-erasure`, `admin-api` — so an
admin could flip MFA, erasure or the admin API itself off through a rollout row, and nothing
in the request path actually read that row at all (rollout was fully WRITTEN but never
ENFORCED).

- **Never-switchable by construction.** `FeatureEntry.switchable: bool = False` (fail
  closed) — `validate_rollout_target` now refuses a row for any id that is not `switchable`,
  with its own `RolloutNotSwitchableError` (mapped to **422**, distinct from the 400 a
  dormant/dev-only/unknown id still gets); `rollout_eligible_feature_ids` only ever lists a
  `switchable` id. A pinned contract test (`test_rollout_never_switchable.py`) fails the
  build the moment an id starting with `identity-`/`privacy-`/`abuse-`/`browser-`/`stack-`/
  `admin-`/`auth-`/`azure-`/`quality-`, or one of a small explicitly pinned set
  (`rag-abstention`, `rag-generation-groundedness`, `assistant-conversational-core`,
  `inactive-accounts`, `data-export`), ever sets `switchable=True`. **No real, launched
  feature is switchable as of this commit** — every optional product feature today
  (streaming v2, the docgen bucket, the model picker) still ships dormant; the mechanism is
  proven with an injected fixture router (`test_rollout_enforce.py`) and a parametrised test
  over every real `switchable` entry that auto-covers the day one actually launches.
- **Read side ignores a stale row on a non-switchable id, independently of the write-side
  refusal** (`rag_app.rollout.is_enabled_for`): a legacy `off` row written before this
  block, or a direct DB edit, can never disable a control — the function returns `True`
  unconditionally for any non-`switchable` id, with no DB/cache read at all on that path.
  For a `switchable` id: `"on"`/`"off"` apply directly; `"percentage"` buckets
  deterministically on `sha256(f"{feature_id}:{user_id}") % 100 < pct` (stable per user, no
  per-user row stored); `"groups"` checks the caller's own role plus department codes
  against the row's `groups` list (validated against real role names/department codes at
  WRITE time, `rag_app.switches.store._valid_group_codes`).
- **Backend route enforcement.** `rag_app.api.registry.RouterRegistration.
  rollout_feature_id` binds a router to a REGISTRY id; `create_app`'s mount loop attaches
  `Depends(rag_app.rollout.require_rollout(id))` for every router that names one — a 404
  (the SAME body a dormant route's absence already produces, never a 403, no existence
  leak) the moment the caller is not enabled. `register_router` raises immediately if
  `rollout_feature_id` is combined with `security_control=True` — a security control can
  never carry a rollout binding, by construction. **Job steps are not rollout-gated today**
  (only routers are) — `test_no_purger_job_step_is_registered_under_a_switchable_feature_id`
  fails loud the moment a future block registers one under a `switchable` id without adding
  the equivalent gating there too.
- **Process-wide cache, TTL ≤ 5 s, refreshed on write.** `rag_app.rollout`'s own per-feature
  cache (`refresh_rollout_cache`) is refreshed by the admin write/clear route with the SAME
  already-committed session (same "refresh-on-write" precedent the request-path IP-block
  cache in `rag_app.api.deps` already set) — a DIFFERENT replica that missed the write
  still re-fetches within `ROLLOUT_CACHE_TTL_SECONDS` (5 s) of its own next read; no
  per-request DB round trip.
- **`/me/features` + frontend hiding.** `MeFeatureOut.enabled_for_me` is the per-caller
  answer (`is_enabled_for`, server-computed — "percentage"/"groups" are NEVER re-derived
  client-side); `frontend/lib/features.ts::isFeatureVisible` reads it directly.
  `components/FeatureGate.tsx` renders the SAME not-found content the real 404 page does
  (never a different "this feature is off" message, which would itself leak existence) and
  wraps `app/chat/stream-v2/page.tsx` — dormant today, so it is hidden in the prod shape too.
- **The assistant stops advertising.** `assistant.identity._feature_is_active` additionally
  requires, for a `switchable` entry only, a cached rollout mode of exactly `"on"` (everyone)
  — read from the SAME process-wide cache (`rollout.cached_rollout_mode`), since the fast,
  zero-LLM-call reply path threads no DB session through. `"percentage"`/`"groups"` are
  never advertised (the assistant would otherwise over-claim to the fraction of callers it
  is not enabled for). A non-switchable control (e.g. erasure) is unaffected — it stays
  gated by `status`/`stage` alone, exactly as before this block.
- **Panel label truth.** `admin_switches._is_enforced` now reports a `rollout:` row as
  enforced **only** when its own target id is `switchable`; a non-switchable id reads
  `enforced: false` and the panel labels it "Ignored — security control"
  (`frontend/lib/adminSwitches.ts::enforcedLabel`), never "Not yet enforced" (that label
  stays for a genuinely not-yet-wired category, today only `agent_tools:`).
  `NOT_YET_ENFORCED_PREFIXES` also drops `"models:"` here: `is_model_retired` is now read
  for real by the model catalogue — the prefix had quietly gone stale.
- **Self-reported boundary.** `rag_app.purger` job steps and the BFF layer are not
  rollout-gated — only backend API routers are. A future feature whose ONLY surface is a
  background job (or a BFF-only concern) needs its own equivalent gate; the loud test above
  is this block's own guard against that being forgotten silently.

## Self-reported boundaries (written alongside the design, DA-13-J2-1's lesson)

- **Agent tools has no real target to gate yet.** No MCP/agent tool exists before Phase 17
  — that FUTURE block is expected to call
  `rag_app.switches.tools.register_switchable_tool`/`rag_app.switches.store.
  is_tool_switched_off` once one exists; proven extensible today only with a synthetic/fake
  id in tests, by construction (there is nothing real to register against yet). `enforced:
  false` (see above). Models (`is_model_retired`) is now read for real by the model
  catalogue — removed from this list.
- **No periodic cleanup of long-expired switch rows.** The read-time expiry check (above)
  is correct on its own, but an admin who sets many time-boxed switches over a long project
  lifetime will see the table grow with rows that are already inert — a nightly purge-Job
  step (same shape as `rag_app.lockout.purge_expired_lockouts`) is a reasonable follow-up,
  not built here (out of this row's declared scope).
- **`_email_sending_paused()` (in `rag_app.emailer`) opens its own short-lived DB
  connection per send** rather than taking a `Session` parameter, to avoid threading a new
  parameter through every pre-existing caller across several files. It fails OPEN on any
  error (unreachable DB, etc.) — correct for a convenience switch, but means the very first
  e-mail sent before migration 0018 has run in a given environment pays one extra failed
  connection attempt (caught, logged at `info`, otherwise invisible) before falling back to
  "not paused".

## Admin "Switches" UI addendum (T15.14.2, block 15-switches-fe)

A new "Switches" admin nav section (`frontend/components/admin/SwitchesPanel.tsx`, no
dedicated mockup — same append-after-the-existing-sections precedent as Audit/Accounts)
reads/writes the above `/admin/switches` API directly.

- **Step-up re-auth has no dedicated UI of its own.** The whole `/admin` page already
  redirects to `/account/security` unless the session has a fresh step-up
  (`app/admin/page.tsx`) — a second, section-local check would duplicate that gate rather
  than add anything. **Self-reported boundary:** the step-up TTL (T15.2.7) can still decay
  *between* page load and a later set/clear click in this one section; the panel detects a
  403 on that call and links to Account security instead of showing a generic error, but
  this is a point check on the mutation, not a continuously-refreshed guarantee — the exact
  same caveat `AdminDashboard.tsx`'s own header comment already states for not showing an
  "MFA verified" badge anywhere on the dashboard.
- **Enforcement is shown exactly as the backend reports it, never inferred.** Every row
  renders `SwitchOut.enforced` via the shared `StatusBadge` — `agent_tools:`/`models:` ids
  always read "Not yet enforced" today, honestly, even right after a successful "on" write.
- **Per-id switches have no catalogue to pick from yet.** `agent_tools:tool:<id>` offers a
  `<select>` built from the backend's own `known_tool_ids` (empty today — no tool exists
  before Phase 17); `models:retire:<id>` and the two `*_user:<id>` kinds (chat/accounts) are
  plain free-text id inputs, with no client-side existence check — the backend does not
  validate a user/model id's existence against another table before accepting a switch
  write either (self-reported in `rag_app.switches.store`'s own module already; the FE adds
  no new gap here, just inherits the same one).
- **The audit trail view adds no new backend endpoint.** It re-fetches the SAME
  `GET /admin/audit/events` the existing Audit section already calls, filtered client-side
  to `switch_set`/`switch_clear` targets (`lib/adminSwitches.ts::switchAuditTrail`) — a
  future change to that endpoint's pagination/retention is shared, not duplicated.
- **`ROLLOUT_MODES` (`lib/adminSwitches.ts`) is a small, hand-duplicated copy of
  `rag_app.rollout.ROLLOUT_MODES`** — same "MUST stay in sync" precedent `lib/adminColours.ts`
  already uses for its own backend-mirrored constants, rather than a build-time code-gen
  step for one four-value tuple.
- **Gate-only e2e DB pool override (fix round 5, F97; DA re-check r2 low finding).**
  `backend/src/rag_app/db/session.py::make_engine` reads `DB_POOL_SIZE`/`DB_MAX_OVERFLOW` from
  the environment and only passes them to `create_engine` when set; `scripts/gate.sh`'s
  `e2e_start_backend` is the ONLY place that sets them (20/25), for the gate's single native
  e2e backend process, because that one process serves every concurrent Playwright worker's
  requests through one SQLAlchemy connection pool — a shape Azure's per-replica scaling never
  has. Unset everywhere else (Docker Compose, k8s manifests, Azure Container Apps), so
  production keeps SQLAlchemy's plain defaults (pool size 5, overflow 10) unchanged.
