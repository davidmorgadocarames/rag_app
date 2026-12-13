# ADR phase 15 — Emergency switches + feature rollout (block 15-switches-be, T15.14.1)

- **Status:** Done for T15.14.1's declared scope — one `switches` table (migration 0018)
  backing six emergency-switch categories (Chat, Agent tools, Accounts, E-mail, Models,
  General) and feature rollout (off/percentage/groups/on), admin-only, step-up (MFA) gated,
  audited, with optional auto-expiry; `GET/POST /admin/switches` + `DELETE /admin/switches/
  {switch_id}`. Real request-path enforcement is wired for three of the six categories only
  — see "Self-reported boundaries" below, written at the same time as the design, not after.
- **Branch:** `blk/15-switches-be` (worktree-policy-v2, from `next` @ `bfd808e`).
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
block's run) — see "Deviations" in `status/blocks/15-switches-be.md` for why this extra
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
`enforced: bool` field, `false` for `chat:*`/`general:*` switch ids
(`admin_switches.NOT_YET_ENFORCED_PREFIXES`) until `15-switches-wire` lands and empties that
tuple — an admin setting `chat:pause_all` during a live incident now sees `enforced: false`
in the same response that confirms the write, instead of a plain "done" that implies the
emergency action is already in effect.

## Self-reported boundaries (written alongside the design, DA-13-J2-1's lesson)

- **Chat (pause all / one user) and General (lockdown: admins only) are NOT enforced in any
  real request path yet.** `rag_app.switches.store.is_chat_paused_for`/
  `is_general_lockdown_active` exist, are unit-tested against the store directly, and are
  ready for a caller — but their natural call sites (`rag_app.api.deps`'s chat rate-limit
  dependency, or a `rag_app.generation`/global request-gate check) live in files
  `guardrail-fix-1` owned for the whole duration of this block. Per the brief's own
  instruction ("stop that part and record a deviation"), this is deferred to a follow-up fix
  block once that overlap clears — recorded as a deviation in `status/blocks/
  15-switches-be.md`, not silently left as "done". Fix round 1 (DA-15-switches-be-2) closed
  the usability gap this created: the admin API's `enforced: false` field on every
  `chat:*`/`general:*` switch tells the caller (and, once built, `15-switches-fe`'s admin
  panel) the switch has no real effect yet, instead of a plain "200, done" that implies
  otherwise.
- **Agent tools and Models have no real target to gate yet.** No MCP/agent tool exists
  before Phase 17, and no model catalogue exists before `15-model-be` — both FUTURE blocks
  are expected to call `rag_app.switches.tools.register_switchable_tool`/
  `rag_app.switches.store.is_tool_switched_off`/`is_model_retired` once they exist; proven
  extensible today only with a synthetic/fake id in tests, by construction (there is nothing
  real to register against yet).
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
