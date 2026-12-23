# ADR phase 15 — Inactive accounts (block inactive-accounts, T15.19.2)

- **Status:** Done for T15.19.2's declared scope — `users.last_login_at` (migration
  0022_last_login), a configurable warn/deactivate/(erase for users only) cycle run by the
  existing hourly purger, an admin "expiring accounts" list + reactivate action, and a
  self-service "notice on next login".
- **Branch:** `blk/inactive-accounts` (from `next` @ `85b073b`).
- **Related:** DEC-092 (user 2026-12-05) C2+C3, from the 2026-12-05 planning review's
  undefined-parts discussion sec. 2.1 point 4; `rag_app.accounts.inactivity`
  (the implementation); `rag_app.switches.store` (the suspend/warn-marker primitives this
  block reuses rather than inventing new ones); `rag_app.erasure`/`rag_app.purger` (the
  existing crypto-erase path and the hourly Job/compose loop this rides on, no new Job);
  `rag_app.api.admin.admin_erase_user`'s own DEC-033 (the "last live admin" guard shape this
  block's P13-D8 deactivation guard copies).

## Context

Three agreed stages per account class (DEC-092 C2+C3): a regular user is warned at 90 days
of inactivity, deactivated at 120, crypto-erased at 180 (the existing GDPR erasure path, not
a new one); an admin is warned at 30, deactivated at 45, **never** auto-erased, and **never**
deactivated while it is the only live, active admin left (P13-D8 — losing the last in-API
admin would leave only the offline CLI as a recovery path, the exact same reasoning
`admin_erase_user`'s DEC-033 already applied to erasure). All five day counts are
configurable per install (`INACTIVE_*_DAYS` env vars, validated at start-up: warn <
deactivate < erase for users, warn < deactivate for admins).

**Concurrency constraint that shaped the implementation (the project's parallel-worktree
rule: never edit another running block's files).** Two other blocks were running in the
same window: `15-switches-wire` (owns `rag_app.api.auth`) and `dsar-export` (owns
`rag_app.api.schemas`, `rag_app.db.models`, `rag_app.audit`, `rag_app.features`,
`frontend/lib/api.ts`, `frontend/lib/bffRoutesFeatures.ts`, `docs/BACKEND_SCHEMA.md`). Every
one of those files was an obvious first choice for this row (the login hook, the ORM
column, a new audit event type, the frontend API client, the admin BFF allow-list, the
schema doc) — all were routed around instead; see "Decision" below for each.

## Decision

**`last_login_at` is set and read entirely through raw SQL, never a mapped ORM column.** The
hook point is `rag_app.sessions.create_session` (every successful login creates exactly one
session row — this IS the login event, so no second write site exists) rather than
`rag_app.api.auth.login` itself, and the column is never declared on `rag_app.db.models.
User` (both files belonged to the two other running blocks above). Every read (the cycle,
the admin list, the self-service notice) goes through `text()` queries instead of
`User.last_login_at` — the purger/erasure modules already do most of their own work this
way, so this is not a style break.

**Warn-once bookkeeping reuses the existing `switches` table, not a new one.** Re-running
the cycle every hour for the whole ~30-day warn window would otherwise re-send the warning
alert on every single run (the alerts module's own dedup window is much shorter than that).
A second `accounts:inactivity_warned:<id>` switch row (same table, same category, no new
migration) tracks "already warned this stretch"; cleared the moment the account leaves the
warn window (a fresh login, or it moves on to deactivated/erased) so a later inactive
stretch warns again.

**Deactivation reuses the existing `accounts:suspend_user:<id>` switch** (`15-switches-be`)
rather than a new column/state machine — it is already checked at login and on every
authenticated request, so "deactivated" has a real, immediate effect for free. The mail
channel is the existing `rag_app.alerts` security-alert notifier (deduped, daily-capped, to
the operator's `ALERT_RECIPIENT`) for BOTH the warn and the deactivate transitions — there is
no per-user transactional e-mail in this codebase to reuse instead, and building one was out
of this row's scope.

**No new audit event type, no new `features.py` registry entry, no new `bffRoutesFeatures.ts`
fragment.** The three new routes (`GET /account/inactivity-notice`,
`GET /admin/inactive/accounts`, `POST /admin/inactive/accounts/{id}/reactivate`) reuse the
EXISTING `"identity"`/`"admin"` route tags every other self-service/admin route already
carries, so the `registry` gate step's tag-claim check needs no new entry; the reactivate
action logs through the existing `rag_app.admin_audit.record_admin_action` (which itself
already writes the existing `EVENT_ADMIN_ACTION`), so no new audit vocabulary entry was
needed either. The frontend API client is its own new file
(`frontend/lib/api/inactiveAccounts.ts`), importing the already-exported `request`/
`ApiError`/`WakeHooks` from `lib/api.ts` — that module's own comment already names this as
the intended pattern for a new feature's client, independent of the concurrency constraint.
The BFF allow-list entries, however, went into the OLDER `bffRoutes.ts` rather than the
newer, intended `bffRoutesFeatures.ts` (owned by `dsar-export` right now) — a deliberate,
documented exception, flagged for a one-line relocation once that block merges.

**Fix round 1 (after the DA review, GO-with-edits):**

- **Admin nav tab.** `frontend/app/admin/inactive/page.tsx` (a standalone route) is removed;
  the admin "expiring accounts" list is now a section inside `AdminDashboard.tsx`
  (`SECTION_DEFS`'s `"inactive"` entry, `stage: "launched"`), reachable the same way as every
  other admin feature (Accounts, Switches, Audit, ...) — DA finding 1.
- **BFF allow-list relocated.** `dsar-export` has merged into `next`, so the three routes'
  entries moved from `bffRoutes.ts` into `bffRoutesFeatures.ts`'s own
  `INACTIVE_ACCOUNTS_ROUTES` fragment (`stage: "launched"`), closing the documented exception
  above.
- **The manual `POST /admin/switches` suspend path now has the same last-active-admin guard
  as the automatic cycle** (DA finding 3, a pre-existing gap from block `15-switches-be`):
  `rag_app.api.admin_switches.admin_switches_set` refuses (409) to engage
  `accounts:suspend_user:<id>` if `<id>` is the only remaining live, non-suspended admin —
  same row-lock-before-count shape as `run_inactivity_cycle`'s own guard and
  `rag_app.api.admin.admin_erase_user`'s DEC-033.

## Self-reported boundaries (written alongside the design, DA-13-J2-1's lesson)

- **A manual "reactivate" is only a grace window, not an override.** Clearing the suspend
  switch without the user actually logging back in leaves `last_login_at` unchanged, so the
  very next hourly cycle sees the same inactivity and deactivates the account again. This is
  the policy working as designed (the account genuinely showed no new activity), not a bug,
  but it means an admin cannot "reactivate and leave it" — only "reactivate and tell the user
  to log in within the hour". A future block could add an explicit, audited "exempt until
  `<date>`" switch if that boundary ever needs closing; not built here (DEC-100, not asked by
  this row).
- **One e-mail destination, not per-user.** Both the warn and the deactivate transitions
  notify the SAME operator-configured `ALERT_RECIPIENT`, never the affected user's own
  address — there is no per-user transactional e-mail path in this codebase to send to
  instead. The self-service "notice on next login" is this feature's only user-facing
  channel; a user who never logs back in during their own warn window never sees it.
- **Admin thresholds are checked against `users.last_login_at`, not the switches table's
  `admin_user_id`.** An admin who only ever acts through the admin UI (sets/clears switches,
  erases accounts, ...) but never actually re-authenticates (an already-open, long-lived
  session) keeps its `last_login_at` frozen at the original login — this reads "inactive" by
  this feature's own definition even though the account is clearly in active use. Session
  absolute/idle timeouts (`rag_app.sessions`) already bound how long that can go on before a
  fresh login is forced anyway, so the gap is time-bounded, not unbounded — not treated as a
  defect worth a second signal (e.g. `last_seen_at`) in this row's scope.
- **The admin "expiring accounts" list shows live e-mail addresses.** `admin:users` already
  lets an admin create/erase an account by its e-mail (`rag_app.api.admin`); this list is a
  read-only convenience view of accounts that role can already fully manage by address, not
  a new category of exposed data.
- ~~BFF allow-list placement is a temporary exception~~ — **closed in fix round 1** (see
  "Decision" above): relocated to `bffRoutesFeatures.ts` once `dsar-export` merged.

## Update — fix: the notice never actually showed on login

**The bug.** `rag_app.sessions.create_session` stamps `users.last_login_at` with "now" as
part of THIS VERY login (see that function's own comment, lines 131-139 at the time this
block started) — before this login's own `GET /account/inactivity-notice` call could ever
read the OLD value. The self-reported boundary above ("a user who never logs back in during
their own warn window never sees it") undersold the real defect: a user who DID log back in
during the warn window *also* never saw it, because the column they were inactive against
was already overwritten by the very login that was supposed to trigger the notice. The
"notice on next login" this ADR's own title promises never fired for anyone, on any login.

**The fix.** A new nullable `sessions.prior_login_at` column (migration `0025`): `create_
session` reads the account's CURRENT `last_login_at` BEFORE overwriting it and copies that
old value onto the new session row, once, at creation — no new PII, the exact same
timestamp merely captured one step earlier. `rag_app.api.auth.get_current_user` exposes it
on `request.state.session_prior_login_at` (same mechanism as `mfa_verified_at` just above
it); `account_inactivity_notice` reads that instead of `users.last_login_at` directly,
falling back to the account's own `created_at` only for a first-ever session (same "never
logged in" convention `run_inactivity_cycle` already uses). See `backend/tests/
test_inactive_accounts_api.py::test_login_after_long_inactivity_shows_the_notice_on_its_
first_call` for the end-to-end regression (through the real `/auth/login` route, not
`create_session` called directly).

**Rollout boundary, fixed round 2.** The new column starts NULL on every session row that
already existed when migration `0025` runs — left as-is, the fallback above would treat
those as "first-ever session" and could show a false notice against the account's
`created_at`. `0025`'s own `upgrade()` now backfills those rows from `users.last_login_at`,
the only value still on hand; see the migration's own docstring for why that value can only
under-report inactivity, never produce a false notice. The backfill runs once, at migration
time: a session the OLD image still inserts during the short revision-swap window (after
`0025` has run but before every old instance is stopped) is created by code that never sets
this column, so it stays NULL — accepted, since that window is on the order of a rollout's
own duration, not a lasting gap.
