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

**Fix round 2 (security review 2026-12-22 M2+L4, block `sec-last-admin`):**

- **The last-active-admin guard moved into `rag_app.switches.store.set_switch` itself**
  (`guard_last_active_admin`), raising `LastActiveAdminError` instead of each caller
  re-implementing the same row-lock shape. `run_inactivity_cycle`'s own admin-deactivate step
  (above) now just catches that exception instead of carrying its own copy of the lock/count
  logic; the requests-panel `suspend_user` action (`rag_app.api.admin_requests`, which had NO
  guard at all until now) inherits it for free too.
- **"Reactivate" no longer lifts a security suspension.** Before this fix, inactivity
  deactivation and an incident-response suspension (`/admin/switches`,
  `/admin/requests/.../actions`) both wrote the exact same `accounts:suspend_user:<id>`
  switch, so an admin triaging "expiring accounts" could silently undo an unrelated incident
  suspension. `rag_app.accounts.inactivity.reactivate_account` now refuses (raises
  `SecuritySuspensionError`, surfaced as 409) when the live switch's `admin_user_id` is not
  `None` — this module's own `_set_system_switch` always writes `admin_user_id=None`, so a
  human-engaged suspension (always a non-null `admin_user_id`) is distinguishable without a
  new switch id or a migration.
- **Fix round 1 of that block (DA-sec-last-admin-1/2/3/4).** `admin_user_id IS NULL` alone
  was not a safe marker: `rag_app.erasure` nulls `switches.admin_user_id` when the acting
  admin is later erased (FK `ON DELETE SET NULL`), turning an incident suspension into a
  look-alike. The single predicate `is_inactivity_suspension` now also requires the reason to
  start with `AUTO_DEACTIVATED_REASON_PREFIX` (`"auto-deactivated:"`, the exact text the
  cycle writes -- rows written before this fix already match). It is applied in three places:
  `reactivate_account` (409 otherwise), the cycle's erase step (an incident-suspended account
  is never auto-erased -- it is evidence) and `list_expiring_accounts` (an incident-suspended
  account is not listed; it is managed from `/admin/switches`). A lock timeout in the shared
  last-admin guard now maps to the DEC-035 503 + `Retry-After` on `DELETE /account`,
  `POST /admin/switches` and the requests-panel actions, and the guard locks admin rows in
  `ORDER BY id`.

**Fix round 3 (reason-spoof fix, closes round 1's own residual boundary above).** Round 1's
predicate was still text-based: a human admin could simply type
`AUTO_DEACTIVATED_REASON_PREFIX` into a manual reason through `/admin/switches` or
`/admin/requests/.../actions`, and combined with the SAME erasure-nulls-`admin_user_id`
effect, produce a row that read as an inactivity suspension. Added
`switches.deactivation_kind`: set **only** by `rag_app.accounts.inactivity`'s own cycle (no
field in either route's request body can set it), so it never depends on wording or on what
happens to `admin_user_id` later. `is_inactivity_suspension` now reads only this column --
`reason`/`admin_user_id` are no longer read at all. `rag_app.switches.store.set_switch` (the
one place both routes write through) also refuses, as defence in depth for the audit trail,
a human-provided reason that merely *looks like* the prefix after normalizing leading/
trailing whitespace, case, zero-width characters and NFKC-foldable unicode variants (a plain
cross-script homoglyph, e.g. a Cyrillic look-alike letter, is not covered -- it would need a
confusables table this project does not depend on; self-reported boundary). A pre-existing
row that already matched round 1's exact shape (`admin_user_id IS NULL` + the prefix reason)
is backfilled to the same classification it already read -- this fix stops any NEW row from
being created that way, it does not retroactively reclassify history.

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
