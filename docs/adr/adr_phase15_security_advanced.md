# ADR phase 15 — Security tiers 2–3

- **Status:** **In progress.** Created at block **15-A** (object/function-level
  authorisation, BOLA/BFLA — see that block's own report for its design); session lifecycle
  (15-B) and the security audit log (15-C) sections are below. LLM security, software-
  supply-chain and the Phase-15 promotion decisions (blocks 15-D, 15-E1/E2, 15-B2, 15-P) are
  added as those blocks land. Do not read this file as a complete phase-15 ADR until the
  promotion block (15-P) closes it out.
- **Branch:** `phase-15-security-advanced`.
- **Related:** `docs/security/THREAT_MODEL.md` §5.5 (REC-14/15/16, the Elevation-of-
  privilege/API-5 rows); `docs/TRD.md` §(admin MFA); `README.md` "Security"; DEBT-055 (the
  2026-11-20 identity + session UX bundle this block closes); DA-13-C-5 (step-up TTL gap,
  closed here).

## Context (block 15-B)

Session lifecycle had three real gaps by the start of Phase 15, all previously recorded:

1. **No step-up TTL (DA-13-C-5).** `rag_app.authz.require_permission_and_mfa` only checked
   whether `sessions.mfa_verified_at` was set at all — once stepped up, an admin session
   stayed elevated for as long as the session itself lived (up to its 8 h absolute ceiling),
   never re-challenged.
2. **Asymmetric idle timeouts + no self-service session visibility.** Ordinary users idled
   out after 30 minutes, admins after 15; nobody could see or end their own other sessions
   without the admin CLI.
3. **DEBT-055 (user, 2026-11-20, after the 13-F+13-G smoke):** a bundle of five concrete
   asks layered on top of the above — mandatory admin MFA, a short step-up TTL, a separate
   admin account (process, not code), a unified 15-minute idle timeout with a non-silent
   client-side modal, and an admin-only "Admin" button on `/chat`.

## Decision — step-up TTL lives inside `sessions.mfa_verified_at` itself (T15.2.7)

Rather than add a second check at every call site of `require_permission_and_mfa`, the TTL
(`MFA_STEP_UP_TTL_MINUTES = 15`, the low end of the plan's 15–30 minute range) is enforced
inside `rag_app.sessions.mfa_verified_at` — the ONE function every reader (`get_current_user`
onto `request.state`, and the admin SSE stream's own re-check in `rag_app.api.admin`) already
calls. A decayed step-up returns `None`, collapsed into the exact same "not stepped up"
outcome `require_permission_and_mfa` already produced for "never stepped up" — no new error
shape, no information disclosure about WHY access was denied. The underlying session row and
its `mfa_verified_at` column are left untouched by the decay; only a FRESH `/account/mfa/
step-up` call (`set_mfa_verified`) ever clears it. This closes DA-13-C-5 without touching
`authz.py`'s own logic at all.

## Decision — idle timeout unification + self-service sessions (T15.2.1/2/9)

`IDLE_TIMEOUT_MINUTES` becomes 15 for every role (ordinary users were 30; admins already 15)
— one constant the frontend's idle-timer module can hard-code, no per-role UI logic needed.
`GET /account/sessions` / `POST /account/sessions/logout-everywhere` reuse the existing
`sessions` table and its `hash_token`-keyed primary key (never expose the raw token; the
row's own hash doubles as a stable, opaque id); `current` is computed server-side from the
calling request's own cookie, since the frontend can never read an `HttpOnly` cookie itself.
A short, coarse device/browser label (`device_hint_from_user_agent`) is derived once, at
session-creation time, from `User-Agent` — never stored or shown as the raw header (a
fingerprinting/precision concern, not just a privacy nicety): a handful of named browsers ×
named OSes, "Unknown device" otherwise. A step-up `rotate()` carries the OLD session's hint
to the new row (same physical device), never re-derives it.

**Frontend self-reported boundary:** the idle-timeout modal (`components/IdleGuard.tsx`,
`lib/idleTimer.ts`) is a CLIENT-SIDE UX convenience layered on top of the server's own
`idle_expires_at` — the real security boundary. A client that never fires its own timer
(clock skew, a backgrounded/throttled tab, JavaScript disabled) is still rejected by the
backend on its very next call, exactly like any other idle-expired session; it just never
sees the friendly modal, only a plain 401 the next time it tries something. This is the same
"UX convenience, not the boundary" relationship the wake-up banner (`lib/wakeUp.ts`) already
has to the backend's real cold-start behaviour.

## Decision — MFA re-enrolment revokes other sessions (T15.2.3)

Of the plan's four listed "revoke on trust change" triggers (password, role, MFA reset,
erasure), password reset (`revoke_all`, pre-existing) and erasure (pre-existing, direct
delete in `rag_app.erasure`) were already covered. **Role change has no code path at all** —
`role` is written exactly once, by the admin bootstrap CLI, at account creation, and never
again by anything (checked by grep across the whole backend, see `rag_app.admin`'s own
module docstring); there is nothing to hook a revoke onto, and inventing a "role change"
mutation that does not otherwise exist would be scope creep outside this block's own rows.
This is recorded here as a **self-reported boundary**, not silently dropped: if Phase 21's
department-role work (`rag_app.authz`'s own module docstring already anticipates this) ever
adds a real role-change mutation, THAT block must add the revoke alongside it.

MFA re-enrolment (`rag_app.api.admin.mfa_enroll`'s "replace an already-enabled record" branch,
already proof-gated since 13.7/REC-13) now also calls a new `revoke_all_except` — every OTHER
live session of the account is ended, but the CURRENT one survives, because the SAME request
still needs it to reach `/account/mfa/confirm` next. This is deliberately NOT the same shape
as `revoke_all` (password reset): there, no session context exists at that point in the flow
at all, so a full wipe is correct; here, one very much does.

## Decision — a role-only "is admin" probe for the `/chat` button (T15.2.10)

T13.7.4 deliberately never returns a role string from any response body, reusing instead "the
pass/fail of an admin-permissioned route" as the only signal the frontend gets. DEBT-055(e)
needs that signal BEFORE any step-up has happened (to decide whether to show the button that
leads to one), which the existing `/admin/ping` (role **and** MFA) cannot give — an unstepped-
up real admin would see no button at all, defeating the point. `GET /account/is-admin` is the
SAME pattern with only the role half of the gate (`require_permission("admin:read")`, no MFA
dependency) — still never a role string in the body, still a plain 403/401 for anyone else,
just a route built for exactly this one UI decision rather than reusing one built for a
different purpose.

## Self-reported boundaries not fixed in this block

- **`JWT_SECRET` fully removed from code (T15.2.5)**, but the Azure *secret itself* is kept
  until this promotion is confirmed (TF28 — a rollback to the previous image still reads it).
  Roughly twenty existing test fixtures across `backend/tests/` still call
  `monkeypatch.setenv("JWT_SECRET", "t" * 48)` defensively; this is now a harmless no-op
  (`Settings`'s `extra="ignore"` silently drops it) rather than a bug — left as-is rather than
  touching twenty files for a purely cosmetic sweep, flagged for a future "test hygiene" pass
  (same bucket as DEBT-050).
- **The idle-timeout e2e spec (`frontend/e2e/sessions.spec.ts`) and the whole frontend
  (`node --test lib/idleTimer.test.ts` aside) were not run this block** — PC-busy signal,
  no Playwright, no `npm install` (no `node_modules` existed in this worktree at all; `tsc`/
  `eslint` could not be run either). Needs a real `gate.sh --full`/e2e pass before promotion.

## Context (block 15-C) — the security audit log (DEBT-007)

`F15.3`/DEBT-007: no server-side record of security-relevant events (who logged in or failed
to, who got locked out, who stepped up MFA, who did what as an admin, when an erasure fired,
when a password reset or a logout-everywhere happened, which rate-limit bucket or CSP
directive got hit). `admin_actions` (0008) already covered the narrow "admin dashboard
mutating action" case; nothing covered the rest.

## Decision — one new table, append-only for the restricted app role (T15.3.1-3)

`audit_events` (migration 0010, appended to 15-B's own file rather than a new revision —
Phase 15 authors exactly one migration, a precedent 15-B documented first): opaque, nullable
`user_id` with **no FK at all**, stronger than `admin_actions.admin_user_id`'s `ON DELETE
SET NULL` — the restricted app role must never be able to make an erasure fail on this
table, and the row must outlive the account it is about. `rag_app.audit.record_event` is the
single writer every call site uses (`admin_audit.record_admin_action` now writes BOTH
tables; `api/auth.py`; `api/admin.py`'s MFA routes; `api/deps.py`'s rate-limit dependencies,
via a `BackgroundTask` so the hot allow-path never opens a DB session just to cover the rare
blocked case; `csp_report.py`; `erasure.py`; `sessions.py`'s `revoke_all`/`revoke_all_except`;
the offline admin-bootstrap CLI for `role_change`) — never a direct `session.add(AuditEvent
(...))` anywhere else, so `EVENT_TYPES` stays a single, test-pinned vocabulary.

**This migration also introduces `secrag_app`, the first-ever grant for a restricted
application DB role** (every earlier migration ran the app as the DB owner). It gets broad
CRUD on every existing table via a blanket `GRANT ... ON ALL TABLES` (covers an in-place
upgrade), narrowed right back down for `audit_events` (INSERT/SELECT only — T15.3.3's own
append-only requirement, proven with a REAL connection in `test_db_roles.py`, not only
`has_table_privilege`), `master_key_fingerprint` (INSERT/SELECT only — never UPDATE/DELETE,
or the mismatch check it exists for could itself be defeated) and `purger_runs` (no access —
purger/Job bookkeeping only). `db/roles.sql`'s matching `ALTER DEFAULT PRIVILEGES` covers
whatever a LATER migration creates on a fresh database.

## Decision — DEBT-007's remaining pieces (T15.3.4/5)

`daily_token_budget` (15-D's own future per-user LLM cap) is created in the SAME migration
for the same "author exactly one Phase-15 migration" reason, with a real FK (`ON DELETE
CASCADE`, unlike `audit_events`) since it is a pure usage counter, never a security record.
Both new tables get an `X3` purge-step entry (`rag_app.erasure.PURGE_STEPS`): `audit_events`
is pseudonymised (user_id nulled, row kept, leaf-first) under `secrag_purger`'s `UPDATE
(user_id)`-only grant; `daily_token_budget` is deleted outright under `DELETE`. A new
`secrag_retention` role (`SELECT, DELETE` on `audit_events` only) runs the daily retention
sweep (`rag_app.audit.retention_sweep`, `python -m rag_app.audit loop`, a new compose
service `audit-retention` mirroring the existing `purger` service) — age-based, same shape
as `rag_app.lockout.purge_expired_lockouts`, no DB-level age constraint.

## Decision — DEBT-048 fixed alongside (purger least privilege, T15.3.8)

`rag_app.purger.run_one_in_background` (admin purge-now/retry) used to run the purger's own
batch-delete SQL through `make_engine()`'s default — the API's own, wider `database_url` —
rather than `secrag_purger`'s narrower one (DA-13-B-4/DEC-034, pre-existing, functionally
harmless but not least-privilege). It now reads a SEPARATE, OPTIONAL `Settings.
purger_database_url`; unset is a NO-OP (logs a warning, touches nothing) rather than a
fallback to the wider credential — fails CLOSED, not open. `backend/tests/test_purger.py`
proves both directions (no-op when unset; actually runs, through that URL, when set).

## Dashboard (T15.3.6) — banner alert + audit panel (completed, 15-C-fix)

A new `audit_anomaly` alert (`rag_app.api.admin._banner_alerts`) fires on a windowed spike of
`ANOMALY_EVENT_TYPES` (failed logins, lockouts, MFA step-up failures, rate-limit blocks, CSP
reports) — it rides the EXISTING, already-generic banner mechanism (`AdminAlertOut`), so the
dashboard renders it with no frontend change at all. `GET /admin/audit/events` is the data
layer; 15-C-fix (below) adds a real React panel (`components/admin/AuditPanel.tsx`) that
consumes it, and a `User.role` LEFT JOIN (`actor_role` on the wire) so the panel can show who
each event belongs to without a second lookup round trip.

### 15-C-fix — the anomaly rule was system-wide, not per-source (root cause of a gate failure)

`gate.sh --full`'s `e2e` step (`gate-20261130T035948Z-1274000.log`) failed
`frontend/e2e/admin-dashboard.spec.ts:57` ("a freshly seeded e2e stack has nothing to alert
on") for real: `_banner_alerts`' first cut of the anomaly check summed every qualifying event
SYSTEM-WIDE in the 15-minute window, with no notion of "from where" or "against whom". That
is correct when a single account/IP is genuinely under attack, but it equally counts N
UNRELATED, low-level failures from N DIFFERENT people as if they were one incident — exactly
what 10 parallel Playwright workers, each independently exercising its OWN seeded account's
negative controls (a wrong password, a rejected re-enrolment, a rate-limit probe) against the
SAME shared gate database, legitimately produces. A fixed threshold over an UNGROUPED
aggregate structurally cannot distinguish "one attacker, many attempts" from "many unrelated
people, one attempt each" — the second is background noise in both this test suite and real
production traffic, not an anomaly.

**Fix (root cause, not the test):** `_AUDIT_ANOMALY_COUNT_SQL` now groups by `event_type` +
a best-available identity key (`user_id` when authenticated, else the hashed `ip_hmac`, else
the CSP report's own `target` — a (directive, origin) pair, so repeated reports about the
SAME page/directive still group together — else a shared `'unscoped'` bucket for
`EVENT_LOCKOUT`, which deliberately records neither key by design, `api/auth.py`'s own
comment) and alerts on the LARGEST single group, never the grand total. A real brute-force/
credential-stuffing burst (concentrated on one account or from one IP) still crosses the
threshold on its own group; independently-below-threshold noise from many different sources
never sums into a false positive. `test_admin_api.py`'s
`test_admin_alerts_stays_clean_below_the_audit_anomaly_threshold` (below → no alert),
`test_admin_alerts_audit_anomaly_many_distinct_actors_never_sums_to_a_false_positive` (the
exact regression this fixes — many actors, each below threshold, never trips it even though
their system-wide total would) and
`test_admin_alerts_audit_anomaly_fires_for_one_concentrated_source_amid_noise` (a negative
control: a real single-source burst still fires, even surrounded by the same kind of
harmless noise) cover all three directions.

**Self-reported boundary:** `EVENT_LOCKOUT` and `EVENT_CSP_REPORT` have no reliable
per-source identity (by design — recording one for `EVENT_LOCKOUT` would be a NEW
enumeration surface, `api/auth.py`'s own comment; `csp_report.py` never captures an IP or
session at all). Several DIFFERENT real lockouts (different accounts) or several DIFFERENT
real CSP issues (different directive/origin pairs) still group together under their own
`'unscoped'`/target bucket and can still sum toward the threshold — a narrower residual
version of the same class of false positive this fix closes for the other three event types,
accepted because both signals are already individually rare in practice and `lockout_spike`
(a SEPARATE, pre-existing per-replica alert) already covers the lockout case from a different
angle.

### 15-C-fix — the audit panel (T15.3.6 completed)

`components/admin/AuditPanel.tsx`: a new "Audit" nav section, appended AFTER the approved
mockup's own five sections — the mockup (`status/mockups/admin-dashboard_Main.dc.html`) has
no audit section at all, so this reuses the EXISTING `ErasurePanel.tsx`/`LatencyPanel.tsx`
card/table pattern rather than inventing a new one. Columns: event type, time, actor (the
LEFT-JOINed live role, or "system" for an event with no actor by design, or "unknown" for an
actor whose account no longer resolves), result, and the emitter's own opaque `target` —
`ip_hmac` (already a keyed digest, never a raw address) is deliberately not rendered at all,
on top of never being raw PII in the first place. Fetched lazily (only once the section is
actually opened), never on the hot poll/SSE path every other section's data rides — a
deliberate scope choice, not an oversight: this section is viewed occasionally, not a KPI
the dashboard needs live.

## Self-reported boundary (15-C)

**`secrag_app`'s grants are created and proven correct, but compose/CI/the gate still run
the backend as the DB owner, not as `secrag_app`, in this phase** — see the 15-C block
report for the full reasoning (the Python DB-test harness' shared `db_url`/`db_engine`
fixtures are used by hundreds of pre-existing tests across every earlier phase; retrofitting
their default role without auditing every one of those tests' own assumptions is a
materially larger, separately-risked piece of work than this block's own rows). The literal
"compose ... runs the app with the restricted role" wording is therefore only partially
delivered: `PURGER_DATABASE_URL`/the new `audit-retention` compose service DO run under
their own least-privilege roles; the main `backend` service does not yet.
