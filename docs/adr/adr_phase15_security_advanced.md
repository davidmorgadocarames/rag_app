# ADR phase 15 — Security tiers 2–3

- **Status:** **In progress.** Created at block **15-A** (object/function-level
  authorisation, BOLA/BFLA — see that block's own report for its design); this section is
  added at block **15-B** (session lifecycle + the DEBT-055 identity/UX bundle). The audit
  log, LLM security, software-supply-chain and the Phase-15 promotion decisions (blocks
  15-C, 15-D, 15-E1/E2, 15-B2, 15-P) are added as those blocks land. Do not read this file as
  a complete phase-15 ADR until the promotion block (15-P) closes it out.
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
