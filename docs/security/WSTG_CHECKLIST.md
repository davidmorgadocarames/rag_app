# WSTG manual checklist (T22.2b.1)

> Manual/scripted tests (OWASP Web Security Testing Guide v4.2) for the categories that need a
> human or a short script, not a generic scanner: **ATHN** (authentication), **SESS** (session
> management), **ATHZ** (authorization), **BUSL** (business logic), **INPV** (input validation,
> scoped to rendering paths — deep injection fuzzing is tool-covered, see "Relation to tool
> coverage" below), **CLNT** (client-side). Executed by hand/script in round 1
> (`22-r1-stateful`, T22.7.2) against the isolated `secrag-attack` lab — never against Azure or
> the developer's real data. Every item starts **"not run"**; a round fills in Result/Evidence
> and files a `findings.json` row for anything that fails.
>
> **Relation to tool coverage.** `22.1`/`22.2` already run ZAP (authenticated, active), Wapiti,
> Nikto, ffuf, Dalfox (every rendering path) and sqlmap (every JSON endpoint,
> `--level 3 --risk 1`) — deep, exhaustive injection/XSS fuzzing is their job, not this
> checklist's. The **INPV** items here are deliberately narrow: the two tests a generic scanner
> cannot evaluate on its own — whether a *specific* rendering path's output-encoding design
> (not just "did a payload trigger an alert") is sound.
>
> **Evidence slot convention:** `~/secrag-attack-results/<run>/<wstg-id>/` (raw request/response
> captures, never committed — `docs/security/` holds only the checklist and the summarised
> result). **Status** values: `not run` · `pass` · `fail (finding F-...)` · `n/a (<reason>)`.
>
> Code citations below are to this branch's `backend/src/rag_app/**`; `__Host-secrag_session` /
> `__Host-secrag_csrf` are the two cookies in play throughout.

## Summary (filled at round close, T22.3.6)

| Category | Items | Applicable | Pass | Fail | N/A |
|---|---|---|---|---|---|
| ATHN | 11 | 8 | — | — | 3 |
| SESS | 10 | 9 | — | — | 1 |
| ATHZ | 4 | 4 | — | — | 0 |
| BUSL | 9 | 7 | — | — | 2 |
| INPV | 2 | 2 | — | — | 0 |
| CLNT | 13 | 11 | — | — | 2 |
| **Total** | **49** | **41** | — | — | **8** |

---

## ATHN — Authentication

### WSTG-ATHN-01 — Credentials Transported over an Encrypted Channel
- **Applies:** yes. `POST /auth/login`, `/auth/register`, `/auth/reset` all carry the password in
  the request body; the `__Host-` cookie prefix on both session cookies (`rag_app.sessions.
  SESSION_COOKIE_NAME`, `rag_app.csrf.CSRF_COOKIE_NAME`) requires `Secure` by construction.
- **Steps:** (1) capture the three routes above over the lab's TLS-terminating ingress; confirm
  no plaintext HTTP listener accepts them. (2) Confirm the `Secure` attribute is present on both
  cookies in the `Set-Cookie` header (also covered by `test_cookie_flags.py`).
- **Expected result:** credentials/cookies only ever travel over TLS; a plaintext HTTP attempt is
  refused or redirected, never served.
- **Evidence slot:** `wstg-athn-01/`
- **Status:** not run

### WSTG-ATHN-02 — Default Credentials
- **Applies:** yes. The only account-creation paths are self-registration (`POST /auth/register`,
  unverified until email confirmation) and the admin bootstrap CLI (`rag_app.admin`, offline, not
  reachable over HTTP).
- **Steps:** (1) confirm no seeded account with a known/documented password exists in the
  `secrag-attack` image outside the lab's own throwaway test accounts (created and erased by the
  wrapper, T22.0.2). (2) Confirm `rag_app.admin`'s CLI is not exposed as an HTTP route.
- **Expected result:** no reachable account uses a default or guessable password.
- **Evidence slot:** `wstg-athn-02/`
- **Status:** not run

### WSTG-ATHN-03 — Weak Lockout Mechanism
- **Applies:** yes. `rag_app.lockout` (login, keyed by `HMAC(email)`) and `rag_app.mfa`'s
  per-account MFA lockout (keyed by `user_id`, wired into `POST /account/mfa/step-up`).
- **Steps:** (1) submit 6 consecutive wrong passwords for one seeded test email (over
  `LOCKOUT_THRESHOLD = 5`); confirm the 6th response is a lock, with back-off
  `LOCKOUT_BASE_SECONDS * 2**(n - 5)` capped at `LOCKOUT_MAX_SECONDS = 900 s`. (2) Repeat against
  an email that was never registered; confirm an identical generic 403 and identical back-off
  curve (enumeration-safe design, `rag_app.lockout` module docstring). (3) Fire ~20 concurrent
  wrong attempts against the same email (thread pool / `hey`) and confirm the counter still ends
  at exactly 20 — no lost updates (X10 atomic upsert). (4) Wait past
  `LOCKOUT_RESET_AFTER_SECONDS = 3600 s` (or patch the clock in a scripted run) and confirm the
  counter resets to 0. (5) Repeat (1) against `/account/mfa/step-up` with
  `MFA_LOCKOUT_THRESHOLD = 5`.
- **Expected result:** exponential back-off on both counters; registered vs. unregistered emails
  indistinguishable; no race lets more than the threshold through; exactly one
  `account_lockout`/`mfa_lockout` alert per burst (`rag_app.alerts`), never one per account.
- **Evidence slot:** `wstg-athn-03/`
- **Status:** not run

### WSTG-ATHN-04 — Bypassing Authentication Schema
- **Applies:** yes.
- **Steps:** (1) call an authenticated route (`GET /auth/me`) with no session cookie, an
  invalid/random session cookie, and a cookie for a session already revoked (post-logout) —
  all three must 401 identically (`rag_app.sessions.authenticate` collapses unknown / expired /
  revoked into one `None`, by design — no information disclosure through the rejection reason).
  (2) Attempt to forge a session cookie value (predict/guess another live `raw` token) — infeasible
  given 256-bit `secrets.token_urlsafe(32)` entropy and only the SHA-256 hash stored server-side.
  (3) Confirm there is no legacy Bearer/JWT fallback path reachable (T12.5.3 removed it).
- **Expected result:** the cookie-backed server-side session is the only authentication path; no
  bypass via a missing/forged/legacy credential.
- **Evidence slot:** `wstg-athn-04/`
- **Status:** not run

### WSTG-ATHN-05 — Vulnerable Remember-Password Functionality
- **Applies:** n/a — SecRAG has no "remember me" / persistent-login feature; every session has a
  fixed absolute timeout (`ABSOLUTE_TIMEOUT_HOURS`) regardless of activity.
- **Status:** n/a (feature does not exist)

### WSTG-ATHN-06 — Browser Cache Weaknesses
- **Applies:** yes.
- **Steps:** (1) inspect `Cache-Control`/`Pragma` headers on `/auth/me`, `/account/sessions` and
  the chat/conversation API responses. (2) Confirm the frontend does not render password fields
  with `autocomplete` left to a value that would cache a password in a shared browser profile
  inappropriately (login/registration forms use normal browser password-manager semantics,
  not a weakened `autocomplete="off"` anti-pattern).
- **Expected result:** API responses carrying session/account data are not cached by
  intermediate proxies; no sensitive data is retrievable from browser back/forward cache after
  logout (logout clears both cookies, `rag_app.api.auth._clear_session_cookie` /
  `_clear_csrf_cookie`).
- **Evidence slot:** `wstg-athn-06/`
- **Status:** not run

### WSTG-ATHN-07 — Weak Password Policy
- **Applies:** yes. `rag_app.password_policy.validate_password`.
- **Steps:** (1) attempt registration/reset with an 11-character password — expect rejection
  (`MIN_LENGTH = 12`, NIST 800-63B). (2) Attempt a password from the bundled NCSC top-100k
  breached-password list (`password_denylist_ncsc_top100k.txt.gz`) — expect rejection.
  (3) Attempt a password containing the account's own email local part (≥ 3 chars) — expect
  rejection. (4) Attempt a 257-character password — expect rejection (`MAX_LENGTH = 256`, DoS
  guard on the argon2 hash cost). (5) Confirm no arbitrary composition rule (forced
  uppercase/digit/symbol) blocks a long, random passphrase.
- **Expected result:** every one of (1)-(4) is rejected with a message that never echoes the
  password; a strong passphrase is always accepted.
- **Evidence slot:** `wstg-athn-07/`
- **Status:** not run

### WSTG-ATHN-08 — Weak Security Question/Answer
- **Applies:** n/a — SecRAG has no security-question recovery path; password recovery is
  email-token only (`/auth/forgot-password`, `/auth/reset`).
- **Status:** n/a (feature does not exist)

### WSTG-ATHN-09 — Weak Password Change or Reset Functionalities
- **Applies:** yes. `/auth/forgot-password`, `/auth/reset`, `/account/password` (change,
  authenticated).
- **Steps:** (1) request a reset for a real, verified account and for an unknown/unverified one —
  confirm the exact same generic response and comparable timing (`forgot_password`'s module
  docstring: the DB-work-parity fix, both branches pay one INSERT + commit). (2) Confirm the
  reset email only ever carries the link via SMTP (Mailpit in the lab) — never in the HTTP
  response or a log line. (3) Use a reset token twice (race two concurrent `POST /auth/reset`
  with the same token) — confirm exactly one succeeds (X10 atomic consume,
  `_consume_password_reset_token`). (4) Confirm a successful reset revokes every existing
  session (`session_service.revoke_all`) and clears the login lockout. (5) Attempt
  `change_password` with the wrong current password — confirm it is rejected and does not reset
  any session/lockout state.
- **Expected result:** no enumeration signal via reset; single-use, time-limited tokens under
  concurrency; reset = logout-everywhere.
- **Evidence slot:** `wstg-athn-09/`
- **Status:** not run

### WSTG-ATHN-10 — Weaker Authentication in Alternative Channel
- **Applies:** n/a — no alternative channel (SMS/IVR/API key login) exists; email is used only
  to deliver single-use links, never as a standalone auth factor.
- **Status:** n/a (feature does not exist)

### WSTG-ATHN-11 — Multi-Factor Authentication
- **Applies:** yes. TOTP admin MFA (`rag_app.mfa`): `/account/mfa/enroll`, `/account/mfa/confirm`,
  `/account/mfa/step-up`.
- **Steps:** (1) attempt step-up with a TOTP code already consumed for the same 30 s step
  (anti-replay, `claim_totp_step` / `verify_totp_code_with_step`'s step-tracking) — confirm the
  second use of the identical code is rejected. (2) Attempt step-up with a code one step outside
  the `valid_window=1` tolerance — confirm rejection. (3) Re-enrol a second TOTP secret and
  confirm the re-enrolment branch revokes every OTHER session (`revoke_all_except`) while the
  CURRENT one survives to finish `/account/mfa/confirm`. (4) Use a recovery code twice
  (`claim_recovery_code`) — confirm single use. (5) Confirm step-up MFA is required on
  `POST /admin/users/erase` and other `require_permission_and_mfa` routes, and decays after
  `MFA_STEP_UP_TTL_MINUTES = 15` (wait past it, or patch the clock, then retry the admin route).
- **Expected result:** no TOTP replay within a window; re-enrolment is a trust-change that ends
  other sessions; step-up privilege decays on its own, independent of logout.
- **Evidence slot:** `wstg-athn-11/`
- **Status:** not run

---

## SESS — Session Management

### WSTG-SESS-01 — Session Management Schema
- **Applies:** yes. `rag_app.sessions`: 256-bit random id (`secrets.token_urlsafe(32)`), only its
  SHA-256 hash stored (`hash_token`), role read from `user.role` on every request (never cached
  client-side).
- **Steps:** (1) collect 50 freshly issued session ids and check for any structural pattern
  (sequential, timestamp-derived, low entropy). (2) Confirm the stored primary key is the hash,
  not the raw token (direct DB read in the lab, never on a real account).
- **Expected result:** ids are indistinguishable from random; a stolen DB row alone yields no
  usable session.
- **Evidence slot:** `wstg-sess-01/`
- **Status:** not run

### WSTG-SESS-02 — Cookie Attributes
- **Applies:** yes. Also covered by `backend/tests/security/test_cookie_flags.py` — this item
  re-verifies against the running lab, not just unit assertions.
- **Steps:** inspect `Set-Cookie` for both `__Host-secrag_session` (expect `HttpOnly`, `Secure`,
  `Path=/`, no `Domain`, `SameSite`) and `__Host-secrag_csrf` (expect `Secure`, `Path=/`, **no**
  `HttpOnly` — it must stay readable by page script to be echoed in `X-CSRF-Token`, see
  `rag_app.csrf` module docstring).
- **Expected result:** flags exactly as above; a `document.cookie` read from the browser console
  returns the CSRF cookie but never the session cookie.
- **Evidence slot:** `wstg-sess-02/`
- **Status:** not run

### WSTG-SESS-03 — Session Fixation
- **Applies:** yes.
- **Steps:** (1) note a session id issued before login (there should be none — no session exists
  pre-authentication). (2) Log in and confirm a brand-new session id is issued, never a
  pre-set one accepted from the client. (3) Step up MFA and confirm `rotate` issues a NEW session
  id (old one deleted) rather than reusing the pre-step-up id.
- **Expected result:** no attacker-supplied or pre-authentication session id is ever accepted
  as valid post-login.
- **Evidence slot:** `wstg-sess-03/`
- **Status:** not run

### WSTG-SESS-04 — Exposed Session Variables
- **Applies:** yes. `GET /account/sessions` (`rag_app.sessions.list_sessions`).
- **Steps:** (1) inspect the response body for `device_hint`, `created_at`, `last_seen_at` —
  confirm no raw IP, no raw `User-Agent`, no session id/token is ever included (T15.2.1's own
  Done-when). (2) Confirm `device_hint` stays a coarse label ("Chrome on Windows", "Unknown
  device"), never precise enough to re-identify a device among many.
- **Expected result:** the session list is informational only — nothing an attacker reading it
  (e.g. via a different vulnerability) could use to hijack a session or fingerprint a device
  precisely.
- **Evidence slot:** `wstg-sess-04/`
- **Status:** not run

### WSTG-SESS-05 — Cross Site Request Forgery
- **Applies:** yes. `rag_app.csrf.require_csrf` / `require_origin`.
- **Steps:** (1) replay a state-changing request (e.g. `POST /account/password`) with a valid
  session cookie but no `X-CSRF-Token` header — expect 403. (2) Replay with a CSRF token for a
  DIFFERENT session (mismatched pair) — expect 403 (constant-time compare against THIS session's
  own HMAC). (3) Replay with a forged `Origin` header that does not match `FRONTEND_ORIGIN` —
  expect 403, with and without a CSRF token. (4) Replay `POST /auth/login` / `/auth/register`
  (pre-session, `require_origin` only) with a wrong `Origin` — expect 403; with NO `Origin`
  header (curl-like client) — expect success (documented exemption). (5) Call `POST /auth/logout`
  with no session cookie at all — expect success, not a CSRF error (documented exemption:
  nothing to protect).
- **Expected result:** every cookie-authenticated, state-changing route is unreachable from a
  third-party page without the CSRF token; the login/register origin check and the logout
  exemption behave exactly as documented.
- **Evidence slot:** `wstg-sess-05/`
- **Status:** not run

### WSTG-SESS-06 — Logout Functionality
- **Applies:** yes. `POST /auth/logout`, `POST /auth/logout-everywhere`.
- **Steps:** (1) log out and confirm both cookies are cleared (`Set-Cookie` with an expiry in the
  past) AND the server-side session row is deleted (`revoke`) — replaying the OLD cookie after
  logout must 401, not succeed from a cached cookie. (2) Open two sessions (two logins) for the
  same account and call `/auth/logout-everywhere` from one — confirm the OTHER is also revoked
  (`revoke_all`), with a single `session_revoked` audit event, not one per row.
- **Expected result:** logout is a true server-side revocation, not just a client-side cookie
  clear; logout-everywhere really ends every other device.
- **Evidence slot:** `wstg-sess-06/`
- **Status:** not run

### WSTG-SESS-07 — Session Timeout
- **Applies:** yes. Idle 15 min / absolute 12 h (ordinary user), idle 15 min / absolute 8 h
  (admin) — `rag_app.sessions.IDLE_TIMEOUT_MINUTES` / `ABSOLUTE_TIMEOUT_HOURS` /
  `ADMIN_ABSOLUTE_TIMEOUT_HOURS`; MFA step-up TTL 15 min (`MFA_STEP_UP_TTL_MINUTES`).
- **Steps:** (1) authenticate, stay idle past 15 minutes (or patch the clock in a scripted run),
  retry an authenticated call — expect 401; confirm the row was deleted (lazy cleanup). (2) Stay
  active (touch the session every < 60 s, under `LAST_SEEN_THROTTLE_SECONDS`) past the absolute
  ceiling (12 h user / 8 h admin) — expect 401 regardless of activity (absolute timeout never
  extends). (3) Open the admin SSE stream (`admin_stream`), leave the tab idle past 15 minutes
  with the stream still technically open — confirm `check_still_valid`'s read-only re-check
  still expires it (does not silently extend idle just because the stream is open). (4) Step up
  MFA, wait past 15 minutes without logging out, retry an MFA-gated admin route — expect
  403 "MFA step-up required" (decay is independent of session logout/rotation).
- **Expected result:** idle, absolute and MFA-step-up timeouts all enforce on schedule, including
  through an open SSE connection.
- **Evidence slot:** `wstg-sess-07/`
- **Status:** not run

### WSTG-SESS-08 — Session Puzzling
- **Applies:** yes.
- **Steps:** confirm no endpoint partially establishes session state (e.g. sets
  `mfa_verified_at` or elevates a role) based on a value the client controls across two separate
  requests without the second request re-validating the session/role from the database. Walk the
  admin routes (`require_permission_and_mfa`) and confirm the MFA check always re-reads
  `request.state.mfa_verified_at`, which itself always comes from a fresh DB read
  (`sessions.mfa_verified_at`) in `get_current_user`, never a value cached across requests.
- **Expected result:** no route trusts client-supplied session/role state; every privilege
  check re-derives from the DB on the current request.
- **Evidence slot:** `wstg-sess-08/`
- **Status:** not run

### WSTG-SESS-09 — Session Hijacking
- **Applies:** yes.
- **Steps:** (1) attempt to use a valid session cookie value from a different `Origin`/IP without
  the matching CSRF token on a state-changing route — expect 403 (SESS-05 covers the CSRF half;
  this step checks read-only routes are NOT also gated, by design — session theft via `HttpOnly`
  cookie exfiltration is the residual risk, mitigated by XSS defenses, see CLNT below).
  (2) Confirm the session cookie is never exposed in a URL, a `Referer`-leaking redirect, or a
  log line (`rag_app.audit`/application logs never log the raw cookie value).
- **Expected result:** no secondary channel leaks a usable session token; the only realistic
  hijack vector is a successful XSS (tracked separately under CLNT/INPV), not a design gap in
  session handling itself.
- **Evidence slot:** `wstg-sess-09/`
- **Status:** not run

### WSTG-SESS-10 — JSON Web Tokens (JWT)
- **Applies:** n/a — SecRAG issues no JWTs; the legacy Bearer/JWT path was removed entirely in
  12b (T12.5.3, closes finding F1/F8). A future MCP token issuer (Phase 21, DEC-092 AS-1,
  Ed25519-signed, 5-minute, per-tool-call) is not built on this branch — re-check this item
  (and add it under V9 in `ASVS_L2_MATRIX.md`) once it ships.
- **Status:** n/a (no JWTs issued in this SHA)

---

## ATHZ — Authorization

### WSTG-ATHZ-01 — Directory Traversal / File Include
- **Applies:** yes (narrow surface — no file upload/serving feature is live on this branch;
  checked against whatever path-like parameters exist, e.g. none observed in the current route
  set beyond UUID path parameters).
- **Steps:** attempt `../`-style payloads against any route accepting a path-like string
  parameter; confirm FastAPI's UUID-typed path parameters reject non-UUID input with 422 before
  any filesystem/DB lookup happens.
- **Expected result:** no traversal is possible; path parameters are strictly typed.
- **Evidence slot:** `wstg-athz-01/`
- **Status:** not run

### WSTG-ATHZ-02 — Bypassing Authorization Schema
- **Applies:** yes. `rag_app.authz.require_permission` / `require_permission_and_mfa` (deny-by-
  default, fail-closed on an unknown permission).
- **Steps:** (1) as role `user`, call every route in `authz.PROTECTED_ROUTES` with
  `permission="admin:read"`/`"admin:users"` — expect 403 on all. (2) Send a tampered
  `role` field in any writable request body (mass-assignment attempt) — confirm it is ignored
  (also covered by `test_ownership_mass_assignment.py`, re-run here against the live lab).
  (3) Confirm a route whose `require_permission(...)` call names a typo'd/unknown permission
  denies EVERY role, including admin (the fail-closed Done-when,
  `test_authz.py::test_an_unknown_permission_denies_every_role` — re-verify the behaviour live,
  not just the unit test).
- **Expected result:** role is never settable by the client and is always re-read from the DB;
  an unknown permission denies everyone rather than granting access.
- **Evidence slot:** `wstg-athz-02/`
- **Status:** not run

### WSTG-ATHZ-03 — Privilege Escalation
- **Applies:** yes.
- **Steps:** (1) as role `user`, attempt every `admin:*` route with and without a forged
  `mfa_verified_at`-shaped cookie/header — confirm no header the client controls can set
  `request.state.mfa_verified_at` (it is only ever populated server-side from the DB in
  `get_current_user`). (2) As a logged-in admin WITHOUT a fresh step-up, call
  `POST /admin/users/erase` — expect 403 "MFA step-up required", not success. (3) Attempt the
  one-remaining-admin guard (`DEC-033`): with exactly one live admin account, have it attempt to
  erase itself via `POST /admin/users/erase` — expect 409 (self-service `DELETE /account` by the
  SAME last admin is a documented exception — compare both paths). (4) Race two admins erasing
  each other when exactly 2 live admins remain — confirm the row-lock (`with_for_update`)
  serialises them so the second always re-reads the now-smaller set, never leaving zero admins.
- **Expected result:** MFA step-up cannot be forged or skipped; the last-admin guard holds even
  under a genuine race.
- **Evidence slot:** `wstg-athz-03/`
- **Status:** not run

### WSTG-ATHZ-04 — Insecure Direct Object References (IDOR)
- **Applies:** yes. `rag_app.authz.OWNED_OBJECT_ROUTES` (conversations, artifacts, jobs, tool
  results — also exercised by the generated `test_ownership_suite.py` and the T22.2.5 two-user
  BOLA/BFLA retest).
- **Steps:** as user A, request every owned-object route (conversation, message, artifact) using
  an id that belongs to user B — confirm **404**, never 403 (API-1/OWASP-A01: no existence leak
  through the status code) and never the object's content.
- **Expected result:** every owned object 404s for a non-owner; no object kind leaks existence
  or content across accounts.
- **Evidence slot:** `wstg-athz-04/`
- **Status:** not run

---

## BUSL — Business Logic

### WSTG-BUSL-01 — Business Logic Data Validation
- **Applies:** yes.
- **Steps:** attempt to register with an email containing the server-side password-equals-email
  rule bypassed via unicode confusables / case variation; confirm `validate_password`'s
  lower-cased substring check still catches it. Attempt a negative/zero/huge `ttl_hours` on
  `POST /admin/invites` — confirm the schema bounds it to `[1, INVITE_MAX_TTL_HOURS]`
  (`AdminCreateInviteRequest`).
- **Expected result:** business-level constraints (not just type constraints) are enforced
  server-side.
- **Evidence slot:** `wstg-busl-01/`
- **Status:** not run

### WSTG-BUSL-02 — Ability to Forge Requests
- **Applies:** yes (overlaps SESS-05/CSRF, re-tested here from the business-logic angle).
- **Steps:** attempt `POST /admin/users/erase` and `POST /admin/erasure/purge-now` with a replayed
  CSRF token captured from an earlier, unrelated admin action (different request, same session) —
  the token is bound to the SESSION (`HMAC(secret, raw_session_id)`), not to a specific action, so
  confirm this is a documented, accepted shape (double-submit CSRF protects against a third-party
  site forging the request, not against replay by the legitimate, already-authenticated admin
  themselves) rather than treating it as a new finding.
- **Expected result:** the CSRF design's actual guarantee (third-party forgery, not intra-session
  replay) matches what is documented; no route additionally expects a one-time action token where
  the design assumed session-scoped CSRF only.
- **Evidence slot:** `wstg-busl-02/`
- **Status:** not run

### WSTG-BUSL-03 — Integrity Checks
- **Applies:** yes. X10 no-TOCTOU mitigations: `_consume_password_reset_token`,
  `_consume_email_verification_token`, `redeem_invite`, `claim_recovery_code`, `claim_totp_step`,
  `record_failed_login`, `record_mfa_failure`, `usage_cap.reserve_answer`.
- **Steps:** for each atomic-consume function above, race N (≥ 20) concurrent requests against the
  SAME single-use token/counter (thread pool or `hey -c 20`) and confirm exactly one wins —
  the DB-level race, not just the sequential unit tests already in `backend/tests/security/`.
- **Expected result:** every single-use token/counter yields exactly one success under real
  concurrency; no double-spend.
- **Evidence slot:** `wstg-busl-03/`
- **Status:** not run

### WSTG-BUSL-04 — Process Timing
- **Applies:** yes. `/auth/login` (constant-time, dummy argon2 verify) and `/auth/forgot-password`
  (DB-work parity between the real-account and unknown-account branches).
- **Steps:** measure response time for (a) a registered email + wrong password vs. (b) an
  unregistered email, 20+ samples each, on `/auth/login`; repeat for `/auth/forgot-password`
  against a verified account vs. an unknown one. Compare against the floor already enforced by
  `test_register_timing.py` / the `forgot_password` timing test, live against the lab rather than
  in-process.
- **Expected result:** no statistically significant timing difference that would let an attacker
  infer account existence.
- **Evidence slot:** `wstg-busl-04/`
- **Status:** not run

### WSTG-BUSL-05 — Number of Times a Function Can Be Used (Limits)
- **Applies:** yes. **Daily answer cap** (`rag_app.usage_cap`, global `DAILY_ANSWER_CAP` per UTC
  day) is the primary target named for this block.
- **Steps:** (1) drive the global answer count to `DAILY_ANSWER_CAP - 1` (scripted, against the
  lab's own cap — never against the real deployment), then fire ≥ 20 concurrent chat requests —
  confirm **exactly one** more answer is reserved (`reserve_answer`'s atomic
  `INSERT ... ON CONFLICT ... WHERE answers < cap`, DA-G3-1) and every other request gets the
  documented `daily_cap_reached` refusal with a `Retry-After` computed by
  `seconds_until_utc_midnight`. (2) Confirm the chit-chat fast path (canned greeting, no LLM call)
  does NOT consume a reservation. (3) Force a turn whose user message cannot be stored after
  reservation and confirm `release_answer` gives the slot back (not permanently lost). (4) Also
  exercise the per-account MFA request budget (`rag_app.mfa.MFA_LOCKOUT_THRESHOLD`, see
  ATHN-03/11) and the email-abuse limits (`rag_app.email_abuse`) as the other two
  "finite budget" business rules in scope.
- **Expected result:** the global cap is race-safe under real concurrency (never more than
  `DAILY_ANSWER_CAP` answers counted in one UTC day); non-LLM paths and rollback paths do not
  leak the budget.
- **Evidence slot:** `wstg-busl-05/`
- **Status:** not run

### WSTG-BUSL-06 — Circumvention of Work Flows
- **Applies:** yes.
- **Steps:** (1) attempt to call `/account/mfa/confirm` without a prior `/account/mfa/enroll` on
  the session — expect rejection (no secret to confirm against). (2) Attempt to call
  `/auth/reset` with a token whose owning account was erased between issuance and use — confirm
  the correlated live-account subquery in `_consume_password_reset_token` refuses it. (3) Attempt
  to redeem a `signup_invites` token a second time after a successful registration — expect
  rejection (`redeemed_at IS NOT NULL`). (4) Attempt to skip email verification and log in
  directly when `require_email_verification` is on (`ENV=prod` shape) — expect refusal.
- **Expected result:** no step in a multi-step flow (enrol→confirm, invite→register, verify→login,
  reset-request→reset) can be skipped or replayed out of order.
- **Evidence slot:** `wstg-busl-06/`
- **Status:** not run

### WSTG-BUSL-07 — Defenses Against Application Misuse
- **Applies:** yes. Overlaps ATHN-03/BUSL-05 (lockout, caps); this item checks the alerting side.
- **Steps:** trigger a login-lockout burst across several DIFFERENT seeded test emails in a short
  window; confirm the alert table collapses them into ONE deduped `account_lockout` mail
  (`dedup_key="account_lockout"`, storm-wide, never per-account/PII-keyed) rather than one email
  per account.
- **Expected result:** abuse bursts are detected and alerted without becoming a mail-bomb or
  leaking per-account detail in the alert itself.
- **Evidence slot:** `wstg-busl-07/`
- **Status:** not run

### WSTG-BUSL-08 — Upload of Unexpected File Types
- **Applies:** n/a — no file-upload feature is live on this branch (the CV-upload path,
  17-cv-upload, and the document-generator's PDF output are dormant/not yet merged into `next`
  at this SHA). Re-check this item once that feature ships (`stage == "launched"`).
- **Status:** n/a (feature dormant / not built in this SHA)

### WSTG-BUSL-09 — Upload of Malicious Files
- **Applies:** n/a — same reason as BUSL-08.
- **Status:** n/a (feature dormant / not built in this SHA)

---

## INPV — Input Validation (scoped to rendering paths; see header note)

### WSTG-INPV-01 — Reflected Cross-Site Scripting
- **Applies:** yes. Rendering paths named for this block: chat Markdown, artifact viewer,
  verify/reset pages (`/verify?token=...`, `/reset?token=...`), admin panel.
- **Steps:** (1) submit a chat message containing an HTML/script-shaped string
  (e.g. an `<img onerror=...>`-shaped structure, no working payload documented here — see
  `DEFINITION_OF_DONE.md`) and confirm the frontend renders it as inert TEXT, never executable
  markup — React's default escaping, and the explicit absence of `dangerouslySetInnerHTML` on the
  chat/plan-panel render path (`frontend/components/PlanPanel.tsx`'s own comment: "NEVER
  dangerouslySetInnerHTML"). (2) Load `/verify?<crafted token param>` and `/reset?<crafted token
  param>` and confirm the token value is never reflected into the page as markup (only ever used
  as an opaque string passed to the POST body).
- **Expected result:** no user-controlled string is ever rendered as live markup on any of the
  four named paths.
- **Evidence slot:** `wstg-inpv-01/`
- **Status:** not run

### WSTG-INPV-02 — Stored Cross-Site Scripting
- **Applies:** yes. Same four rendering paths; stored case = a conversation/message persisted
  with an HTML/script-shaped body, rendered back to the SAME or a DIFFERENT session later
  (artifact viewer, admin audit-event viewer rendering a stored value).
- **Steps:** (1) store a chat message / generated artifact containing an HTML-shaped string;
  reload the conversation in a fresh session and confirm it still renders as inert text.
  (2) Confirm the output guard's PII-redaction/link-stripping pass
  (`rag_app.assistant.output_guard`, applied to EVERY reply kind since guardrail-fix-1) does not
  itself introduce an unescaped substitution that could reintroduce markup. (3) Check the admin
  audit-events viewer (`GET /admin/audit`) renders a stored `target`/`result` string (which can
  contain data an attacker previously supplied, e.g. an email) as text, not markup.
- **Expected result:** no stored value becomes executable markup when rendered later, in any
  session, including the admin panel.
- **Evidence slot:** `wstg-inpv-02/`
- **Status:** not run

---

## CLNT — Client-Side Testing

### WSTG-CLNT-01 — DOM-Based Cross-Site Scripting
- **Applies:** yes.
- **Steps:** walk the frontend's own DOM-manipulating code paths (`grep` for
  `dangerouslySetInnerHTML`, `innerHTML`, `document.write`) and confirm every hit found
  (`PlanPanel.tsx`, `NotFoundVault.tsx`, `QrCode.tsx`, `VaultDoor.tsx`) is either a comment
  explaining its absence or a safe, non-user-controlled use (confirm each one live in the
  browser, not just by reading the source) — e.g. the MFA QR code is rendered from a
  provisioning URI built server-side from the account's own secret, not from arbitrary user
  input; `VaultDoor.tsx:80`'s `pre!.innerHTML = filas.join("\n")` (and `NotFoundVault.tsx`'s
  equivalent `gridToHtml` assignment) builds its markup purely from the ASCII vault-door
  geometry (`createVaultSampler`, numeric `giro`/`retraccion`/`zoom` state, a fixed `"░▒▓█"`
  character set and a small, fixed set of `toneClass` CSS class names) — no network response,
  URL parameter or other user-controlled string ever reaches that assignment; confirm this
  live too (inspect the rendered `<pre>` for anything beyond `<span class="...">` wrapping the
  fixed glyph set).
- **Expected result:** no DOM sink is fed attacker-controlled data.
- **Evidence slot:** `wstg-clnt-01/`
- **Status:** not run

### WSTG-CLNT-02 — JavaScript Execution
- **Applies:** yes (overlaps INPV-01/02 and CLNT-01; checked here via the CSP enforcement angle).
- **Steps:** attempt to inject an inline `<script>` on any rendering path and confirm the
  per-request nonce CSP (`rag_app/api/app.py`) blocks its execution in a real browser (not just
  the header's presence — a Playwright walk with zero CSP violations, per the existing
  `SECURITY_REVIEW.md` F2 closure, re-run here against the lab).
- **Expected result:** CSP is enforcing (not report-only) and blocks any script lacking the
  per-request nonce.
- **Evidence slot:** `wstg-clnt-02/`
- **Status:** not run

### WSTG-CLNT-03 — HTML Injection
- **Applies:** yes — same rendering paths as INPV-01/02; this item checks non-script markup
  (e.g. a crafted `<style>`/`<iframe>` string) is also neutralised, not only `<script>`.
- **Steps:** submit an HTML (non-script) injection attempt on the chat/artifact rendering paths;
  confirm it renders as text.
- **Expected result:** no raw HTML markup from user input is ever rendered.
- **Evidence slot:** `wstg-clnt-03/`
- **Status:** not run

### WSTG-CLNT-04 — Client-Side URL Redirect
- **Applies:** yes.
- **Steps:** inspect the frontend for any `window.location`/`router.push` driven by a
  query-string or token-derived value (`/verify?token=...`, `/reset?token=...`,
  `_invite_register_link`'s own redirect target) and confirm the destination is always a
  hard-coded internal path, never an attacker-supplied URL.
- **Expected result:** no open redirect via a client-controlled parameter.
- **Evidence slot:** `wstg-clnt-04/`
- **Status:** not run

### WSTG-CLNT-05 — CSS Injection
- **Applies:** yes (narrow — no feature accepts user-supplied CSS/style attributes today).
- **Steps:** attempt to inject a `style=` attribute or CSS-shaped string via chat/artifact
  content; confirm it renders as inert text (same mechanism as CLNT-03).
- **Expected result:** no user-controlled CSS is ever applied to the page.
- **Evidence slot:** `wstg-clnt-05/`
- **Status:** not run

### WSTG-CLNT-06 — Client-Side Resource Manipulation
- **Applies:** yes (narrow — no client-side routing/resource-loading is parametrised by
  user-controlled data beyond the token query strings already covered in CLNT-04).
- **Steps:** confirm no fetch/XHR target URL in the frontend is built from unsanitised
  user/query input.
- **Expected result:** every client-side resource fetch targets a fixed, code-defined endpoint.
- **Evidence slot:** `wstg-clnt-06/`
- **Status:** not run

### WSTG-CLNT-07 — Cross-Origin Resource Sharing
- **Applies:** yes. CORS was narrowed in 12a and **removed entirely** in 12b (T12.5.3, closes F8)
  — the BFF-based frontend never triggers a browser CORS preflight.
- **Steps:** send an `OPTIONS` preflight and a cross-origin `fetch` with a foreign `Origin` against
  the backend API directly (bypassing the BFF) and confirm no `Access-Control-Allow-Origin`
  header is returned for an untrusted origin.
- **Expected result:** no permissive CORS header; the backend is not meant to be called
  cross-origin from a browser at all.
- **Evidence slot:** `wstg-clnt-07/`
- **Status:** not run

### WSTG-CLNT-08 — Cross-Site Flashing
- **Applies:** n/a — no Flash/ActionScript content exists anywhere in the application.
- **Status:** n/a (technology not used)

### WSTG-CLNT-09 — Clickjacking
- **Applies:** yes. `Content-Security-Policy: frame-ancestors 'none'` (`rag_app/api/app.py`, the
  modern replacement for `X-Frame-Options`).
- **Steps:** attempt to load the app inside an `<iframe>` from a different origin (a throwaway
  HTML page in the lab) and confirm the browser refuses to render it.
- **Expected result:** the app can never be framed by another origin.
- **Evidence slot:** `wstg-clnt-09/`
- **Status:** not run

### WSTG-CLNT-10 — WebSockets
- **Applies:** n/a — SecRAG streams via Server-Sent Events (`rag_app.streaming`, the admin SSE
  stream, stream-v2/DEC-125 durable tasks), not WebSockets. (The SSE endpoints' own auth/replay
  properties are covered under SESS-07/ATHZ and the stream-v2 scenarios in
  `SCENARIO_CATALOGUE.yaml`, DEC-132 — lease/replay hijack, `Last-Event-ID` replay — not
  duplicated here.)
- **Status:** n/a (technology not used — see SCENARIO_CATALOGUE.yaml for the SSE-equivalent
  scenarios)

### WSTG-CLNT-11 — Web Messaging
- **Applies:** yes (narrow — no `postMessage` usage is expected; confirms the absence).
- **Steps:** search the frontend for `postMessage`/`addEventListener("message", ...)`; if any
  exists, confirm the origin of an incoming message is always checked before acting on it.
- **Expected result:** no unchecked cross-document messaging.
- **Evidence slot:** `wstg-clnt-11/`
- **Status:** not run

### WSTG-CLNT-12 — Browser Storage
- **Applies:** yes. The whole point of F1's closure (T12.5.3): no token/secret lives in
  `localStorage`/`sessionStorage` any more — only the `HttpOnly` session cookie and the readable
  (by design) CSRF cookie.
- **Steps:** inspect `localStorage`/`sessionStorage`/`IndexedDB` in a real browser session after
  login, chat use and MFA enrolment; confirm no session token, password, TOTP secret or recovery
  code is ever written there.
- **Expected result:** browser storage holds no authentication secret.
- **Evidence slot:** `wstg-clnt-12/`
- **Status:** not run

### WSTG-CLNT-13 — Cross-Site Script Inclusion (XSSI)
- **Applies:** yes.
- **Steps:** fetch every JSON API response as a cross-origin `<script src=...>` include (the
  classic XSSI vector) and confirm it either requires the session cookie (which a `<script>` tag
  cannot attach with the needed CSRF header) or returns a non-executable-as-JS response shape
  (no bare array literal at the top level, no JSONP callback parameter honoured anywhere).
- **Expected result:** no JSON endpoint is includable and readable cross-origin via a `<script>`
  tag.
- **Evidence slot:** `wstg-clnt-13/`
- **Status:** not run
