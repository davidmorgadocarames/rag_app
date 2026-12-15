# ASVS 5.0 Level 2 matrix (T22.2b.2)

> OWASP Application Security Verification Standard **5.0.0** (released 2025-05-30), **Level 2**
> — the same version as the 17.pre corpus (T22.2b.2's own re-check: confirm at 22.0 that 5.0.0 is
> still the latest release before the execution round; no newer release is assumed here).
>
> **Granularity and a documented limitation (self-reported — T22.2b.2's own "partial" rule).**
> This matrix maps at ASVS **chapter/sub-chapter** level (e.g. `V6.2` "password-based
> authentication"), not at every individual leaf clause (ASVS 5.0 L2 has on the order of 200
> individual requirement lines across 17 chapters). **Where this document's author was not
> fully confident of an exact leaf-level clause number in the published 5.0.0 text, the ID is
> marked `(verify)`** rather than invented — per this block's own instruction. A full
> leaf-by-leaf pass against the published ASVS 5.0.0 spreadsheet is listed as a residual item
> below (see "What this matrix does not do"), not silently skipped.
>
> **Columns:** ID · Requirement (paraphrased) · Applies (yes / n/a + reason) · Control (file /
> ADR this SHA implements it in) · Test (pytest id, or "manual" → the matching `WSTG_CHECKLIST.md`
> item) · Status (`met` / `partial` / `not met` / `untested`) · Note. **Every `partial` gets a
> `findings.json` row** (T22.2b.2's own Done-when) once the execution round runs; this authoring
> pass (22-checklists) only marks status from reading the code — no finding is filed yet (no
> round has executed).
>
> **What this matrix does not do:** (1) it does not re-derive ASVS 5.0.0's exact leaf clause
> numbering from memory where uncertain (flagged `(verify)` instead); (2) chapters for features
> not yet merged into `next` on this SHA (SSO/Dex, department roles, MCP token issuer, the
> document generator, file upload) are marked `n/a (not built — Phase 17/21, dormant/unmerged)`
> and must be **re-checked, not assumed closed, once that feature's `stage` reaches `launched`**
> (X13); (3) it is a design/controls-level review — no exploit detail, per the universal norms.

## Coverage summary (filled at round close, T22.5.1)

| Chapter | Rows | Met | Partial | Not met | Untested | N/A |
|---|---|---|---|---|---|---|
| V1 Encoding and Sanitization | 4 | — | — | — | 4 | 0 |
| V2 Validation and Business Logic | 6 | — | — | — | 6 | 0 |
| V3 Web Frontend Security | 5 | — | — | — | 5 | 0 |
| V4 API and Web Service | 4 | — | — | — | 4 | 0 |
| V5 File Handling | 2 | — | — | — | 0 | 2 |
| V6 Authentication | 10 | — | — | — | 10 | 0 |
| V7 Session Management | 8 | — | — | — | 8 | 0 |
| V8 Authorization | 6 | — | — | — | 6 | 0 |
| V9 Self-contained Tokens | 2 | — | — | — | 0 | 2 |
| V10 OAuth and OIDC | 2 | — | — | — | 0 | 2 |
| V11 Cryptography | 6 | — | — | — | 6 | 0 |
| V12 Secure Communication | 4 | — | — | — | 4 | 0 |
| V13 Configuration | 5 | — | — | — | 5 | 0 |
| V14 Data Protection | 6 | — | — | — | 6 | 0 |
| V15 Secure Coding and Architecture | 4 | — | — | — | 4 | 0 |
| V16 Security Logging and Error Handling | 5 | — | — | — | 5 | 0 |
| V17 WebRTC | 1 | — | — | — | 0 | 1 |
| **Total** | **80** | — | — | — | **73** | **7** |

---

## V1 — Encoding and Sanitization

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V1.1 (verify) | Output is encoded/escaped for the context it is rendered in (HTML, never raw markup from user input) | yes | React's default JSX escaping; no `dangerouslySetInnerHTML` on the chat/artifact/plan-panel render path (`frontend/components/PlanPanel.tsx` comment block) | manual → WSTG-INPV-01/02, CLNT-01/03 | untested | — |
| V1.2 (verify) | A single, centralised output-safety pass runs on every generated reply, not per-call-site | yes | `rag_app.assistant.output_guard` — fail-closed, applied to every reply kind (grounded/abstention/chitchat/off_topic/clarification) since `guardrail-fix-1` | `backend/tests/security/` output_guard tests | untested | — |
| V1.3 (verify) | PII appearing in a generated reply is redacted before the reply leaves the server | yes | `output_guard`'s PII-redaction + link-stripping pass, applied to EVERY reply kind (closed a prior gap where only the grounded path was redacted) | pytest (output_guard suite) | untested | — |
| V1.4 (verify) | No eval/exec-style dynamic code construction from user input | yes | the model never writes/executes code server-side from a user string; the document-generator's "model never writes LaTeX, deterministic renderer" design (DEC-093) is the relevant future control but is **not built on this SHA** | manual code review | untested | document-generator path n/a until 17-doc-gen merges — re-check then |

## V2 — Validation and Business Logic

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V2.1 (verify) | Business-level rate limits/quotas are enforced server-side, not just client-side | yes | `rag_app.ratelimit` (login/email/account), `rag_app.usage_cap` (global daily answer cap), `rag_app.signup_cap`, `rag_app.email_abuse`, `rag_app.spray_guard` | manual → WSTG-BUSL-05/07 | untested | — |
| V2.2 (verify) | A finite-use resource (token, counter) cannot be consumed more than its stated limit under concurrency (no TOCTOU) | yes | X10 atomic upserts: `usage_cap.reserve_answer`, `lockout.record_failed_login`, `mfa.record_mfa_failure`, `invites.redeem_invite`, `_consume_password_reset_token`, `_consume_email_verification_token`, `admin.claim_recovery_code`/`claim_totp_step` | pytest concurrency tests (one per function, named `test_concurrent_*`) + manual → WSTG-BUSL-03 | untested | — |
| V2.3 (verify) | Multi-step workflows cannot be replayed or skipped out of order | yes | enrol→confirm, invite→register, verify→login, reset-request→reset — each gated by a single-use DB state transition | manual → WSTG-BUSL-06 | untested | — |
| V2.4 (verify) | Input is validated against a positive (allow-list) business rule, not only a type/schema check | yes | `rag_app.password_policy.validate_password` (length, denylist, email-substring); `AdminCreateInviteRequest`'s TTL bound | pytest (`test_password_policy.py` if present, else `backend/tests/`) | untested | — |
| V2.5 (verify) | Anti-automation controls exist for sensitive functions (login, password reset, signup) | yes | lockout (ATHN-03), `rate_limit_login`/`rate_limit_email`, `signup_cap` | manual → WSTG-ATHN-03, BUSL-05 | untested | — |
| V2.6 (verify) | A feature not yet approved for production cannot be reached or toggled on by a client-supplied value | yes | X13 dormant-code contract: `stage` (dormant/launched/retired) + `rollout.validate_rollout_target` refuses a write to a dormant/dev-only feature unconditionally; `/me/features` is authenticated, no public feature list | `rag_app/switches`, `rag_app/rollout.py` tests | untested | SecRAG-specific control beyond the generic ASVS wording — kept because it is this project's main business-logic risk (shipping unfinished features) |

## V3 — Web Frontend Security

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V3.1 (verify) | A Content-Security-Policy is enforced (not report-only) and blocks inline script without a per-request nonce | yes | `rag_app/api/app.py` — per-request nonce CSP | manual → WSTG-CLNT-02 | untested | — |
| V3.2 (verify) | Clickjacking is prevented (`frame-ancestors` or `X-Frame-Options`) | yes | `Content-Security-Policy: frame-ancestors 'none'` | manual → WSTG-CLNT-09 | untested | — |
| V3.3 (verify) | MIME-sniffing is disabled | yes | `X-Content-Type-Options: nosniff` | zap-baseline / `security-headers` gate step | untested | — |
| V3.4 (verify) | Referrer leakage is minimised | yes | `Referrer-Policy: strict-origin-when-cross-origin` | zap-baseline / `security-headers` gate step | untested | — |
| V3.5 (verify) | No authentication secret is stored in browser storage (`localStorage`/`sessionStorage`) | yes | F1 closure (T12.5.3): session cookie `HttpOnly`, no token ever written client-side | manual → WSTG-CLNT-12 | untested | — |

## V4 — API and Web Service

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V4.1 (verify) | Every state-changing request requires a verified anti-CSRF token when cookie-authenticated | yes | `rag_app.csrf.require_csrf` on every `POST`/`PATCH`/`PUT`/`DELETE` cookie route | `backend/tests/security/test_csrf.py` + manual → WSTG-SESS-05 | untested | — |
| V4.2 (verify) | CORS is not permissive; the API is not callable cross-origin from an untrusted page | yes | CORS removed entirely in 12b (T12.5.3, closes F8) — BFF architecture, no browser preflight path | manual → WSTG-CLNT-07 | untested | — |
| V4.3 (verify) | API schema/docs are not exposed in production | yes | `/docs`/`/redoc`/`/openapi.json` gated to `ENV=dev`; 404 (not an auth-gated route) with `ENV=prod` (closes F7) | `backend/tests/` (exposed-docs test) | untested | — |
| V4.4 (verify) | Every route declares an explicit auth + permission + rate-limit, or is on a closed public allow-list | yes | T12.5.2 route walker (`authz.DECLARED_PERMISSION_ROUTES`) + `backend/tests/security/test_route_walker.py` | `test_route_walker.py` | untested | — |

## V5 — File Handling

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V5.1 (verify) | Uploaded files are type/size validated and stored outside the web root / execution path | n/a | no file-upload feature is live on this SHA (CV upload = 17-cv-upload, dormant/unmerged) | — | n/a | re-check once launched |
| V5.2 (verify) | Uploaded documents are scanned/sanitised before any downstream processing (e.g. metadata stripping) | n/a | same — the document-generator's pikepdf clean/verify pass (DEC-093) is a future control | — | n/a | re-check once launched |

## V6 — Authentication

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V6.1 (verify) | Passwords are hashed with a memory-hard algorithm (Argon2id or equivalent), never reversible | yes | `rag_app.security` — `argon2.PasswordHasher`, verified with `verify_password` | `backend/tests/` security tests | untested | — |
| V6.2 (verify) | Minimum password length ≥ 8 (NIST 800-63B baseline) and a breached-password check | yes | `password_policy.MIN_LENGTH = 12`, NCSC top-100k denylist (SecLists mirror, pinned sha256) | manual → WSTG-ATHN-07 | untested | exceeds the floor (12 > 8) |
| V6.3 (verify) | No account-existence oracle via the authentication response (timing or content) | yes | constant-time dummy argon2 verify on every failing login path; generic register/forgot-password responses | `test_register_timing.py`, forgot-password timing test | untested | — |
| V6.4 (verify) | An account lockout / exponential back-off exists and does not itself become a denial-of-service oracle keyed by account | yes | `rag_app.lockout` keyed by `HMAC(email)` (enumeration-safe); `rag_app.mfa` lockout keyed by `user_id` (already-authenticated caller) | manual → WSTG-ATHN-03 | untested | DEBT-034 self-reported residual: an attacker with a shared Azure egress IP can still flood many DIFFERENT accounts (bounded per-account, not per-IP, until the backend ingress goes fully internal) |
| V6.5 (verify) | Multi-factor authentication is available for privileged (admin) functions and cannot be bypassed | yes | `require_permission_and_mfa`; TOTP (`rag_app.mfa`) + single-use recovery codes | manual → WSTG-ATHN-11, ATHZ-03 | untested | — |
| V6.6 (verify) | MFA codes/tokens cannot be replayed within their validity window | yes | `claim_totp_step` atomically consumes the matched time-step; `claim_recovery_code` single-use | `backend/tests/security/test_mfa.py` | untested | — |
| V6.7 (verify) | Password reset/verification tokens are single-use, time-limited, and bound to a live account | yes | `_consume_password_reset_token` / `_consume_email_verification_token` — X10 atomic, correlated live-account subquery | manual → WSTG-ATHN-09, BUSL-06 | untested | — |
| V6.8 (verify) | A password reset invalidates existing sessions | yes | `reset_password` calls `session_service.revoke_all` | manual → WSTG-ATHN-09 | untested | — |
| V6.9 (verify) | Credentials are never logged or returned in an API response | yes | verification/reset links sent only by email (Mailpit/ACS SMTP), never in the HTTP response or logs (closes F9) | manual code review | untested | — |
| V6.10 (verify) | Re-enrolling a second authentication factor is treated as a trust change that revokes other sessions | yes | `revoke_all_except` on MFA re-enrolment (T15.2.3) | manual → WSTG-ATHN-11 | untested | — |

## V7 — Session Management

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V7.1 (verify) | Session identifiers have at least 128 bits of entropy from a CSPRNG | yes | `secrets.token_urlsafe(32)` = 256 bits | manual → WSTG-SESS-01 | untested | exceeds the floor |
| V7.2 (verify) | Only a hash of the session identifier is stored server-side | yes | `UserSession.id = hash_token(raw)` (SHA-256) | manual → WSTG-SESS-01 | untested | — |
| V7.3 (verify) | Session cookies carry `Secure`, `HttpOnly`, and a restrictive scope (`Path`, no wide `Domain`) | yes | `__Host-` prefix on both cookies; CSRF cookie deliberately not `HttpOnly` (must stay script-readable) | `backend/tests/security/test_cookie_flags.py` + manual → WSTG-SESS-02 | untested | — |
| V7.4 (verify) | Sessions have both an idle and an absolute timeout, enforced server-side | yes | 15 min idle / 12 h absolute (user), 15 min / 8 h (admin) — `rag_app.sessions` | manual → WSTG-SESS-07 | untested | — |
| V7.5 (verify) | A read-only recheck (e.g. a long-lived stream) does not silently extend the idle timeout | yes | `check_still_valid` (admin SSE stream) never touches `last_seen_at`/`idle_expires_at` | manual → WSTG-SESS-07 | untested | — |
| V7.6 (verify) | Logout destroys the session server-side, not just the client-side cookie | yes | `revoke` deletes the DB row; `logout-everywhere` → `revoke_all` | manual → WSTG-SESS-06 | untested | — |
| V7.7 (verify) | Privilege elevation (e.g. MFA step-up) issues a fresh session identifier (no fixation across trust boundaries) | yes | `rotate` on step-up: deletes old id, issues new one, preserves device hint | manual → WSTG-SESS-03 | untested | — |
| V7.8 (verify) | An elevated privilege granted by step-up decays independently of the underlying session's own timeout | yes | `MFA_STEP_UP_TTL_MINUTES = 15`, checked inside `sessions.mfa_verified_at` itself — closes DA-13-C-5's original gap (T15.2.7/DEBT-055b) | manual → WSTG-SESS-07, ATHZ-03 | untested | — |

## V8 — Authorization

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V8.1 (verify) | Access control is deny-by-default; an unmapped permission denies every role, including the most privileged | yes | `rag_app.authz.require_permission` fails closed on an unknown permission | `test_authz.py::test_an_unknown_permission_denies_every_role` | untested | — |
| V8.2 (verify) | Role/permission is never accepted from the client; it is re-derived server-side on every request | yes | `role` only ever written by the offline admin CLI; re-read from the DB in `sessions.authenticate` every request | manual → WSTG-ATHZ-02 | untested | — |
| V8.3 (verify) | Ownership of a user-owned object is checked server-side on every access; a non-owner gets a uniform not-found, not a forbidden | yes | `OwnedRoute`/`declare_owned_route` + the generated `test_ownership_suite.py` (API-1/OWASP-A01: 404 not 403) | `test_ownership_suite.py` + manual → WSTG-ATHZ-04 | untested | — |
| V8.4 (verify) | A privileged destructive action requires a fresh re-authentication step, not just an existing session | yes | `require_permission_and_mfa` on `POST /admin/users/erase`, `POST /admin/erasure/purge-now` | manual → WSTG-ATHZ-03 | untested | — |
| V8.5 (verify) | A safety invariant (e.g. "at least one admin must remain") holds under concurrent requests, not only sequentially | yes | DEC-033: `with_for_update` row-lock on the live-admin set before counting, held through the erasure commit | manual → WSTG-ATHZ-03 | untested | — |
| V8.6 (verify) | Mass-assignment of a privileged field (e.g. `role`) via a writable request body is rejected | yes | schema models never expose `role`/other privileged fields as settable; covered by the generated mass-assignment suite | `test_ownership_mass_assignment.py` | untested | — |

## V9 — Self-contained Tokens

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V9.1 (verify) | Self-contained tokens (e.g. JWT/signed tokens) are signed with a strong algorithm, short-lived, and scoped to one audience/purpose | n/a | no self-contained token is issued on this SHA — the planned MCP token issuer (DEC-092 AS-1: own Ed25519+kid issuer, 5 min, one per tool call, `aud`=MCP server) is Phase 21, not merged | — | n/a | re-check once 21-sso/AS-1 lands; the legacy JWT/Bearer path was removed, not replaced, in 12b (closes F1/F8) |
| V9.2 (verify) | Token audience/scope confusion (a token for one purpose accepted for another) is prevented | n/a | same — not built | — | n/a | tracked in DEC-092 C4 / the 22-r1-surfaces MCP-audience-confusion scenario for when it ships |

## V10 — OAuth and OIDC

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V10.1 (verify) | SSO claims are validated and cannot be tampered with to escalate role/department | n/a | Dex-based SSO test IdP (DEC-092 C5) is Phase 21, not merged on this SHA; local break-glass admin is the only admin path today | — | n/a | re-check once 21-sso lands — the 22-r1-surfaces scenario "SSO claims tampered with Dex" is scoped for that round |
| V10.2 (verify) | A login with no department claim never gets elevated/company-document access | n/a | same — "demo department" placeholder design (DEC-092 C5) not built | — | n/a | re-check once 21-sso/21-B land |

## V11 — Cryptography

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V11.1 (verify) | Cryptographic keys are generated with a CSPRNG and of adequate length | yes | `crypto.generate_user_key` (Fernet, AES-128-CBC + HMAC-SHA256); `secrets.token_urlsafe`/`secrets.choice` everywhere else | manual code review | untested | — |
| V11.2 (verify) | Per-tenant/per-user data keys are wrapped by a separate master key, not stored in the clear | yes | `crypto.wrap_key`/`unwrap_key` — the per-user key is wrapped by `DATA_MASTER_KEY` before storage | manual code review | untested | — |
| V11.3 (verify) | Deleting/destroying a wrapped key renders its ciphertext permanently unrecoverable (crypto-shredding) | yes | `rag_app.erasure` request path deletes the `user_keys` row as step 1 — defence-in-depth erasure that also covers backups | `backend/tests/` erasure tests | untested | — |
| V11.4 (verify) | Password hashing uses a memory-hard KDF with vetted parameters, not a fast general-purpose hash | yes | Argon2 via `argon2-cffi`'s `PasswordHasher` defaults | manual code review | untested | — |
| V11.5 (verify) | Single-use tokens are compared in constant time and never derived from a reversible encoding of their own validity | yes | `hash_token`/`hmac.compare_digest` throughout (CSRF, lockout key, session id) | manual code review | untested | — |
| V11.6 (verify) | Secrets (master key, HMAC secrets) are sourced from configuration/secret storage, never hard-coded or committed | yes | `rag_app.config.get_settings()`; `.env`/Sealed Secrets, never in the repo | `gitleaks`/`trufflehog` (22-osint-ti), `--full`'s own secret scan | untested | — |

## V12 — Secure Communication

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V12.1 (verify) | All traffic carrying credentials/session data is TLS-only | yes | `__Host-` cookie prefix requires `Secure`; TLS-terminating ingress | manual → WSTG-ATHN-01 | untested | — |
| V12.2 (verify) | TLS configuration (protocol/cipher versions, HSTS) meets a current baseline | yes | HSTS header (closes F2); TLS config of the local k3d ingress | `testssl.sh` (k3d, T22's own toolset) | untested | Azure-side TLS is out of scope (DEC-091, Azure frozen); only the local k3d ingress is tested going forward |
| V12.3 (verify) | No mixed content (HTTP resources loaded from an HTTPS page) | yes | Next.js BFF serves all assets from the same origin | zap-baseline | untested | — |
| V12.4 (verify) | Internal service-to-service traffic (backend ↔ Postgres/Ollama) is not needlessly exposed beyond the deployment's own network boundary | yes | Azure internal ingress (T12.6b.5, X12 Azure-only exception); local Docker/k8s network isolation via compose/overlay network scoping | `deploy/azure`/`deploy/k8s` config review | untested | — |

## V13 — Configuration

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V13.1 (verify) | Default/placeholder credentials are never shipped in a deployable configuration | yes | no seeded account in any deployed image; admin creation is offline-CLI only | manual → WSTG-ATHN-02 | untested | — |
| V13.2 (verify) | Debug/diagnostic endpoints (API docs, admin test tooling) are disabled or gated outside development | yes | `/docs`/`/redoc`/`/openapi.json` gated `ENV=dev`; the Phase 22 `/admin` attack test zone (T22.0.9) is itself dormant until launched | manual → WSTG-ATHN-02, V4.3 above | untested | — |
| V13.3 (verify) | Error responses do not leak stack traces, internal paths or library versions to the client | yes | FastAPI exception handlers return generic messages in prod; structured logging stays server-side | manual review, `backend/tests/` | untested | — |
| V13.4 (verify) | Unfinished/unapproved features cannot be enabled by configuration alone without a reviewed security sign-off | yes | X13: launching a dormant feature needs a per-feature sign-off set only by the orchestrator, checked against the code hash | manual → V2.6 above | untested | — |
| V13.5 (verify) | Dependencies/base images are pinned (not `latest`) and their provenance is checked | yes | pinned Docker images by digest across the stack and the 22.0 toolset; Dependabot security updates (X8) | CI image-pin checks, Trivy/Grype + cosign (T22.0.x, not yet run this round) | untested | — |

## V14 — Data Protection

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V14.1 (verify) | Personal data at rest is encrypted, and deletion of the key alone is sufficient to render it unrecoverable | yes | per-user Fernet key wrapped by the master key (V11.2/V11.3) | manual → BUSL/erasure tests | untested | — |
| V14.2 (verify) | A user-initiated erasure request is processed within a bounded, documented time, and is verifiable (tombstone) | yes | `rag_app.erasure` — request (sync, short tx) → purger (async, `PURGE_DEADLINE_HOURS`) → tombstone `done`; X2 cross-cutting check in every promotion that adds personal data | `backend/tests/` erasure tests, X2 promotion check | untested | — |
| V14.3 (verify) | Every table with a user-linked column has a documented purge step or an explicit, reviewed exemption | yes | X3: `information_schema` scan for `user_id`/`*_user_id`/`admin_id`/`*_hmac`, fails unless covered by `PURGE_STEPS` or `X3_EXEMPTIONS` | `backend/tests/` X3 scan test | untested | — |
| V14.4 (verify) | Identifying metadata (IP, device) is minimised/coarsened before storage or display | yes | `device_hint_from_user_agent` (coarse, named-browser/OS only, never raw UA); signed (never raw) client IP (`rag_app.client_ip`) | manual → WSTG-SESS-04 | untested | — |
| V14.5 (verify) | A fixed, documented retention period applies to backups and transient records, enforced by an automated check | yes | X9: 14-day constant (PITR, Blob lifecycle, local copies); age-based retention sweeps for lockouts/invites (`LOCKOUT_RETENTION_DAYS`, `INVITE_RETENTION_DAYS`) | `backend/tests/` retention tests | untested | — |
| V14.6 (verify) | A record that outlives its owning account (e.g. an orphaned token/lockout row) is not retained indefinitely and carries no reversible PII | yes | `login_lockouts` keyed by HMAC only, age-purged (`purge_expired_lockouts`); `signup_invites` age-purged, `created_by` severed (`SET NULL`) on admin erasure | manual code review | untested | — |

## V15 — Secure Coding and Architecture

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V15.1 (verify) | A maintained threat model identifies trust boundaries and is kept in sync with the code | yes | `docs/security/THREAT_MODEL.md`, gate-enforced (`threat-catalogue` step: every entry needs a phase and a resolvable test id) | `threat-catalogue` gate step | untested | — |
| V15.2 (verify) | Database access uses least-privilege roles per workload (app, purger, backup, worker, retention, read-only analyst) | yes | X4: per-role grants in every migration, including `USAGE` on sequences and default privileges | `backend/tests/security/test_db_roles.py` | untested | — |
| V15.3 (verify) | Decisions that depend on a row's current state are atomic (no check-then-act race) | yes | X10, see V2.2 above | pytest concurrency tests | untested | duplicate cross-reference (X10 spans V2/V6/V8/V15) kept deliberately — it is this project's single most-repeated mitigation pattern |
| V15.4 (verify) | Container images run as non-root, with a minimal attack surface, where the workload allows it | yes | hardened compiler-service design for the future document generator (DEC-093: non-root, `cap_drop ALL`, read-only, no egress) — **not built on this SHA**; today's backend/worker images are reviewed per `deploy/**` | manual review of `deploy/**` | untested | compiler-service control n/a until 17-tex-sandbox merges |

## V16 — Security Logging and Error Handling

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V16.1 (verify) | Security-relevant events (login failure, lockout, MFA failure, session revocation, password reset, admin actions) are recorded in an audit trail | yes | `rag_app.audit` (`EVENT_LOGIN_FAILURE`, `EVENT_SESSION_REVOKED`, `EVENT_PASSWORD_RESET`, admin-action log via `record_admin_action`) | `backend/tests/security/test_audit.py` | untested | — |
| V16.2 (verify) | The audit log never records the sensitive value itself (password, token, raw IP, raw email in some paths) | yes | lockout keys are HMACs, not emails; recovery/reset/invite tokens only ever logged as hashes or not at all | manual review | untested | — |
| V16.3 (verify) | Repeated security events from a burst are deduplicated before alerting, so an alert channel cannot itself be flooded | yes | `record_security_event_safe` with a storm-wide `dedup_key` (`account_lockout`, `mfa_lockout`), never per-account | manual → WSTG-BUSL-07 | untested | — |
| V16.4 (verify) | A failure in the logging/alerting path never changes the outcome of the request it is trying to log | yes | `record_security_event_safe` runs in its own SAVEPOINT and never raises — cannot roll back the caller's own already-committed work or turn a 2xx into a 500 | manual code review | untested | — |
| V16.5 (verify) | A detection sensor finds a planted critical event within a bounded time, and an alert reaches the operator within a bounded time | yes | DEC-092 floors: log ≤ 60 s, mail alert ≤ 5 min — not yet measured this round (22.0.6/T22.3.6 territory) | `scripts/attack/detect/*.sql` (22-blue-baseline, not yet run) | untested | measurement happens in later Phase 22 blocks, not this authoring block |

## V17 — WebRTC

| ID | Requirement | Applies | Control | Test | Status | Note |
|---|---|---|---|---|---|---|
| V17.1 (verify) | WebRTC media/data channels are authenticated and do not leak internal network addresses (ICE candidates) | n/a | SecRAG uses no WebRTC anywhere (streaming is SSE, see WSTG-CLNT-10) | — | n/a | technology not used |
