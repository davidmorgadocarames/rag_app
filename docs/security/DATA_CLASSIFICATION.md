# SecRAG — Data classification and per-level protection requirements

> ASVS 5.0 V14.1.1 ("all sensitive data... identified and classified into protection
> levels") and V14.1.2 ("all sensitive data protection levels have a documented set of
> protection requirements"). Closes
> `docs/security/ASVS_L2_MATRIX.md` rows V14.1.1/V14.1.2 (previously `not met`): the
> per-feature controls already existed (encryption, retention, logging, DB roles); this
> document is the single organising table the matrix rows were missing.
>
> **Generated check:** `backend/tests/security/test_data_classification.py` parses the
> table in §2 and cross-checks it against `rag_app.db.models.Base.metadata` (the live
> SQLAlchemy schema) — every table and every column in the running schema must have an
> entry (exact column match, or a `*` wildcard row for the table), and every table/column
> named in this document must actually exist in the schema. A column added without
> updating this table fails the test; a stale row (renamed/dropped column) fails it too.

## 1. Protection levels

Levels describe **protection requirements**, not a GDPR category on their own (a column can
be "not directly identifying" and still need strong protection, e.g. a credential hash) —
consistent with V14.1.1's "protection levels... take into account any applicable data
protection and privacy regulations", not limited to them.

| Level | Meaning | Encryption | Retention | Logging | Access | Backups |
|---|---|---|---|---|---|---|
| **L1 — Operational** | No personal data, no secret. System/process state, counters, document corpus content (not about a person). | None required. | No fixed floor; kept as long as operationally useful (e.g. `usage_daily`, `purger_runs`). | May appear in any log at any detail. | Normal app-role access (`secrag_app`); no extra restriction. | Included in the standard DB backup (`scripts/db/backup.sh`); no special handling. |
| **L2 — Pseudonymous / security metadata** | Opaque identifiers, keyed hashes/HMACs, or security-state markers tied to an account but never the raw personal value itself (e.g. `ip_hmac`, `token_hash`, `role`, `deleted_at`). Compromise reveals account *state*, not PII directly. | Hashed/HMAC, never reversible, where the column is itself a derived value (`rag_app.security.hash_token`, `rag_app.client_ip`/`rag_app.audit.ip_hmac` — HMAC-SHA256, `audit.py:134`). Plain columns (e.g. `role`, `deleted_at`) need no encryption, only write protection (§3). | Security-log tables follow their own named retention (`AUDIT_RETENTION_DAYS = 90`, `backend/src/rag_app/audit.py:165`; `REQUEST_LOG_RETENTION_DAYS = 7`, `backend/src/rag_app/request_log/store.py:92`); other L2 columns live with their owning row. | Never the raw value behind the hash/HMAC; the opaque value itself may be logged/audited (that is its purpose). | Append-only for the app role on `request_log` (`secrag_app`: `INSERT, SELECT` only); append-only plus one narrow write on `audit_events` (`secrag_app`: `INSERT, SELECT` plus `UPDATE (target)` only — the request-path erasure scrub pseudonymises that one column, every other column stays append-only), granted/revoked in `backend/migrations/versions/0010_session_device_hint.py` — the migration that creates `audit_events`, despite the filename — and `.../0021_request_log.py`; write-protected at the API layer for the plain columns — see `docs/security/FIELD_ACCESS.md`. | Standard DB backup; no extra restore handling (nothing here decrypts to PII on its own). |
| **L3 — Personal data** | Directly identifies, or is content belonging to, a natural person: e-mail, chat content, exported-data files, coarse device metadata. | Fernet, per-user data key wrapped by `DATA_MASTER_KEY` (`backend/src/rag_app/crypto.py:16-40`) for every "content" column (`title_encrypted`, `summary_encrypted`, `content_encrypted`, `data_exports.file_encrypted`). `users.email` and `sessions.device_hint` are NOT encrypted at rest today (plaintext columns) — covered by DB-level access control and crypto-shredding of the account's OTHER L3/L4 data on erasure, not by column encryption; this is a deliberate, existing trade-off (searchable unique email, short-lived coarse label), not a gap this document introduces. | Lives with the owning account; removed by the GDPR erasure path (`rag_app.erasure.PURGE_STEPS`/`X3_EXEMPTIONS`), not a fixed calendar retention — see `docs/security/THREAT_MODEL.md` and `rag_app/erasure.py:115-460`. | Never in a plaintext log line (the timing JSON log's own allow-list excludes question/answer text and user id — `backend/src/rag_app/timing.py:1-13`; `rag_app.logsafe` redacts query strings that could carry a token, `backend/src/rag_app/logsafe.py:1-15`). | Readable only by the owning account (decrypted with the user's own data key) or by the admin erasure/export workflow acting on an explicit, audited request; never echoed in an admin API response (`backend/src/rag_app/api/schemas.py:239-244`). | Same DB backup as other tables; backed-up ciphertext becomes unrecoverable the moment `user_keys.wrapped_key` is crypto-shredded (defence in depth against ciphertext lingering in backups — `crypto.py:1-6`). |
| **L4 — Credentials / cryptographic secrets** | Values whose compromise defeats another control outright: password hashes, wrapped per-user keys, TOTP secrets, single-use token hashes. | Argon2 (`password_hash`, `backend/src/rag_app/api/auth.py`), Fernet-wrapped (`user_keys.wrapped_key`, `user_mfa.secret_encrypted`), or one-way SHA-256 (`*_token_hash`, `mfa_recovery_codes.code_hash`, `rag_app.security.hash_token`) — never stored or logged in the clear; the plaintext (TOTP secret, recovery codes, reset link) is shown to the account once and never persisted (`backend/src/rag_app/api/schemas.py:218-231`). | Same as the owning row (credentials have no independent retention clock); single-use tokens are also time-bounded (`expires_at`) regardless of retention. | Never logged, in any form, anywhere in the codebase (grep-enforced by convention; this document adds no test for that — see `docs/security/CRYPTO_INVENTORY.md` for the drift scan). | Narrowest possible: only the verification code path reads/compares these values; never exposed through any API response. | Same DB backup; a stolen backup still cannot authenticate without breaking Argon2/Fernet/HMAC separately. |

## 2. Table / column → level

`*` = every column of that table not given its own row below shares the table's default
level.

| Table | Column | Level | Note |
|---|---|---|---|
| `documents` | `*` | L1 | Corpus metadata; not about a person. |
| `chunks` | `*` | L1 | Corpus content; not about a person. |
| `users` | `*` | L1 | Default for operational flags (`email_verified`, `must_change_password`, `created_at`). |
| `users` | `id` | L2 | Opaque account identifier, FK target everywhere. |
| `users` | `email` | L3 | Direct PII; see L3 row's encryption note. |
| `users` | `password_hash` | L4 | Argon2 credential hash. |
| `users` | `role` | L2 | Privilege attribute — never client-writable (`FIELD_ACCESS.md`). |
| `users` | `deleted_at` | L2 | Erasure tombstone marker (0005). |
| `user_keys` | `user_id` | L2 | FK, opaque. |
| `user_keys` | `wrapped_key` | L4 | Per-user data key, wrapped by the master key. |
| `user_keys` | `created_at` | L1 | |
| `conversations` | `id`, `user_id` | L2 | Opaque identifiers. |
| `conversations` | `title_encrypted`, `summary_encrypted` | L3 | Fernet-encrypted content. |
| `conversations` | `created_at` | L1 | |
| `messages` | `id`, `conversation_id` | L2 | Opaque identifiers. |
| `messages` | `content_encrypted` | L3 | Fernet-encrypted chat content. |
| `messages` | `role`, `prompt_tokens`, `completion_tokens`, `created_at` | L1 | `role` here is "user"/"assistant" (turn marker), not the privilege attribute. |
| `deletion_requests` | `id` | L2 | |
| `deletion_requests` | `user_id` | L2 | Deliberately no FK (tombstone must outlive the account row). |
| `deletion_requests` | `status` | L2 | Erasure progress state. |
| `deletion_requests` | `*` | L1 | Covers `requested_at`/`progress`/`attempts`/`last_error`/`updated_at`/`completed_at` — no personal data (table docstring). |
| `purger_runs` | `*` | L1 | No personal data (table docstring). |
| `usage_daily` | `*` | L1 | Global counters, no personal data. |
| `new_accounts_daily` | `*` | L1 | Global counter, no personal data. |
| `master_key_fingerprint` | `*` | L2 | Identifies WHICH master key the DB expects (`rag_app.keycheck`) — security-relevant metadata, not the key itself. |
| `sessions` | `id` | L2 | SHA-256 hash of the raw session token (table docstring: a stolen row never yields a working session). |
| `sessions` | `user_id` | L2 | |
| `sessions` | `mfa_verified_at` | L2 | MFA session flag — never client-writable. |
| `sessions` | `device_hint` | L3 | Coarse device/browser label derived from `User-Agent`; personal data once tied to an account, even coarse (table docstring: never a raw header, never an IP). |
| `sessions` | `*` | L1 | Covers `created_at`/`last_seen_at`/`idle_expires_at`/`absolute_expires_at`. |
| `user_mfa` | `user_id` | L2 | |
| `user_mfa` | `secret_encrypted` | L4 | Wrapped TOTP secret. |
| `user_mfa` | `enabled` | L2 | MFA flag — never client-writable (`FIELD_ACCESS.md`). |
| `user_mfa` | `last_totp_step` | L2 | Anti-replay security state. |
| `user_mfa` | `created_at`, `confirmed_at` | L1 | |
| `mfa_recovery_codes` | `id`, `user_id` | L2 | |
| `mfa_recovery_codes` | `code_hash` | L4 | Single-use credential hash; plaintext shown once, never stored. |
| `mfa_recovery_codes` | `used_at`, `created_at` | L1 | |
| `login_lockouts` | `email_hmac` | L2 | HMAC of an email (enumeration-safe key), not the raw address. |
| `login_lockouts` | `*` | L1 | Covers `failed_count`/`locked_until`/`updated_at`. |
| `mfa_lockouts` | `user_id` | L2 | |
| `mfa_lockouts` | `*` | L1 | Covers `failed_count`/`locked_until`/`updated_at`. |
| `email_verification_tokens` | `id`, `user_id` | L2 | |
| `email_verification_tokens` | `token_hash` | L4 | Single-use token hash. |
| `email_verification_tokens` | `expires_at`, `used_at`, `created_at` | L1 | |
| `data_exports` | `id`, `user_id` | L2 | |
| `data_exports` | `download_token_hash`, `download_token_encrypted` | L4 | Same raw token, hashed and (owner-key) encrypted forms. |
| `data_exports` | `file_encrypted` | L3 | The exported personal-data ZIP, Fernet-encrypted with the owner's key. |
| `data_exports` | `*` | L1 | Covers `status`/`requested_at`/`completed_at`/`expires_at`/`downloaded_at`/`error`/`updated_at`. |
| `request_log` | `id`, `created_at`, `kind`, `result`, `latency_ms`, `tokens`, `suspicion_reason` | L1 | By construction, never carries request content (table docstring: the writer function has no such parameter). |
| `request_log` | `user_id` | L2 | Deliberately no FK (table docstring). |
| `request_log` | `ip_hmac` | L2 | HMAC of an IP, never the raw address. |
| `switches` | `admin_user_id` | L2 | Opaque FK to the acting admin. |
| `switches` | `*` | L1 | Ops/feature-flag state, not personal data (table docstring: "not a security control"). |
| `stream_tasks` | `id`, `conversation_id` | L2 | |
| `stream_tasks` | `*` | L1 | Durable-task operational state (the streaming feature, shipped dormant). |
| `stream_events` | `id`, `task_id` | L2 | |
| `stream_events` | `data` | L3 | **Known gap, see §3** — carries the streamed answer text (`rag_app.streaming.runner`), same sensitivity as `messages.content_encrypted`, but stored as plain JSONB, not Fernet-encrypted. |
| `stream_events` | `*` | L1 | Covers `seq`/`v`/`event_type`/`created_at`. |
| `security_alerts` | `*` | L1 | No personal data (table docstring). |
| `security_alert_daily` | `*` | L1 | |
| `signup_invites` | `id` | L2 | |
| `signup_invites` | `created_by` | L2 | Opaque FK to the creating admin. |
| `signup_invites` | `token_hash` | L4 | Single-use invite token hash. |
| `signup_invites` | `expires_at`, `redeemed_at`, `revoked_at`, `created_at` | L1 | |
| `audit_events` | `id` | L2 | |
| `audit_events` | `user_id` | L2 | Deliberately no FK (table docstring: must outlive the account). |
| `audit_events` | `ip_hmac` | L2 | HMAC, never a raw address. |
| `audit_events` | `event_type`, `target`, `result`, `created_at` | L1 | `target` is always an opaque identifier, never raw PII (table docstring). |
| `daily_token_budget` | `user_id` | L2 | |
| `daily_token_budget` | `day`, `tokens_used` | L1 | |
| `admin_actions` | `id`, `admin_user_id` | L2 | `admin_user_id` is an opaque FK, `ON DELETE SET NULL`. |
| `admin_actions` | `action`, `target`, `result`, `created_at` | L1 | `target` is always opaque (table docstring). |
| `defence_runs` | `*` | L1 | No personal data; disposable test accounts only (table docstring). |
| `password_reset_tokens` | `id`, `user_id` | L2 | |
| `password_reset_tokens` | `token_hash` | L4 | Single-use token hash. |
| `password_reset_tokens` | `expires_at`, `used_at`, `created_at` | L1 | |
| `departments` | `*` | L1 | Admin-addable lookup/config table of org units (e.g. `hr`, `engineering`); no personal data (`rag_app.db.models.Department`'s own docstring, `backend/migrations/versions/0024_departments.py`). |
| `user_departments` | `user_id`, `department_id` | L2 | `user_id` is the opaque FK to the account (same pattern as `sessions.user_id`); `department_id` is authorization/access-scope metadata tied to the account, same reasoning as `users.role` — never client-writable except through the admin-gated department-assignment routes (`docs/security/FIELD_ACCESS.md`). `secrag_purger` holds `SELECT, DELETE, UPDATE (user_id)` on this table for its own leaf-first purge step (`backend/migrations/versions/0024_departments.py`). |
| `user_departments` | `*` | L1 | Covers `created_at`. |
| `department_grants_pending` | `id`, `user_id`, `department_id`, `requested_by_admin_id` | L2 | A pending four-eyes approval request: `user_id`/`requested_by_admin_id` are opaque FKs to accounts (same pattern as `admin_actions.admin_user_id`); `department_id` carries the same access-scope sensitivity as above. `user_id` gets the same `secrag_purger` purge step as `user_departments`; `requested_by_admin_id` is deliberately left to its own `ON DELETE CASCADE` alone, no batched purge step (`backend/migrations/versions/0024_departments.py`'s own docstring). |
| `department_grants_pending` | `*` | L1 | Covers `requested_at`. |
| `sso_group_department_map` | `*` | L1 | Optional SSO (dormant), admin-addable lookup/config table mapping one IdP group-claim VALUE to a department (`rag_app.db.models.SsoGroupDepartmentMap`'s own docstring, `backend/migrations/versions/0029_sso_group_map.py`) — same reasoning as `departments`: no personal data, not tied to any one account. |
| `sso_identities` | `user_id` | L2 | Opaque FK to the account (same pattern as `sessions.user_id`). |
| `sso_identities` | `issuer` | L2 | Which IdP asserted this identity — a fixed, deployment-wide value (the configured `SSO_OIDC_ISSUER_URL`), not personal on its own; security-relevant metadata, same reasoning as `master_key_fingerprint`. |
| `sso_identities` | `subject` | L3 | The IdP's own `sub` claim for this identity (RFC 7519) — some identity providers assert an email- or username-shaped value here, so treated as personal data like `users.email`; not Fernet-encrypted today for the same plaintext/searchable-unique-lookup trade-off already documented for `users.email`/`sessions.device_hint` in §1's L3 row (the `(issuer, subject)` pair must be exact-matched on every login). |
| `sso_identities` | `department_id` | L2 | The one department SSO itself most recently granted this account, re-resolved from the IdP's group claim on every login — same access-scope reasoning as `user_departments.department_id`; never client-writable (`docs/security/FIELD_ACCESS.md`). |
| `sso_identities` | `*` | L1 | Covers `id`/`created_at`. |

## 3. Known gap: `stream_events.data`

`rag_app.streaming.runner.run_stream_chat_task` writes the streamed answer's text deltas
into `stream_events.data` (a plain JSONB column — `backend/src/rag_app/db/models.py:606`)
via `EventStore.append_event` (`backend/src/rag_app/streaming/events.py:101-202`), unlike
`messages.content_encrypted`, which Fernet-encrypts the same kind of content. This table
belongs to the streaming feature, shipped **dormant** — no route mounts it today, see the
table's own docstring — so no live route currently writes or exposes it. Classified here
as **L3** (it is chat content) with the gap named explicitly rather than silently accepted,
following the project's fix-the-gap-not-document policy — the actual fix (encrypt `data`
the same way `messages.content_encrypted` does, or purge-on-read) is new runtime code
outside this document's scope (docs + tests only, no runtime change) and is
tracked as a known follow-up before the streaming feature is ever un-dormant.

## 4. Cross-references

- `docs/security/FIELD_ACCESS.md` — which of the L2 "security attribute" columns above
  (`role`, `deleted_at`, `mfa_verified_at`, `user_mfa.enabled`) may never be set by a client
  request body (V8.1.2).
- `docs/security/LOGGING_INVENTORY.md` — where each level's data may legitimately appear in
  a log, and that layer's own retention (V16.1.1).
- `docs/security/THREAT_MODEL.md` — the STRIDE/OWASP catalogue these same tables feed into;
  this document does not replace it, only organises the protection-level view V14.1.1/
  V14.1.2 ask for.
- `docs/security/CRYPTO_INVENTORY.md` (not yet written) — the
  primitives named in §1's Encryption column (Fernet, Argon2, HMAC-SHA256, SHA-256) in
  full, with key-management lifecycle (V11.1.1/V11.1.2).
