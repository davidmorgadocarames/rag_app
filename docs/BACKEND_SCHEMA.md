# Backend Schema — SecRAG

How user and corpus data is stored and organised, including the authentication flow and every table
with its columns and relationships. Target store: **PostgreSQL 16 + pgvector**.

Sections 1–3 are the **target design** from the planning phase (some tables — password
resets, login attempts, query logs — arrive in later phases; `sessions` arrived in 0006,
`user_mfa`/`mfa_recovery_codes` arrived in 0007 "part 1", each with a narrower column set
than the target design below — see section 5). What the migrations create **today** (head
`0009_conversation_summary`), including the database roles and their grants, is in
[section 5](#5-as-implemented-migrations-0001-0009).

## 1. Authentication flow

```
Sign up ─▶ create users row (email_verified=false)
        ─▶ create email_verification_tokens row
        ─▶ send email
Verify  ─▶ validate token (unexpired, unused) ─▶ users.email_verified=true ─▶ consume token
Login   ─▶ rate-limit check (login_attempts) ─▶ verify argon2 hash ─▶ require email_verified
        ─▶ issue session (sessions/refresh_tokens) + short-lived JWT
Logout  ─▶ revoke session
Reset   ─▶ password_reset_tokens (same lifecycle as verification tokens)
```

- Passwords stored as **argon2** hashes only (never plaintext).
- Per-user **encryption key** (`user_keys`) enables crypto-shredding: deleting the key makes the user's
  encrypted data unrecoverable.

## 2. Entity relationships

```
users 1───∞ email_verification_tokens
users 1───∞ password_reset_tokens
users 1───∞ sessions
users 1───∞ login_attempts        (also keyed by IP)
users 1───1 user_keys
users 1───∞ conversations 1───∞ messages ∞───∞ citations ∞───1 chunks
documents 1───∞ chunks
users 1───∞ query_logs
```

## 3. Tables

### users
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| email | citext, unique | |
| password_hash | text | argon2 |
| email_verified | boolean | default false |
| status | text | `active` / `disabled` |
| risk_score | int | signup risk (Sybil defense) |
| created_at | timestamptz | |
| updated_at | timestamptz | |

### user_keys  (crypto-shred)
| Column | Type | Notes |
|--------|------|-------|
| user_id | uuid (PK, FK→users) | |
| data_key_encrypted | bytea | per-user key, wrapped by a master key |
| created_at | timestamptz | |
> Deleting this row (and the wrapped key) renders the user's encrypted data unrecoverable.

### email_verification_tokens / password_reset_tokens
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| user_id | uuid (FK→users) | |
| token_hash | text | store hash, not the raw token |
| expires_at | timestamptz | |
| used_at | timestamptz, null | consumed once |
| created_at | timestamptz | |

### sessions
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| user_id | uuid (FK→users) | |
| refresh_token_hash | text | |
| user_agent | text | |
| ip | inet | |
| expires_at | timestamptz | |
| revoked_at | timestamptz, null | |
| created_at | timestamptz | |

### login_attempts  (rate limiting / abuse)
| Column | Type | Notes |
|--------|------|-------|
| id | bigserial (PK) | |
| email | citext, null | may be unknown |
| ip | inet | |
| success | boolean | |
| created_at | timestamptz | index on (ip, created_at) |

### documents  (corpus)
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| source | text | filename / URL |
| title | text | |
| version | text | e.g. `2021`, `2025`, `current` |
| effective_date | date | for freshness/version logic |
| valid_until | date, null | supersession |
| authority | text | source authority ranking |
| content_hash | text | dedupe / change detection |
| created_at | timestamptz | |

### chunks
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| document_id | uuid (FK→documents) | |
| heading | text | semantic boundary |
| ordinal | int | position within doc |
| text | text | chunk content |
| embedding | vector(1024) | pgvector; `bge-m3` dim |
| tsv | tsvector | for BM25/keyword (hybrid) |
| version | text | denormalised from document |
| effective_date | date | denormalised |
| hidden_text | boolean, default false | set at ingestion time by the hidden-text detector (invisible/zero-width/bidi text, raw-HTML hiding, PDF contrast/size/CropBox/OCG traps); a soft signal, never a refusal — the chunk is always treated as untrusted regardless of this flag |
| hidden_text_reasons | text, null | comma-joined opaque reason codes for the flag above; never a copy of the flagged text |
> Indexes: HNSW/IVFFlat on `embedding`; GIN on `tsv`.

### conversations
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| user_id | uuid (FK→users) | |
| title_encrypted | bytea, null | optional user-set title, encrypted with the per-user key; when null the title is derived on the fly from the first message |
| summary_encrypted | bytea, null (0009, T14.2.4) | bounded, structured conversation memory (`rag_app.assistant.memory.ConversationSummary` — topics/entities/open_questions from the LLM, plus active_topics/recent_topics/scope/last_intent written by code on every turn), encrypted the same way as `title_encrypted`; updated after every answered `/chat/stream` turn, read (with the last clean turn) into the router before the next one — see [TRD §6.3](TRD.md#63-conversation-memory-read--write-t1425t1426-block-14-c1) |
| created_at | timestamptz | |

### messages
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| conversation_id | uuid (FK→conversations) | |
| role | text | `user` / `assistant` |
| content_encrypted | bytea | Fernet-encrypted **JSON** (per-user key). User: `{text}`. Assistant: `{text, citations, abstained, grounded}` — citations are embedded so they survive a reload without a separate table |
| prompt_tokens | int, null | assistant only; backs the "conversation total" UI |
| completion_tokens | int, null | assistant only |
| created_at | timestamptz | |
> Citations (marker, chunk_uid, heading, version, effective_date) are stored **inside** the encrypted
> assistant JSON rather than a separate `citations` table, so they are covered by crypto-shred for free.

### query_logs  (observability / eval)
| Column | Type | Notes |
|--------|------|-------|
| id | uuid (PK) | |
| user_id | uuid (FK→users, null) | |
| route | text | router decision |
| original_query | text | |
| rewritten_query | text, null | |
| retrieved_chunk_ids | uuid[] | with scores |
| grader_decision | text | |
| groundedness | float | |
| latency_ms | int | |
| token_cost | int | for cost-aware limits |
| llm_provider | text, null | *optional (Phase 10)*: which model tier served this answer — e.g. `ollama` / `azure_openai`; denormalised so cost/quality can be compared per provider |
| created_at | timestamptz | |
> Contains user content → **must be included in crypto-shred / erasure**.
> The `llm_provider` value is non-PII, so it needs no special erasure handling.

## 4. Erasure coverage (GDPR)

**As implemented (11a, asynchronous erasure — ADR phase 11 decision 6; 12a/T12.1.3 adds
sessions; 12b-A/T12.3.4 adds the MFA tables).** `DELETE /account` runs one short transaction:
delete `user_keys` (crypto-shred), delete every row of the user's `sessions` (revoke-all — a
live cookie stops authenticating at once; the legacy Bearer path this used to also cover
was removed entirely in 12b, T12.5.3), set `users.email` and
`users.password_hash` to NULL, set `users.deleted_at`, and upsert `deletion_requests`
(`status = pending`). The purger (`rag_app.purger`, role `secrag_purger`) follows the
purge-step registry `rag_app.erasure.PURGE_STEPS`, leaf-first — `messages` →
`conversations` → `email_verification_tokens` → `password_reset_tokens` → `sessions` →
`mfa_recovery_codes` → `user_mfa` → `users` — in batches with `FOR UPDATE SKIP LOCKED`,
recording `progress`/`attempts`/`last_error` on the tombstone and one row per run in
`purger_runs`. The `sessions` step is a backstop (the request path already deletes them all
immediately): it still needs its own step for the X3 scan and for any session that could
somehow be created after the short transaction. **Schema-scan rule (X3):** every column named
`user_id`, `*_user_id`, `admin_id` or `*_hmac` needs a purge step or a documented exemption
(today: `deletion_requests.user_id` — the opaque tombstone kept for replay; `user_keys.user_id`
— deleted in the request transaction); a test fails otherwise. Tables added later (lockout,
audit, …) add their step with their migration.

Migration 0005 columns used here: `users.deleted_at`, nullable `users.email`/`password_hash`,
`deletion_requests.status` (`pending`/`running`/`done`/`failed`), `progress` (jsonb, rows
deleted per step), `attempts`, `last_error` (error class only), `updated_at`,
`completed_at`; `purger_runs` (`started_at`, `finished_at`, `requests_processed`, `errors`,
`last_error`). Tombstones stay in the database — a minimal record that an erased account
existed (random id, dates, status, counts; no email, no content), disclosed in the privacy
text; deleting `done` tombstones older than ~60 days is planned with the `retention` role.
The exports leave out those `done` for more than 15 days.

**Target list (planning):**

Deleting a user removes/renders-unrecoverable, at minimum:
`users`, `user_keys`, `*_tokens`, `sessions`, `login_attempts` (for that user), `conversations`,
`messages`, `citations`, `query_logs` — **plus** any per-user cache entries and external trace records.
Corpus tables (`documents`, `chunks`) are shared and not user-owned.

## 5. As implemented (migrations 0001-0009)

Source of truth: `backend/src/rag_app/db/models.py` and `backend/migrations/versions/`. Head:
**`0009_conversation_summary`** (block 14-C1, T14.2.4 — expand-only, see the
[Definition of Done](DEFINITION_OF_DONE.md#phase-specific-norms), expand/contract).

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `users` | `id` uuid PK · `email` varchar unique, **null since 0005** · `password_hash` varchar, **null since 0005** · `email_verified` bool · `created_at` · **`deleted_at`** timestamptz null (0005) · **`role`** varchar, `CHECK (role IN ('user','admin'))`, default `'user'` (0006) | an erased account has `email`/`password_hash` NULL and `deleted_at` set until the purger removes the row; login and token checks ignore it. No API path sets `role` in 12a — the admin bootstrap CLI (T12.3.3, 12b) is the only writer |
| `sessions` (0006) | `id` varchar PK (SHA-256 hex of the random cookie value — only the hash is stored) · `user_id` uuid → `users` (cascade) · `created_at` · `last_seen_at` (throttled, ≥ 60 s between writes) · `idle_expires_at` · `absolute_expires_at` (P12-D3: 30 min / 12 h, admin 15 min / 8 h) · `mfa_verified_at` timestamptz null (set by the T12.3.5 step-up flow, which also rotates the session id) | server-side sessions (`rag_app.sessions`); the erasure request path deletes every row of the user at once (revoke-all), and the purger has its own leaf-first step as a backstop (X3) |
| `user_mfa` (0007 "part 1") | `user_id` uuid PK → `users` (cascade) · `secret_encrypted` bytea (the TOTP secret, wrapped with `DATA_MASTER_KEY` like a user's data key) · `enabled` bool default `false` · `created_at` · `confirmed_at` timestamptz null | one row per user, like `user_keys`; `enabled` only flips once `/account/mfa/confirm` verifies a real code (T12.3.4/T12.3.5) |
| `mfa_recovery_codes` (0007 "part 1") | `id` uuid PK · `user_id` uuid → `users` (cascade), indexed · `code_hash` varchar unique (SHA-256) · `used_at` timestamptz null · `created_at` | single-use; claimed atomically (`UPDATE ... WHERE used_at IS NULL`, X10) so two concurrent attempts with the same code can never both succeed |
| `login_lockouts` (0007 "part 2", T12.4.2) | `email_hmac` varchar PK (`HMAC(LOCKOUT_HMAC_SECRET, email)` — **not** a `user_id` FK) · `failed_count` int default `0` · `locked_until` timestamptz null · `updated_at` | keyed by email, not the account, so an attempt against an address that is not even registered is throttled the same as a real one; the counter/back-off is one atomic `INSERT ... ON CONFLICT DO UPDATE` (X10, REC-05); deleted in the erasure request path while the email is still known (no `PURGE_STEPS` entry — X3 exemption), plus an age-based retention sweep (30 days, not currently locked) in the purger |
| `user_keys` | `user_id` uuid PK → `users` (cascade) · `wrapped_key` bytea · `created_at` | the per-user Fernet key wrapped by `DATA_MASTER_KEY`; deleted in the erasure request (crypto-shred) |
| `conversations` | `id` · `user_id` → `users` (cascade) · `title_encrypted` bytea null · **`summary_encrypted`** bytea null (0009, T14.2.4) · `created_at` | `summary_encrypted`: bounded structured memory (topics/entities/open_questions from the LLM, plus active_topics/recent_topics/scope/last_intent written by code), encrypted like `title_encrypted`; no new `PURGE_STEPS` entry or grant (rides on the existing "conversations" step/0005 grants) |
| `messages` | `id` · `conversation_id` → `conversations` (cascade) · `role` · `content_encrypted` bytea · `prompt_tokens`, `completion_tokens` int null · `created_at` | citations inside the encrypted JSON; failed/interrupted turns are stored as assistant error markers |
| `email_verification_tokens` | `id` · `user_id` → `users` (cascade) · `token_hash` unique · `expires_at` · `used_at` null · `created_at` | only the hash is stored; consumed atomically (`UPDATE ... WHERE used_at IS NULL AND expires_at > now()`, X10, REC-06) |
| `password_reset_tokens` (0007 "part 3", T12.4.6) | `id` uuid PK · `user_id` → `users` (cascade), indexed · `token_hash` varchar unique · `expires_at` (30 min) · `used_at` timestamptz null · `created_at` | only the hash is stored; consumed atomically, same shape as `email_verification_tokens` (X10, REC-06); success (`POST /auth/reset`) revokes every session of the account and clears any login lockout |
| `deletion_requests` (tombstones) | `id` · `user_id` uuid **unique, no FK** · `requested_at` · **0005:** `status` (`pending`/`running`/`done`/`failed`, default `pending`; rows from before 0005 = `done`) · `progress` jsonb (rows deleted per purge step) · `attempts` int · `last_error` text null (error class only) · `updated_at` · `completed_at` null | partial index `ix_deletion_requests_open` on `requested_at` where the status is open; no personal data; exported to Blob `tombstones/` (local `.tombstones/`) for restores |
| `purger_runs` (0005) | `id` uuid PK (`gen_random_uuid()`) · `started_at` · `finished_at` null · `requests_processed` · `errors` · `last_error` null | one row per purger run; no personal data |
| `usage_daily` (0005) | `day` date PK · `answers` int ≥ 0 · `tokens` bigint ≥ 0 | global daily answer cap (R6-1); no user id |
| `master_key_fingerprint` (0005) | `id` smallint PK, `CHECK (id = 1)` · `fingerprint` · `algorithm` · `created_at` | HMAC-SHA256 of `DATA_MASTER_KEY`; the API refuses to start on a mismatch, and writes the first row only when every stored user key unwraps (R5-5) |
| `documents` | `id` · `slug` unique · `source`, `title` null · `version` · `effective_date` null · `category_rank` null · `created_at` | corpus, shared |
| `chunks` | `id` · `document_id` → `documents` (cascade) · `chunk_uid` unique · `heading` · `ordinal` · `text` · `embedding` vector(1024) · `version` · `effective_date` null | corpus, shared |
| `admin_actions` (0008, T13.1.6) | `id` uuid PK · `admin_user_id` uuid → `users` (**`ON DELETE SET NULL`**, indexed) · `action` varchar · `target` varchar null (an OPAQUE id only — an erasure request id, never an email or any other raw client-submitted value, T13.1.7) · `result` varchar · `created_at`, indexed | audit trail for every mutating `/admin/*` call, written in the SAME request; survives the acting admin's own later erasure — `rag_app.erasure.PURGE_STEPS` nulls `admin_user_id` leaf-first (pseudonymisation), the row itself is kept; no `PURGE_STEPS` deletion entry |
| `defence_runs` (0008, T13.3.4) | `id` uuid PK · `probe_id` varchar, indexed (a [`THREAT_MODEL.md`](security/THREAT_MODEL.md) catalogue id) · `git_sha` varchar · `expected_outcome`, `observed_outcome` varchar · `passed` bool · `evidence` text null (operator-written, PII-free by construction — the lab only ever targets its own dedicated, disposable test accounts) · `run_at` | one row per defence-lab probe result (13-D, local only — DEC-028); history per phase; no personal data, no `PURGE_STEPS` entry |

**Roles and grants.** The application and the migrations run as the database **owner**
(a restricted app role is planned for a later phase). `db/roles.sql` (idempotent, run as
the owner before every migrate) creates two `NOLOGIN` roles; LOGIN and passwords are set
outside Alembic by `scripts/db/apply_roles.sh` (it sends only a client-side SCRAM verifier):

| Role | Grants | Used by |
|---|---|---|
| `secrag_backup` | `CONNECT`, `USAGE` on `public`; `SELECT` on every table and sequence, and **default privileges** so every future table is readable too (0005/0006/0007/0008 also grant their new tables explicitly) | `scripts/db/backup.sh` (`pg_dump` → `age`), the backup Job |
| `secrag_purger` | `CONNECT`, `USAGE`; `messages`, `conversations`, `email_verification_tokens`, `sessions` (0006), **`user_mfa`, `mfa_recovery_codes`, `login_lockouts`, `password_reset_tokens`** (0007): `SELECT, DELETE, UPDATE (id/user_id/email_hmac)` (row locks with `FOR UPDATE SKIP LOCKED`, never a content change) · `users`: `SELECT, UPDATE, DELETE` · `deletion_requests`: `SELECT, UPDATE` · `user_keys`: `SELECT` · `purger_runs`: `SELECT, INSERT, UPDATE` · **`admin_actions`** (0008): `SELECT, UPDATE (admin_user_id)` (the pseudonymisation write and the same row-lock purpose, never `DELETE` — this step never removes an `admin_actions` row) | `rag_app.purger` (purge Job, compose `purger`) |

0005/0006/0007/0008 check that both roles exist (a missing role fails the upgrade with a
clear message). 0005's downgrade revokes the purger's grants and **refuses** while any user
has `email`/`password_hash` NULL or `deleted_at` set; 0006's downgrade **refuses** while any
user has a non-default `role`; 0007's downgrade **refuses** while any MFA enrolment,
recovery code, login-lockout or password-reset-token row exists (leaf-first: reset tokens,
"part 3", then lockout rows, "part 2", then MFA, "part 1"); 0008's downgrade **refuses**
while any `admin_actions` or `defence_runs` row exists (losing the admin audit trail or the
defence-lab history silently would be a real regression, not an inconvenience); 0009's
downgrade **refuses** while any conversation holds a non-null `summary_encrypted` (same
"no rollback path once such data exists" rule). None of
them is a rollback path once that data exists (roll images back
instead — [ADR phase 11, Rollback](adr/adr_phase11_stability.md#rollback); 0006/0007/0008/
0009 stay in place after a rollback).

## 6. Migrations 0012-0013 (Phase 15.9, DEC-072 = E1 + D1)

**Pre-existing gap, not fixed here (scoped to this row's own "(0012/0013)" instruction):**
migrations 0010 (`audit_events`, `sessions.device_hint`, the daily token-budget table) and
0011 (`user_mfa.last_totp_step`, TOTP anti-replay) were never added to this file by the
blocks that shipped them (15-C/15-B2) — `backend/src/rag_app/db/models.py` and
`backend/migrations/versions/` are the source of truth for those two until a follow-up
closes that gap. This section documents only the two migrations T15.9.6 names.

| Table / column | Columns (type; nullable = null) | Notes |
|---|---|---|
| `users.must_change_password` (0012) | bool, `NOT NULL DEFAULT false` | Forces a password change before any other authenticated route: `rag_app.api.auth.get_current_user` refuses (403) every route outside `FORCED_CHANGE_ALLOWED_ROUTES` (`/auth/logout`, `/auth/change-password`, `/account/mfa/enroll`, `/account/mfa/confirm`) while this is set. Set `true` by `POST /admin/users` (admin-created accounts, E1); cleared by `POST /auth/reset` or `POST /auth/change-password`'s own successful consume (the same statement that first makes the account usable, 15-G1's self-reported boundary — see the ADR). No `PURGE_STEPS` entry needed (rides on the existing `users` row); no new grant either — a new column on an already-granted table needs none (same precedent as 0009's `summary_encrypted`). |
| `new_accounts_daily` (0012) | `day` date PK · `created_count` int `NOT NULL DEFAULT 0` | The global daily new-account cap counter (`rag_app.signup_cap`), the SAME shape as `usage_daily` (0005) — no personal data, no FK, one row per UTC day. No explicit grant (covered by `db/roles.sql`'s existing `ALTER DEFAULT PRIVILEGES`, same precedent as `usage_daily`); no `PURGE_STEPS` entry (same reasoning as `usage_daily`). |
| `signup_invites` (0013) | `id` uuid PK (`gen_random_uuid()`) · `token_hash` varchar unique (SHA-256 — only the hash is stored, same discipline as `password_reset_tokens`/`email_verification_tokens`) · `created_by` uuid → `users` (**`ON DELETE SET NULL`**, indexed) · `expires_at` timestamptz (default 72 h, max 7 days) · `redeemed_at` timestamptz null · `revoked_at` timestamptz null · `created_at` timestamptz default `now()` | One-time, expiring invite links for demo mode (D1). Redeemed atomically (`UPDATE … WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now() RETURNING`, X10) by `POST /auth/register`'s own `invite` field; `created_by` is nulled leaf-first by `rag_app.erasure.PURGE_STEPS` when the creating admin is later erased (X3 — caught by the FK-target scan, not the name-based one, since the column is neither `user_id`/`admin_id`/`*_hmac`); an age-based retention sweep for long-closed (redeemed/revoked/expired beyond `INVITE_RETENTION_DAYS`) rows rides the EXISTING `secrag_purger` loop (`rag_app.purger.Purger._run_locked`, alongside the pre-existing `purge_expired_lockouts` call), no new Job. `GET /admin/invites` never returns `token_hash`; `status` (`pending`/`redeemed`/`revoked`/`expired`) is derived server-side from the three timestamps, never stored. |

**Grants (0013, extending the table in §5 above).** `secrag_app`'s default-privilege
`DELETE` on `signup_invites` is explicitly **revoked** (narrowed — the app itself only
creates/reads/updates an invite row via `POST`/`GET /admin/invites*`, it never deletes one,
same narrowing shape 0010 already applied to `secrag_app` on `audit_events`/
`master_key_fingerprint`). `secrag_purger` gets `SELECT, DELETE, UPDATE (created_by)` on
`signup_invites` — two distinct jobs on the SAME role/connection: the X3 purge step (nulls
`created_by` when the creating admin is erased) and the age-based retention sweep (deletes
a whole closed row once past `INVITE_RETENTION_DAYS`). `secrag_backup` needs nothing new
(already covered by its own `ALTER DEFAULT PRIVILEGES`). 0013 checks that `secrag_purger`
exists first (same existence-check precedent as 0005 onward); 0012 makes no new grant at
all (see the table above).

**Downgrade.** 0012's `must_change_password` column **refuses** to downgrade while any user
still has it set `true` — losing the column silently would let that account skip its forced
change entirely, a real security regression, same "no rollback path once such data exists"
rule as 0007/0008/0009/0011 (§5); `new_accounts_daily` has no such refusal (a pure,
re-derivable daily counter, same as `usage_daily`). 0013's `signup_invites` downgrade is
**always safe** (unconditional `DROP TABLE`) — unlike `must_change_password`, an invite link
carries nothing that must outlive the table. Roll back images instead where a refusal
applies (ADR phase 11, Rollback).

## 7. Migration 0014 (Phase 15.11, T15.11.2, block 15-H-alerts)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `security_alerts` (0014) | `dedup_key` varchar PK (caller-chosen, non-personal — e.g. just the `kind`, never an email/account) · `kind` varchar · `detail` varchar null (short, non-personal summary) · `first_seen_at` / `last_seen_at` timestamptz default `now()` · `occurrence_count` bigint default `1` · `pending_count` int default `1` · `sent_at` timestamptz null | Dedup state for one alert kind. `rag_app.alerts.record_security_event` (any security code path) does ONE atomic `INSERT ... ON CONFLICT DO UPDATE` per occurrence (X10) — a storm of the same `dedup_key` only grows the counters, never a second row. `rag_app.alerts.process_pending_alerts` (wired into the EXISTING `secrag_purger` loop, `Purger._run_locked`, no new Job) sends one e-mail per dedup_key with `pending_count > 0` whose `sent_at` is NULL or older than `ALERT_DEDUP_WINDOW_SECONDS`, then clears `pending_count` and sets `sent_at`. No `PURGE_STEPS` entry (no FK to `users`, nothing matches the X3 name-based scan) — an age-based retention sweep (`purge_old_alerts`, 30 days, only rows with `pending_count = 0`) rides the same purger loop instead. |
| `security_alert_daily` (0014) | `day` date PK · `sent` int default `0` | Global daily cap counter for alert e-mails SENT (not occurrences recorded), same shape as `usage_daily`/`new_accounts_daily`: `INSERT ... ON CONFLICT (day) DO UPDATE SET sent = sent + 1 WHERE sent < :cap RETURNING sent` (X10) — once the day's cap (`ALERT_DAILY_CAP`, default 20) is reserved out, the run stops; the remaining pending alerts are retried on the next run. No FK, no personal data, no `PURGE_STEPS` entry needed. |

**Grants (0014, extending the table in §5 above).** `secrag_app`'s default-privilege
`DELETE` on `security_alerts` is explicitly **revoked** (same narrowing shape as 0013's
`signup_invites`) — the app only ever records an occurrence, it never deletes a row.
`secrag_purger` gets `SELECT, UPDATE, DELETE` on `security_alerts` (find/mark pending rows,
retention sweep) and `INSERT, UPDATE` on `security_alert_daily` (the atomic cap reserve) —
`secrag_app` gets no grant at all on `security_alert_daily` (it never touches that table;
only the purger, which actually sends the e-mails, does). `secrag_backup` needs nothing new
(covered by its own `ALTER DEFAULT PRIVILEGES`). 0014 checks that `secrag_purger` exists
first (same existence-check precedent as 0005 onward).

**Downgrade.** Always safe (unconditional `DROP TABLE`, both tables) — a security-alert
dedup row or a daily-cap counter is operational noise, not an audit record that must outlive
the migration (same reasoning as `signup_invites`'s own downgrade).

**Settings split (DEBT-077).** This block also introduced the `rag_app.settings` package
(`settings/alerts.py`'s `AlertsSettings` mixed into `rag_app.config.Settings`) — see that
package's own docstring for the migration path a later block's own settings follow. Not a
schema change; noted here only because it shares this block's commit.

## 8. Migration 0015 (Phase 15.13, T15.13.1, block 15-stream-be) — Streaming v2, dormant (X13)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `stream_tasks` (0015) | `id` uuid PK · `conversation_id` uuid NOT NULL → `conversations.id` ON DELETE CASCADE · `kind` varchar default `'chat'` · `status` varchar default `'running'` (`running`/`done`/`stopped`/`error`) · `cancel_requested` boolean default `false` · `lease_owner` varchar null · `lease_expires_at` timestamptz null · `next_seq` integer default `1` · `v` smallint default `1` · `created_at`/`updated_at` timestamptz default `now()` | One durable task per chat turn run through `rag_app.streaming` (EventStore interface + this Postgres implementation; Valkey comes in 16b-valkey-events against the SAME contract, X12). `cancel_requested` is the Stop flag (its own `POST /stream/v2/{task_id}/stop`), read by the worker BETWEEN pipeline events. `lease_owner`/`lease_expires_at` make the task resumable/idempotent: a crashed worker's lease expires and another may claim it. `next_seq` is the per-task monotonic SSE sequence counter, allocated by one atomic `UPDATE ... RETURNING` (X10). |
| `stream_events` (0015) | `id` bigserial PK (internal only) · `task_id` uuid NOT NULL → `stream_tasks.id` ON DELETE CASCADE · `seq` integer NOT NULL · `v` smallint default `1` · `event_type` varchar · `data` jsonb default `{}` · `created_at` timestamptz default `now()` · `UNIQUE (task_id, seq)` | One SSE event, replayable by `seq` — `Last-Event-ID` reconnect reads `WHERE task_id = :tid AND seq > :since ORDER BY seq`, duplicate-free by the unique constraint. `v` is the envelope format version (16b-0, req F) carried from day one. |

**Erasure (X3).** `stream_tasks.conversation_id` is a real FK to `conversations.id` (caught
by the FK-TARGET scan, same as `signup_invites.created_by`) — covered by
`erasure.X3_EXEMPTIONS`, not a batched `PurgeStep`: `ON DELETE CASCADE` means the existing
leaf-first `messages`/`conversations` steps already remove every `stream_tasks` row (and,
transitively, its own `stream_events` via a second cascade) the moment the owning
conversation is purged. `stream_events.task_id` targets `stream_tasks`, not
`users`/`conversations`/`messages` — outside the FK-TARGET scan's scope by design.

**Grants (0015, extending the table in §5 above).** `secrag_app`'s default-privilege
`DELETE` is revoked on both tables (same narrowing shape as 0013/0014) — the app only
creates a task, appends events, and sets its status/cancel flag; removal is only ever the
`ON DELETE CASCADE` from `conversations`. No grant to `secrag_purger` yet — this block ships
no dedicated age-based retention sweep for these two tables (a documented follow-up),
relying on the erasure cascade and the feature's own dormant stage (not reachable from any
live request) in the meantime. `secrag_backup` needs nothing new (covered by its own `ALTER
DEFAULT PRIVILEGES`).

**Downgrade.** Always safe (unconditional `DROP TABLE`, events first) — ephemeral SSE
replay state, not an audit record.

**Dormant (X13).** `rag_app.api.features.stream_v2`'s router is registered
`stage="dormant"` — none of its three routes (`POST /stream/v2/chat`, `GET
/stream/v2/{task_id}`, `POST /stream/v2/{task_id}/stop`) exist in the normal (prod) shape;
the existing `POST /chat/stream` (T11.2.16) is unchanged and keeps working. See
`docs/adr/adr_phase15_streaming_v2.md` for the full design and known limitations.

## 9. Migration 0016 (Phase 15.11, T15.11.1, block 15-H-mfa) — renumbered 0015 -> 0016 onto
next's head by the 15-H-mfa-update merge (`tools/ops/wt_merge.sh`'s renumbering rule: a
block's own added migrations are renumbered onto `next`'s current head when `next` already
has a different migration at the same number)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `mfa_lockouts` (0016) | `user_id` uuid PK → `users` (cascade) · `failed_count` int default `0` · `locked_until` timestamptz null · `updated_at` timestamptz default `now()` | Per-account TOTP/recovery-code failure lockout — same shape as `login_lockouts` (§5), but keyed DIRECTLY by `user_id` instead of an email HMAC: every route this guards (`POST /account/mfa/step-up`) already requires an authenticated session, so there is no enumeration-safety reason to hash the key. The counter/back-off is one atomic `INSERT ... ON CONFLICT DO UPDATE` (X10, REC-19), exponential after `MFA_LOCKOUT_THRESHOLD` free failures — the "finite MFA request budget" in T15.11.1's own wording is this SAME mechanism, not a second one. Checked BEFORE any code is verified (fail-fast). A success clears the counter with an UPDATE, not a DELETE (`secrag_app` has no `DELETE` grant — least privilege). Has its own `PURGE_STEPS` entry (same one-row-per-user shape as `user_mfa`, also `ON DELETE CASCADE` yet still explicit — defence in depth, X3). |

**Grants (0016, extending the table in §5 above).** `secrag_app`'s default-privilege
`DELETE` on `mfa_lockouts` is explicitly **revoked** (same narrowing shape as 0013's
`signup_invites`/0014's `security_alerts`) — the app only ever inserts/updates its own
counter row; the X3 purge step is the only deleter. `secrag_purger` gets
`SELECT, DELETE, UPDATE (user_id)` — same triple as `user_mfa`'s own 0007 grant (the
`UPDATE (user_id)` is for the row lock the purge step's `FOR UPDATE SKIP LOCKED` takes).
`secrag_backup` needs nothing new (covered by its own `ALTER DEFAULT PRIVILEGES`). 0016
checks that `secrag_purger` exists first (same existence-check precedent as 0005 onward).

**Per-IP spraying guard (`rag_app.spray_guard`, T15.11.1): not a schema change.** An
in-memory, IP-only-keyed token bucket (no new table) shared by `rag_app.api.auth.login`'s
and `rag_app.api.admin.mfa_step_up`'s failure branches — see the ADR's "15-H-mfa" section
for the design and its self-reported single-process boundary.

**Downgrade.** Always safe (unconditional `DROP TABLE`) — a lockout counter is operational
state, not data that must outlive the table (same reasoning as 0014's two tables).

## 10. Migration 0017 (block cache-A-fix, M-1 of the 2026-12-05 audit of block cache-A) —
written against `next`'s head at the time this block started (0016); number/`down_revision`
renumbered onto `next`'s actual head at merge time if needed (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `answer_cache_generation` (0017) | `id` smallint PK, `CHECK (id = 1)` · `generation` bigint default `0` · `updated_at` timestamptz default `now()` | Cross-process answer-cache invalidation counter (M-1). `rag_app.cache.AnswerCache.invalidate_all()` only ever clears the CALLING process' own in-memory cache — the indexing CLI and the purger (each a different OS process than the backend that serves cached answers) call it after writing/purging data, but that never reached the backend. Both now also call `rag_app.cache.bump_cache_generation` to increment this single row; the backend's own `_CrossProcessGenerationTracker` polls it (through the SAME session a request already has open for retrieval — never a connection of its own, to avoid tripping the DA-B-3 live-database guard from non-`db` unit tests) at most once every a few seconds and flushes its in-process cache the first time the number changes. No personal data. |

**Grants (0017).** `secrag_app` needs nothing new (covered by its own `ALTER DEFAULT
PRIVILEGES`: SELECT on every read, UPDATE when the indexing CLI bumps it — same role as the
backend). `secrag_purger` gets an explicit `SELECT, UPDATE` (no default privileges for that
role, see `db/roles.sql`'s own header comment) — same shape as 0016's grant. `secrag_backup`
needs nothing new. 0017 checks that `secrag_purger` exists first (same existence-check
precedent as 0005 onward).

**Downgrade.** Always safe (unconditional `DROP TABLE`) — a cache-invalidation counter is
pure operational state, never data that must outlive the table.

## 11. Migration 0018 (block 15-switches-be, T15.14.1) — written against `next`'s head at
the time this block started (0017); number/`down_revision` renumbered onto `next`'s actual
head at merge time if needed (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `switches` (0018) | `id` uuid PK default `gen_random_uuid()` · `switch_id` text unique (e.g. `chat:pause_all`, `rollout:<feature_id>`) · `category` text (`chat`/`agent_tools`/`accounts`/`email`/`models`/`general`/`rollout`) · `mode` text (`on`/`off` for the five emergency categories; `off`/`percentage`/`groups`/`on` for `rollout`) · `percentage` int null (rollout only) · `groups` jsonb null (rollout only) · `reason` text null · `admin_user_id` uuid null → `users` (SET NULL) · `expires_at` timestamptz null · `created_at`/`updated_at` timestamptz default `now()` | One table for both the six emergency-switch categories (Chat, Agent tools, Accounts, E-mail, Models, General) and feature rollout (off/%/groups/on, `rollout` rows live here per the dormant cascade's own follow-up note) — `rag_app.switches.store` validates every write (category/mode/switch_id-prefix match; rollout additionally via `rag_app.rollout.validate_rollout_target`, refusing a dormant/retired/dev-only/unknown feature id). `mode="on"` means the emergency action is CURRENTLY ENGAGED; a missing or `expires_at`-expired row always reads as `"off"` (read-time expiry, no cleanup job — see `rag_app.db.models.Switch`'s own docstring). Audited through the existing `rag_app.admin_audit.record_admin_action` (admin_actions + the generic security audit log), no separate audit table. |

**Grants (0018).** `secrag_app` needs nothing new (covered by its own `ALTER DEFAULT
PRIVILEGES`: full CRUD, including DELETE for "clear a switch" — unlike `mfa_lockouts`/
`signup_invites`, this table's own delete action is real app behaviour, not narrowed).
`secrag_purger` gets an explicit `SELECT, UPDATE (admin_user_id)` (no default privileges
for that role) for its own `PURGE_STEPS` entry (pseudonymises `admin_user_id`, same shape
as `admin_actions`' 0008 grant) — never `DELETE`, this step never removes a row.
`secrag_backup` needs nothing new. 0018 checks that `secrag_purger` exists first (same
existence-check precedent as 0005 onward).

**Downgrade.** Always safe (unconditional `DROP TABLE`) — switches/rollout state is pure
operational state, never data that must outlive the table.

## 12. Migration 0020 (block dsar-export, T15.19.1) — "export my data", dormant (X13);
written against `next`'s head at the time this block started (0019); number/`down_revision`
renumbered onto `next`'s actual head at merge time if needed (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `data_exports` (0020) | `id` uuid PK default `gen_random_uuid()` · `user_id` uuid NOT NULL → `users` (CASCADE) · `status` text default `'pending'` (`pending`/`running`/`done`/`failed`, CHECK) · `requested_at` timestamptz default `now()` · `completed_at`/`expires_at`/`downloaded_at` timestamptz null · `download_token_hash` text null unique · `download_token_encrypted`/`file_encrypted` bytea null · `error` text null · `updated_at` timestamptz default `now()` | One row per GDPR/UK GDPR arts. 15+20 export request/run — see `rag_app.privacy.export` for the full read/write shape. `download_token_hash` verifies a presented token (one-use, X10, same `UPDATE ... RETURNING` shape as `rag_app.invites.redeem_invite`); `download_token_encrypted` is the SAME raw token, Fernet-encrypted with the OWNER's own per-user data key (recoverable, so the status endpoint can show it back to its owner) — never the master key alone, never a plaintext column. `file_encrypted` is the built ZIP, encrypted the same way; nulled by the download endpoint in the SAME transaction that consumes the token, or opportunistically by the user's next request if a previous export expired unclaimed (documented residual — no dedicated age-based sweep Job for this table in this version). The 24h request cap is a `pg_advisory_xact_lock` per user, not a column on this table. |

**Erasure (X3).** `user_id` is a real, direct FK to `users.id` — `rag_app.erasure.PURGE_STEPS`
carries an explicit leaf-first DELETE step (same "still explicit, defence in depth with `ON
DELETE CASCADE`" shape as `sessions`/`user_mfa`/`mfa_lockouts`), right before `users`.

**Grants (0020).** `secrag_app`'s default-privilege `DELETE` is explicitly **revoked** (same
narrowing shape as 0013's `signup_invites`/0016's `mfa_lockouts`) — the app only ever inserts a
new request and updates its own row's status/blob/token columns; the X3 purge step is the only
deleter. `secrag_purger` gets `SELECT, DELETE, UPDATE (id)` — same triple as `sessions`' own
0006 grant (the `UPDATE (id)` is for the row lock the purge step's `FOR UPDATE SKIP LOCKED`
needs). `secrag_backup` needs nothing new. 0020 checks that `secrag_purger` exists first (same
existence-check precedent as 0005 onward).

**Dormant (X13).** `rag_app.api.features.data_export`'s router is registered `stage="dormant"`
— none of its three routes (`POST /account/export`, `GET /account/export/status`, `GET
/account/export/download`) exist in the normal (prod) shape. See
`docs/adr/adr_data_export.md` for the full design and known limitations.

**Downgrade.** Always safe (unconditional `DROP TABLE`) — an export request/blob is
reproducible, disposable operational state (the user can simply request another one), never
data that must outlive the table.

## 13. Migration 0021 (block 15-reqpanel-be, T15.15.1) — written against `next`'s head at
the time this block started (0019, as 0020); renumbered onto `next`'s actual head (0020
`data_exports`, block dsar-export) at update-merge time (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `request_log` (0021) | `id` uuid PK default `gen_random_uuid()` · `created_at` timestamptz default `now()` · `user_id` uuid null, NO FK (same opaque shape as `audit_events.user_id`) · `kind` text · `result` text · `latency_ms` int null · `tokens` int null · `suspicion_reason` text null · `ip_hmac` text null | The live requests panel's metadata-only log (time, pseudonymous user id, kind, result, latency, tokens, suspicion reason, IP as HMAC only — never request/response content; `rag_app.request_log.store.record_request`'s own parameter list has no content field to begin with). Filters (`GET /admin/requests`) and three actions (`POST /admin/requests/{id}/actions`: suspend user, block IP, switch off a feature) call straight into `rag_app.switches.store` (the merged 15-switches-be machinery) for the actual write — audited through the existing `rag_app.admin_audit.record_admin_action`, no separate audit table here either. Retention: 7 days (DEC-106), age-based, `secrag_retention` (standalone CLI, `python -m rag_app.request_log retain\|loop` — not yet wired into a compose service/CronJob, same as `audit-retention-cronjob.yaml` shipped suspended ahead of `audit_events`). |

**Grants (0021).** `secrag_app` keeps only `INSERT, SELECT` (append-only, `UPDATE`/`DELETE`
revoked right after the fresh-database default grant — same shape as `audit_events`, 0010).
`secrag_purger` gets an explicit `SELECT, UPDATE (user_id)` for its own `PURGE_STEPS` entry
(pseudonymises `user_id`, same shape as `audit_events`' 0010 grant) — never `DELETE`.
`secrag_retention` gets `SELECT, DELETE` (the age-based sweep) — same shape as its existing
`audit_events` grant. `secrag_backup` needs nothing new. 0021 checks that `secrag_app`/
`secrag_purger`/`secrag_retention` exist first (same existence-check precedent as 0005
onward).

**Downgrade.** Always safe (unconditional `DROP TABLE`) — a metadata-only operational log is
never data that must outlive the table (same reasoning as 0018's `switches`).

## 14. Migration 0022_last_login (block inactive-accounts, T15.19.2) — written against
`next`'s head at the time this block started (0019, like dsar-export's 0020 and
15-reqpanel-be's original 0020); renumbered onto `next`'s actual head (0021_request_log) at
update-merge time (DEC-075 — the merge script assigns the real number, never by hand)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `users.last_login_at` (0022_last_login) | timestamptz, null | Additive column, no other column touched. Set by `rag_app.sessions.create_session` on every successful login/MFA step-up (never through the ORM — read/write both go through plain `text()` SQL, the same style the purger/erasure modules already use for batch work, since `rag_app.db.models.User`/`rag_app.api.auth` were owned by a different, concurrently-running block when this was written). Drives the inactive-account warn (`INACTIVE_USER_WARN_DAYS`, default 90) / deactivate (`INACTIVE_USER_DEACTIVATE_DAYS`, default 120) / crypto-erase (`INACTIVE_USER_ERASE_DAYS`, default 180) cycle for regular users, and warn (30) / deactivate (45, never auto-erased, never the only remaining active admin — P13-D8) for admins, in `rag_app.accounts.inactivity`. A `NULL` value (never logged in) falls back to `created_at` for the age calculation. No new grant needed (same precedent as 0012's `must_change_password` — a new column on an already-granted table needs none). |

**Downgrade.** Always safe (`DROP COLUMN`) — `last_login_at` is a derived operational
signal (recomputed from the next login), never data that must outlive the column.

## 15. Migration 0023_doc_token_buckets (block docgen-bucket, T17.3b.6) — dormant (X13);
written against `next`'s head at the time this block started (0022_last_login);
number/`down_revision` renumbered onto `next`'s actual head at merge time if needed (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `doc_token_buckets` (0023) | `user_id` uuid NOT NULL → `users` (CASCADE) · `channel` text CHECK (`web`/`mcp`) · `capacity` int CHECK (≥ 0) · `refill_seconds` int CHECK (≥ 1) · `tokens` int · `refill_anchor` timestamptz · `updated_at` timestamptz default `now()` · PK `(user_id, channel)` | Per-account, per-channel token bucket for document-generation requests (web and MCP are two independent rows). `tokens`/`refill_anchor` implement a LAZY refill: every read/write computes `floor((now - refill_anchor) / refill_seconds)` whole intervals, clamps to `capacity`, and (on a write) advances `refill_anchor` by exactly that many whole intervals — nothing runs on a timer. `capacity`/`refill_seconds` start from account-type defaults (demo 5/18000s, normal 20/4320s — code constants, `rag_app.quota.doc_bucket.DEFAULTS`) on first use, or from an admin override (`PUT /admin/doc-bucket/{user_id}/{channel}`); an override never resets `tokens`/`refill_anchor`. Atomic consume: one `INSERT ... ON CONFLICT (user_id, channel) DO UPDATE ... WHERE ... RETURNING` statement (same template as `rag_app.usage_cap.reserve_answer`) — no race under concurrent requests, proved with real threads in `test_doc_bucket.py`. See `docs/adr/adr_phase17_docgen_bucket.md` for the full design. |

**Erasure (X3).** `user_id` is a real, direct FK to `users.id` — `rag_app.erasure.PURGE_STEPS`
carries an explicit leaf-first DELETE step (same "still explicit, defence in depth with `ON
DELETE CASCADE`" shape as `daily_token_budget`'s own step), right before `users`.

**Grants (0023).** `secrag_app`'s default-privilege `DELETE` is explicitly **revoked** (same
narrowing shape as 0020's `data_exports`) — the app only ever upserts its own/admin-edited
rows (consume, admin override), never deletes one; the X3 purge step is the only deleter.
`secrag_purger` gets `SELECT, DELETE, UPDATE (user_id)` — same triple as `data_exports`' own
0020 grant. `secrag_backup` needs nothing new. 0023 checks that `secrag_purger` exists first
(same existence-check precedent as 0005 onward).

**Dormant (X13).** `rag_app.api.features.doc_bucket`'s router is registered `stage="dormant"`
— neither `GET /admin/doc-bucket/{user_id}` nor `PUT /admin/doc-bucket/{user_id}/{channel}`
exists in the normal (prod) shape; the frontend's own BFF allow-list fragment
(`bffRoutesFeatures.ts`'s `DOC_BUCKET_ROUTES`) and admin-dashboard nav entry
(`AdminDashboard.tsx`'s `"doc-bucket"` section) are dormant the same way. See
`docs/adr/adr_phase17_docgen_bucket.md` for the full design and self-reported boundaries.

**Downgrade.** Always safe (unconditional `DROP TABLE`) — a token-bucket row is pure,
reproducible operational state (worst case, an account gets a fresh full bucket after a
restore), never data that must outlive the table (same reasoning as 0010's
`daily_token_budget`/0020's `data_exports`).

## 16. Migration 0024_departments (block 21-B, T21.1.1/T21.1.3/T21.1.4) — written against
`next`'s head at the time this block started (0023_doc_token_buckets); number/`down_revision`
renumbered onto `next`'s actual head at merge time if needed (DEC-075)

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `departments` (0024) | `id` uuid PK default `gen_random_uuid()` · `code` text UNIQUE · `name` text · `is_demo` bool default `false` · `requires_approval` bool default `false` · `created_at` timestamptz default `now()` | Data-driven, domain-agnostic: no CHECK on `code`, an admin adding a new department is one row, never a schema change. Seeded with `hr` (`requires_approval=true`, salary-sensitive), `engineering`, `software`, `leadership` and the placeholder `demo` (`is_demo=true`) for this fictitious Acme Ltd demo. |
| `user_departments` (0024) | `user_id` uuid → `users` (CASCADE) · `department_id` uuid → `departments` (CASCADE) · `created_at` timestamptz default `now()` · PK `(user_id, department_id)` | Many-to-many membership — a user may belong to more than one department at once. `users.role` is unchanged (still `user`/`admin` only); a department is a SEPARATE grouping, never a third `role` value (see `docs/adr/adr_phase21_enterprise_agent.md`'s 21-B section for why). Every existing user is backfilled into `demo` by this migration's own data step (T21.1.4, "no account left without a department"). |
| `department_grants_pending` (0024) | `id` uuid PK default `gen_random_uuid()` · `user_id` uuid → `users` (CASCADE) · `department_id` uuid → `departments` (CASCADE) · `requested_by_admin_id` uuid → `users` (CASCADE) · `requested_at` timestamptz default `now()` · UNIQUE `(user_id, department_id)` | Four-eyes (T21.1.3): an open request to grant a `requires_approval` department, consumed (deleted, with the real `user_departments` row inserted) once a SECOND, different admin approves it (`POST /admin/users/{id}/departments/{dept}/approve`) — the requesting admin cannot approve their own request. |

**Erasure (X3).** `user_departments.user_id` and `department_grants_pending.user_id` each
get an explicit leaf-first `PURGE_STEPS` DELETE entry (same "still explicit, defence in
depth with `ON DELETE CASCADE`" shape as `data_exports`/`doc_token_buckets`), right before
`users`. `department_grants_pending.requested_by_admin_id` is deliberately left to its own
`ON DELETE CASCADE` alone (same shape as `stream_tasks.conversation_id`) — a pending
four-eyes request has no value once either party is erased.

**Grants (0024).** `secrag_app`'s default-privilege CRUD already covers everything (the
admin API inserts/deletes its own rows directly) — no explicit grant, same as 0018's
`switches`. `secrag_purger` gets an explicit `SELECT, DELETE, UPDATE (user_id)` on
`user_departments` and `department_grants_pending` (the `UPDATE (user_id)` is for the row
lock `FOR UPDATE SKIP LOCKED` takes, same shape as `data_exports`'/`doc_token_buckets`' own
grants; 0024 checks that `secrag_purger` exists first, same existence-check precedent as
0005 onward). `secrag_backup` needs nothing new (default
privileges). `departments` carries no user-linked column — no purger grant at all.

**Admin API.** `GET /admin/departments` (`admin:read` + MFA step-up), `GET /admin/users`
(`admin:users` + MFA step-up; paginated `limit` 1-200, default 100, `offset`, newest first,
returns `total`); `POST /admin/users/{id}/departments`, `POST
/admin/users/{id}/departments/{dept}/approve`, `DELETE /admin/users/{id}/departments/{dept}`
(`admin:users` + MFA step-up + CSRF; no self-assignment/self-approval, 403; removing the
last membership, 409; a concurrent identical change, 409; every access change revokes the
target's sessions, every change is audited naming the department). `POST /admin/users` (admin-created accounts) now requires `department_id`,
rejecting a `requires_approval` department directly (400) — see
`docs/adr/adr_phase21_enterprise_agent.md` for the full design and self-reported
boundaries (notably: the invite and SSO account-creation paths are not yet wired to assign
a department).

**Downgrade.** Refuses while any user has a REAL (non-demo) department or a four-eyes
request is pending — same discipline as 0006's role-downgrade refusal: once that data
exists, downgrading is not a rollback path, roll back images instead. The initial seed +
demo backfill alone never blocks it.

## 17. Migration 0028_jobs (block 17-D1, T17.2.1-3) — dormant (X13); written against
`next`'s head at the time this block started (0023_doc_token_buckets); number/`down_revision`
renumbered onto `next`'s actual head during update-merge rounds, most recently onto
`0027_audit_event_dedup`

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `jobs` (0028) | `id` uuid PK · `user_id` uuid NOT NULL → `users` (CASCADE) · `kind` text · `status` text default `'queued'` CHECK (`queued`/`starting`/`running`/`done`/`failed`/`cancelled`) · `payload` bytea · `v` smallint default `1` · `cancel_requested` boolean default `false` · `lease_owner` text null · `lease_expires_at` timestamptz null · `attempts` int default `0` · `next_run_at` timestamptz null · `progress` smallint default `0` CHECK (0-100) · `revision` int default `0` · `error` text null · `created_at`/`updated_at` timestamptz default `now()` | One generic, cross-process job queue (DEC-085) — the SAME mechanism every later producer (16b-roles-be's `chat_generation`, a future doc-gen/tex-sandbox job) enqueues through, instead of each inventing its own. A worker claims the OLDEST eligible row with `FOR UPDATE SKIP LOCKED` (`rag_app.jobs.queue.claim_next`) — a fresh `queued` row or a `starting`/`running` row whose lease already expired (same "staleness decided only by the row's own `lease_expires_at`" contract as `stream_tasks`, DA-15-stream-be-fix-1); `pg_notify('jobs_queue', ...)` on enqueue wakes an idle worker (`rag_app.jobs.worker.listen_for_wakeup`'s `LISTEN jobs_queue`) instead of only polling. `payload` is Fernet-encrypted with the owning user's data key (same scheme as `messages.content_encrypted`). `revision` increments on every status/progress change and is the SSE `id:` line (`rag_app.api.features.jobs`) — a coarser, "current state only" `Last-Event-ID` contract than `stream_events`' full per-`seq` replay log on purpose; 17-D3's own T17.2.7 adds a genuine resumable per-job event table for job OUTPUT later. See `docs/adr/adr_phase17_jobs.md` for the full design and self-reported boundaries. |

**Erasure (X3).** `user_id` is a real, direct FK to `users.id` — `rag_app.erasure.PURGE_STEPS`
carries an explicit leaf-first DELETE step (same "still explicit, defence in depth with `ON
DELETE CASCADE`" shape as `doc_token_buckets`'s own step), right before `users`.

**Grants (0028).** `secrag_app`'s default-privilege `DELETE` is explicitly **revoked** (same
narrowing shape as 0023's `doc_token_buckets`) — the app/worker only ever insert/update a job
row, never delete one; the X3 purge step is the only deleter. `secrag_purger` gets `SELECT,
DELETE, UPDATE (user_id)` — same triple as `doc_token_buckets`'s own 0023 grant. `secrag_backup`
needs nothing new. 0028 checks that `secrag_purger` exists first (same existence-check
precedent as 0005 onward).

**Dormant (X13).** `rag_app.api.features.jobs`'s router is registered `stage="dormant"` —
none of `POST /jobs`, `GET /jobs/{job_id}`, `GET /jobs/{job_id}/events` or
`POST /jobs/{job_id}/cancel` exists in the normal (prod) shape; no worker process is wired
into any deployment target yet either (16b-roles-k8s's own scope). See
`docs/adr/adr_phase17_jobs.md` for the full design and self-reported boundaries.

**Downgrade.** Always safe (unconditional `DROP TABLE`) — a job row is reproducible
operational state (worst case, an in-flight job is lost on a restore and the caller
resubmits it), never data that must outlive the table (same reasoning as 0023's
`doc_token_buckets`).

## 18. Migration 0029_sso_group_map (optional generic OIDC SSO, dormant/X13) — written
against `next`'s head at the time this block started (0024_departments); renumbered onto
`next`'s actual head at this merge (0028_jobs), since two other migrations (`0027_audit_event_dedup`,
`0028_jobs`) landed ahead of it in the meantime

| Table | Columns (type; nullable = null) | Notes |
|---|---|---|
| `sso_group_department_map` (0029) | `id` uuid PK default `gen_random_uuid()` · `group_value` text UNIQUE · `department_id` uuid → `departments` (CASCADE) · `created_at` timestamptz default `now()` | Admin-managed: one row per IdP group claim value, resolving it to a department. The claim NAME itself (default `groups`) is a setting (`sso_group_claim`), not stored here. A group value with no row here falls back to the placeholder `demo` department — never an error, never a default role with access. |
| `sso_identities` (0029) | `id` uuid PK default `gen_random_uuid()` · `user_id` uuid UNIQUE → `users` (CASCADE) · `issuer` text · `subject` text · `department_id` uuid NULL → `departments` (SET NULL) · `created_at` timestamptz default `now()` · UNIQUE `(issuer, subject)` | The stable IdP identity → local account link (`(issuer, subject)` is the OIDC-correct identity key — `sub` alone is only unique WITHIN one issuer, RFC 7519); a SEPARATE table rather than a column on `users` (keeps SSO entirely additive to one of the hottest, most-edited tables). `department_id` is the ONE department SSO itself most recently granted this account, re-resolved on every login — a group removed at the IdP removes the department here too. |

**Erasure (X3).** `sso_identities.user_id` gets an explicit leaf-first `PURGE_STEPS` DELETE
entry (same "still explicit, defence in depth with `ON DELETE CASCADE`" shape as
`user_departments`), right before `users` — an erased user loses the IdP link explicitly,
not only via the cascade. `sso_group_department_map` carries no user-linked column — no
purge step, no purger grant (same reasoning as `departments` itself).

**Grants (0029).** `secrag_app`'s default-privilege CRUD covers `sso_group_department_map`
and most of `sso_identities` (the login path inserts/updates its own rows directly), except
`DELETE` on `sso_identities` is narrowed away (the app only ever INSERTs/UPDATEs one, never
deletes one itself — `secrag_purger`'s own X3 purge step is the only deleter, same shape as
`data_exports`/`doc_token_buckets`). `secrag_purger` gets an explicit `SELECT, DELETE,
UPDATE (id)` on `sso_identities` (0029 checks `secrag_purger` exists first, same
existence-check precedent as 0020 onward).

**Admin API.** `GET /admin/sso/group-map` (`admin:read` + MFA step-up); `POST
/admin/sso/group-map` / `DELETE /admin/sso/group-map/{id}` (`admin:users` + MFA step-up +
CSRF, audited). All three routes live on the SSO feature's own router (`rag_app.api.sso`),
mounted only once the feature is reviewed and flipped off `stage="dormant"` — never on the
always-mounted admin router. See `docs/SSO.md` for the full login flow, config and
self-reported boundaries.

**Downgrade.** Refuses while any group→department mapping or any SSO identity exists —
same discipline as 0024's own refusal.
