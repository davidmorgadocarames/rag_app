# ADR — "Export my data" (block dsar-export, T15.19.1, DEC-092 = C2)

- **Status:** Done. Ships **dormant** (X13, DEC-076): `rag_app.api.features.data_export`
  registers its router `stage="dormant"` — none of its three routes (`POST /account/export`,
  `GET /account/export/status`, `POST /account/export/download`) exist in the normal (prod)
  shape until a reviewed promotion flips that one call site to `stage="launched"`. The page
  itself (`frontend/app/account/export/page.tsx`) mirrors the same gate with its own
  `PAGE_STAGE` constant + `notFound()` (block sec-dsar-export, FE-L2). Documented launch
  target: **15-P** (prose only, not a `register_router`/code attribute — this block adds
  no `rag_app.features.REGISTRY` entry at all, see "Self-reported boundaries" below). Frontend
  fragment (`frontend/lib/bffRoutesFeatures.ts`) mirrors the same stage, same "does not exist"
  guarantee at the BFF layer.
- **Branch:** `blk/dsar-export` (worktree-policy-v2, DEC-074/075); hardened by block
  sec-dsar-export (DEC-189 P09, DEC-190 P10): download-token removal, session binding, a
  fresh 2FA code at download, export completeness and the page gate above.
- **Related:** the phase-22-scope cascade review
  sec. 2.1 point 3 (the decision this implements); `docs/adr/adr_phase06_gdpr_erasure.md`
  (crypto-shred, the same per-user data key this block reuses to encrypt the export's own
  ciphertext); `docs/adr/adr_phase15_dormant_mechanism.md` (the `stage`/registry mechanism);
  `docs/security/THREAT_MODEL.md` REC-23 (the X10 proof for the one-use download + the
  24h request cap; renumbered from REC-21 at the update-merge with `next`, where REC-21/REC-22
  were already taken by `15-switches-wire`'s chat-pause/lockdown entries).

## Context

GDPR/UK GDPR articles 15 (right of access) and 20 (right to data portability) require a way for
a user to obtain a machine-readable copy of their own personal data. The decision (2026-12-05,
§2.1 point 3) fixed the shape: a ZIP with a versioned JSON payload plus a readable README,
MFA re-authentication before the export starts, an asynchronous job (building a ZIP of
everything a long-lived account has said can take longer than one request should block for), a
one-use download link valid 15 minutes, at most one export per 24 hours, and the file is never
e-mailed (there is no SMTP/ACS channel in this design at all for this feature).

## Decision

**Categories.** The payload (`rag_app.privacy.export.build_export_payload`) always has every
key the decision names: `profile` (incl. `role`/`last_login_at`/`must_change_password`, DL-M4),
`conversations` (with nested `messages` and the decrypted conversation `summary`, DL-M4),
`artefacts`, `settings`, `consents`, `sessions` (device hint + times, never a raw session id,
DL-M4), `departments` (membership + any pending grant request, DL-M4), `request_log` (the
user's own metadata-only rows, DL-M4), `usage` (`daily_token_budget` + `doc_token_buckets`,
DL-M4), `audit_actions` (the user's own `audit_events` rows — event type, target, result,
timestamp; never the IP hash, which is an internal correlation value, not the user's own
data), `mfa` (enabled flag + confirmed date, never the secret), and `traces`.
**`artefacts`/`settings`/`consents`/`traces` are empty today** — no such feature exists yet in
this codebase (the document-generator MCP tool, a user-settings page, and a consent-tracking
flow are all later/undecided work; `traces` is explicitly deferred to `16-TX-store` per the
decision itself). Shipping the key, empty, now is the same shape the decision already chose for
`traces` — extended here to the other two categories that do not exist yet either, so a future
feature only has to fill a dict/list that already exists in every exported archive's schema,
never add a new top-level key and break `schema_version` compatibility for exports taken before
it existed.

**Excluded, by construction (never read at all) — block sec-dsar-export, DL-M4 adds the
checked completeness guard.** `password_hash`, the TOTP secret (`user_mfa.secret_encrypted`),
`user_keys.wrapped_key`, every one-time token/code table (`mfa_recovery_codes`,
`password_reset_tokens`, `email_verification_tokens`, `mfa_lockouts`), this feature's own
`data_exports` row, `deletion_requests` (internal erasure-progress bookkeeping), `admin_actions`
(a separate operational admin audit trail, not the requester's own personal data even when the
requester is an admin), any OTHER user's row, and the document corpus/vectors (`documents`/
`chunks` — not personal data of the asker). A new test
(`test_data_export.py::test_every_user_linked_table_has_an_export_section_or_a_documented_
exclusion`) walks every table with a `user_id` column (FK-to-`users` or not) and fails the
moment a future one is neither read by `build_export_payload` nor added to
`rag_app.privacy.export.EXPORT_EXCLUDED_USER_TABLES` — the same "declare a gap, never silently
drop it" discipline `rag_app.erasure`'s own X3 scan already applies to the purger.

**MFA re-authentication.** `POST /account/export` is gated by
`rag_app.authz.require_permission_and_mfa("user:base", ...)` — the SAME mechanism every
admin-grade route already uses (`sessions.mfa_verified_at`, set only by a real
`/account/mfa/step-up` success), generalised here to an ordinary user permission instead of an
admin one. An account with MFA never enrolled can never have `mfa_verified_at` set at all, so
"no MFA → no export" holds by construction — there is no separate flag to check.

**The 24h cap and the async job.** See `rag_app.privacy.export`'s own module docstring for the
full X10 (no-TOCTOU) reasoning: a per-user Postgres advisory transaction lock serialises
concurrent requests from the same user before the existence check + insert (the alternative to
`SELECT ... FOR UPDATE` when there is no existing row yet to lock for a first-ever request); the
job itself runs as a FastAPI `BackgroundTask` with its own engine/session, the same pattern
`rag_app.purger.run_one_in_background` already established for the admin "purge now" action.

**The one-use download, session-bound, re-checked with a fresh 2FA code (block
sec-dsar-export, DEC-190 P10 — supersedes the original query-string-token shape below).**
There is no bearer token anywhere any more — no URL query string, no response field. The
export is identified by its own `id` (already in every `POST /account/export`/`GET
/account/export/status` response); `POST /account/export/download` carries that id plus a
fresh one-time TOTP or recovery code in a CSRF-protected JSON body. Two things must match
before any ZIP bytes are read: (1) **session binding** — `request_export` stores a hash of
the requesting session's own id (`data_exports.session_hash`); the download claim
(`rag_app.privacy.export.consume_download_for_user`) only matches a row whose `session_hash`
equals the CURRENT session's own hash, so a stolen export id, a different session of the
same account, or a session that was later rotated/revoked all get the same generic refusal;
(2) **a fresh 2FA code**, claimed with the SAME atomic anti-replay primitives
(`rag_app.mfa.claim_totp_step`/`claim_recovery_code`) every other step-up route in this
codebase already uses, in the SAME database transaction as the download claim itself, before
either is committed — a wrong/replayed code never even attempts the download claim, and a
correct code whose download claim then fails for an unrelated reason (wrong session, expired,
already claimed) is rolled back TOGETHER with the code claim, so the same code can be retried
without being burned by someone else's problem. `consume_download_for_user` is one atomic
statement (a `FOR UPDATE`-locked CTE feeding an `UPDATE ... RETURNING` that reads the
ciphertext it is about to erase in the same statement) that both claims the row and nulls the
stored ZIP blob — never a SELECT-then-UPDATE. The old `download_token_hash`/
`download_token_encrypted` columns remain on `data_exports` (expand-only, DEC-075) but are no
longer written or read by this module.

**Why the ZIP itself is encrypted at rest.** The built archive contains everything excluded
above's opposite — the user's full conversation history. Storing it as plaintext bytea, even for
15 minutes, would make a `data_exports` row briefly as sensitive as the `messages` table itself.
Encrypting it with the SAME per-user key every other personal-data column in this schema already
uses means a stolen row yields nothing without that user's own key (itself wrapped by
`DATA_MASTER_KEY`), and crypto-shredding the account (deleting `user_keys`) makes any still-
present blob unreadable too, the same guarantee `docs/adr/adr_phase06_gdpr_erasure.md` already
gives every other encrypted column.

## Self-reported boundaries

- **A never-downloaded, expired export's blob is now also swept independently.** It is nulled
  by the download endpoint (the common case), opportunistically the next time the SAME user
  calls `request_export` (the advisory-lock transaction also nulls any of their own stale,
  unclaimed blobs first), and — since the `dsar-sweep` block — by an age-based sweep: `rag_app.
  privacy.export.purge_expired_exports` is wired into the existing hourly purger loop
  (`rag_app.purger.Purger._run_locked`), same shape as `rag_app.invites.purge_expired_invites`.
  A user who requests one export and never comes back, and never requests another, no longer
  leaves that ZIP's ciphertext in the table indefinitely.
- **No `features.py` registry entry.** Like `rag_app.api.features.stream_v2` (a comparable,
  real, dormant-routed feature), this block registers `stage` directly on the router
  (`rag_app.api.registry.register_router`) rather than adding a `FeatureEntry` to
  `rag_app.features.REGISTRY` — that list is a separate, optional documentation/dashboard
  surface, not a requirement for the dormant-code mechanism itself to work.
- **A single, in-process background task, not a durable job queue.** `run_export_job` runs in
  the backend process's own thread pool (FastAPI's `BackgroundTask`); a process restart mid-job
  leaves the row `running` forever (no lease/resume, unlike `rag_app.streaming`'s
  `StreamTask`). Acceptable for a per-user, on-demand, typically-seconds-long job — a future
  hardening could add a lease the hourly purger reclaims, not built here.
- **A failed export counts against the 24h cap the same as a successful one.** A transient
  failure (e.g. the data key briefly unavailable) leaves the user unable to retry for up to 24
  hours. Not special-cased in this version (the decision names only "max 1 export per 24h", not
  an exemption for failures); flagged here rather than silently accepted.
- **Block sec-dsar-export.** The one-time download code shares its per-account lockout
  counter (`mfa_lockouts`, `rag_app.mfa.record_mfa_failure`/`mfa_locked_until`) with every
  other MFA-verification route (login, step-up, confirm, re-enrolment) — this is deliberate
  (an account already locked from guessing at login cannot reach the download code either),
  but it also means a user who is mid-lockout for an unrelated reason cannot download an
  export they already have a right to, until the lockout clears; not special-cased.
  `download_export` does not add its own token-bucket rate limiter (unlike
  `rag_app.api.admin`'s private `_rate_limit_mfa`) beyond the route-level
  `rate_limit_account("data_export_download")` already present and the shared per-account
  lockout above — judged sufficient for this one route rather than duplicating that
  admin-only limiter here; a future hardening could add it.
- **The frontend page's own `stage` gate has no live `previewAll` signal to read.** The BFF's
  route-handler (`frontend/app/api/[...path]/route.ts`) always calls `proxyToBackend` with
  the default `previewAll=false` — there is no wiring today from a real running instance into
  a "preview-all" shape (same boundary `15-stream-fe`'s own ADR section already names for
  `/chat/stream-v2`). `account/export/page.tsx`'s `PAGE_STAGE` constant is therefore checked
  with no `previewAll` argument either — the page stays a real 404 until a reviewed promotion
  edits that one constant to `"launched"`, exactly like the backend router's own
  `register_router(..., stage=...)` call site; this block's own e2e coverage
  (`frontend/e2e/data-export.spec.ts`) proves the real, running dormant shape and exercises
  the download UI against a MOCKED backend (Playwright `page.route`), the same technique
  `stream-v2.spec.ts` already established for the same reason.
