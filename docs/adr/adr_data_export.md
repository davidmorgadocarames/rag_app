# ADR — "Export my data" (block dsar-export, T15.19.1, DEC-092 = C2)

- **Status:** Done. Ships **dormant** (X13, DEC-076): `rag_app.api.features.data_export`
  registers its router `stage="dormant"` — none of its three routes (`POST /account/export`,
  `GET /account/export/status`, `GET /account/export/download`) exist in the normal (prod)
  shape until a reviewed promotion flips that one call site to `stage="launched"`. Documented
  launch target: **15-P** (prose only, not a `register_router`/code attribute — this block adds
  no `rag_app.features.REGISTRY` entry at all, see "Self-reported boundaries" below). Frontend
  fragment (`frontend/lib/bffRoutesFeatures.ts`) mirrors the same stage, same "does not exist"
  guarantee at the BFF layer.
- **Branch:** `blk/dsar-export` (worktree-policy-v2, DEC-074/075).
- **Related:** `status/proposals/2026-12-05_partes-sin-definir-fase22-revision-en-cascada.md`
  sec. 2.1 point 3 (the decision this implements); `docs/adr/adr_phase06_gdpr_erasure.md`
  (crypto-shred, the same per-user data key this block reuses to encrypt the export's own
  ciphertext); `docs/adr/adr_phase15_dormant_mechanism.md` (the `stage`/registry mechanism);
  `docs/security/THREAT_MODEL.md` REC-23 (the X10 proof for the one-use download token + the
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
key the decision names: `profile`, `conversations` (with nested `messages`), `artefacts`,
`settings`, `consents`, `audit_actions` (the user's own `audit_events` rows — event type,
target, result, timestamp; never the IP hash, which is an internal correlation value, not the
user's own data), `mfa` (enabled flag + confirmed date, never the secret), and `traces`.
**`artefacts`/`settings`/`consents`/`traces` are empty today** — no such feature exists yet in
this codebase (the document-generator MCP tool, a user-settings page, and a consent-tracking
flow are all later/undecided work; `traces` is explicitly deferred to `16-TX-store` per the
decision itself). Shipping the key, empty, now is the same shape the decision already chose for
`traces` — extended here to the other two categories that do not exist yet either, so a future
feature only has to fill a dict/list that already exists in every exported archive's schema,
never add a new top-level key and break `schema_version` compatibility for exports taken before
it existed.

**Excluded, by construction (never read at all):** `password_hash`, the TOTP secret
(`user_mfa.secret_encrypted`), `user_keys.wrapped_key`, any OTHER user's row, and the document
corpus/vectors (`documents`/`chunks` — not personal data of the asker).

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

**The one-use download link.** Only the SHA-256 hash of the raw download token is ever used to
VERIFY a presented token (`download_token_hash`, same discipline as every other single-use
token in this codebase). The SAME raw token is also kept Fernet-encrypted with the owner's OWN
per-user data key (`download_token_encrypted`) — recoverable, unlike a hash, so
`GET /account/export/status` can decrypt and show it back to its already-authenticated owner
while the link is still live, without ever persisting the plaintext anywhere. There is no e-mail
channel for this feature at all: the link only ever appears in-app, to the session that
requested it (or any other session of the same account that later polls status — a deliberate
choice, since the owner is the owner whichever device they check from). `consume_download` is
one atomic statement (a `FOR UPDATE`-locked CTE feeding an `UPDATE ... RETURNING` that reads the
ciphertext it is about to erase in the same statement) that both claims the token and nulls the
stored ZIP blob — never a SELECT-then-UPDATE.

**Why the ZIP itself is encrypted at rest.** The built archive contains everything excluded
above's opposite — the user's full conversation history. Storing it as plaintext bytea, even for
15 minutes, would make a `data_exports` row briefly as sensitive as the `messages` table itself.
Encrypting it with the SAME per-user key every other personal-data column in this schema already
uses means a stolen row yields nothing without that user's own key (itself wrapped by
`DATA_MASTER_KEY`), and crypto-shredding the account (deleting `user_keys`) makes any still-
present blob unreadable too, the same guarantee `docs/adr/adr_phase06_gdpr_erasure.md` already
gives every other encrypted column.

## Self-reported boundaries

- **No dedicated retention Job for a never-downloaded, expired export's blob.** It is nulled
  either by the download endpoint (the common case) or opportunistically the next time the SAME
  user calls `request_export` (the advisory-lock transaction also nulls any of their own stale,
  unclaimed blobs first) — never by an age-based sweep running independently. Low risk (the
  ciphertext needs that same user's own data key to read at all, and the row is still removed
  outright the moment the account itself is erased, X3), but a user who requests one export and
  never comes back, and never requests another, leaves that one ZIP's ciphertext in the table
  indefinitely. A reasonable follow-up (wire `purge_expired_exports` into the existing hourly
  purger loop, same shape as `rag_app.invites.purge_expired_invites`), not built in this version
  to keep this block at its estimated size.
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
