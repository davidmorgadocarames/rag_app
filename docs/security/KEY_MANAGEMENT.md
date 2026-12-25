# SecRAG — Key management policy

> Block `asvs-crypto` (phase 15, DEC-156, ASVS V11.1.1). An informal but real key-management
> lifecycle already existed operationally (wrap/unwrap, a rotation script, an advisory-lock
> guard); this document is that lifecycle written down, naming key types, holders, generation,
> storage, rotation and destruction — not a new mechanism. See `docs/security/
> CRYPTO_INVENTORY.md` for the full list of primitives this policy covers.

## 1. Key types and holders

| Key | Type | Holder(s) | Oversharing check (NIST SP 800-57-style) |
|---|---|---|---|
| `DATA_MASTER_KEY` (+ `DATA_MASTER_KEY_PREVIOUS` during a rotation window) | Fernet, AES-128-CBC+HMAC-SHA256 | One value, shared by every replica of ONE deployment (native `.env`, Docker Compose env, k3d Sealed Secret, Azure Container App secret) — never a per-replica value | At most 2 holders at any time during a rotation (old + new); 1 outside a rotation. Never shared ACROSS deployments (dev/CI/Azure each have their OWN, unrelated key) |
| Per-user data key | Fernet, generated once per user (`crypto.generate_user_key`) | Exactly ONE row in `user_keys`, wrapped by the master key — never held in plaintext outside process memory for the duration of one request | 1 holder by construction (the owning user's own data) |
| `CSRF_SECRET`, `LOCKOUT_HMAC_SECRET`, `CLIENT_IP_HMAC_KEYS`, `AUDIT_CHAIN_HMAC_SECRET` | HMAC-SHA256 keys | One value per deployment, same storage as the master key | 1 each; deliberately NOT shared with each other (domain separation, see `CRYPTO_INVENTORY.md` §3) — `AUDIT_CHAIN_HMAC_SECRET` protects the audit log's own tamper-evidence chain and must never be the same value as `LOCKOUT_HMAC_SECRET` |
| Argon2id password hashes | Not a shared secret — a per-user, one-way derivation | `users.password_hash` | n/a (not a shared-secret key) |

## 2. Generation

- `DATA_MASTER_KEY` / `DATA_MASTER_KEY_PREVIOUS`: `python -c "from cryptography.fernet import
  Fernet; print(Fernet.generate_key().decode())"` — 32 random bytes, urlsafe-base64-encoded.
  Never derived from a password or any other lower-entropy source.
- Per-user data keys: `crypto.generate_user_key()` (the same `Fernet.generate_key()`), once
  at account creation, server-side — a user never supplies or sees their own data key.
- HMAC secrets (`CSRF_SECRET`/`LOCKOUT_HMAC_SECRET`/`CLIENT_IP_HMAC_KEYS`/
  `AUDIT_CHAIN_HMAC_SECRET`): `openssl rand -hex 32` or equivalent, >= `SECRET_MIN_LENGTH`
  characters (enforced fail-fast by `validate_api_settings`, `config.py`).

## 3. Storage

- Native/dev: `backend/.env` (git-ignored, never committed — `.gitleaks.toml`/pre-push scan).
- Docker Compose: root `.env` / shell environment passed into `compose.yml`.
- k3d/k8s: a Kubernetes Secret, sealed with Sealed Secrets (never a plain `Secret` manifest
  committed to git) — restoring the Sealed Secrets key itself is a separate, already-
  established operator practice (the cluster-lifecycle scripts' own concern), out of scope
  here.
- Azure: a Container App secret (`secrag-cae`), set via `az containerapp secret set` (a write
  the orchestrator runs, never an agent). Never printed, never logged — `rag_app.keycheck`/
  `rag_app.keyrewrap` discipline (counts and roles only, never a key or fingerprint value).
- Per-user data keys: `user_keys.wrapped_key` (Postgres `bytea`), wrapped under the master
  key — never stored unwrapped at rest anywhere, including backups (ciphertext in a backup is
  only as readable as the master key that wraps the per-user keys, itself backed up
  separately per the runbook).

## 4. Rotation (`DATA_MASTER_KEY`)

This block does not invent a new rotation mechanism — it extends the EXISTING one
(`rag_app.keyrewrap`, T15.2.11/DEBT-041) to a multi-key-aware running app, closing the gap
where the running API previously could only ever hold ONE master key at a time (requiring a
hard maintenance-window cutover). The procedure, end to end:

1. **Before rotating:** set `DATA_MASTER_KEY_PREVIOUS` to the CURRENT (soon-to-be-old) key's
   value, in ADDITION to the unchanged `DATA_MASTER_KEY` — restart/redeploy so every replica's
   `crypto._master()` registry now lists both (still only one key, so this step alone changes
   nothing observable; it only prepares the registry for the swap in step 2). *(In practice,
   for a first rotation, steps 1 and 2's env changes are usually rolled out together — the
   registry tolerates either order: `MultiFernet` only requires that whichever key a given row
   is wrapped under is somewhere in the list.)*
2. **Flip the current key:** set `DATA_MASTER_KEY` to the NEW key, move the OLD key into
   `DATA_MASTER_KEY_PREVIOUS` (still listed — nothing is unreadable yet, every row is still
   wrapped under the old key). Restart/redeploy. The app keeps working: every NEW wrap uses
   the new key (`MultiFernet.encrypt` always picks the first/current key); every existing row
   still unwraps via the old key, now reached through the "previous" list instead of
   "current".
3. **Re-wrap every row:** run `python -m rag_app.keyrewrap rewrap` (operator CLI, owner DB
   connection, `--dry-run` first — see `keyrewrap.py`'s own module docstring for its
   all-or-nothing/idempotent/advisory-lock guarantees). This is the only step that actually
   CHANGES what any row is wrapped under; steps 1–2 only changed what the running app is
   willing to try.
4. **Verify:** confirm `rewrap()`'s own report (`N user_keys row(s)`, `M user_mfa row(s)`)
   matches the expected row counts, and that `rag_app.keycheck.check_master_key_fingerprint`
   reports `"match"` for the NEW key (the fingerprint flips to the new key inside the SAME
   transaction `rewrap()` commits).
5. **Drop the old key — a SEPARATE, deliberate operator action, never automatic.** Only once
   step 4 is confirmed (every row re-wrapped, no exceptions — `keyrewrap.py`'s all-or-nothing
   transaction already guarantees this was all-or-nothing, not partial), remove the old key
   from `DATA_MASTER_KEY_PREVIOUS` and restart/redeploy. Until this step runs, the old key
   stays listed and decrypt-capable — a genuinely unrewrapped row (which should not exist,
   given step 3's guarantee) would otherwise become permanently unreadable the moment the key
   is dropped. **Never** automate this step as part of `rewrap()` itself or any deploy
   pipeline — it is the one point in the whole procedure a human must explicitly confirm "yes,
   every row is accounted for" before an old key becomes unrecoverable.

HMAC secrets (`CSRF_SECRET`/`LOCKOUT_HMAC_SECRET`) rotate the same "new signs, old still
verifies for one rotation" way `CLIENT_IP_HMAC_KEYS` already documents (comma-separated,
current first) — no code change needed per-secret, only redeploying with the new
comma-separated value, then dropping the old entry once confident no in-flight token signed
under it is still outstanding (these are short-lived tokens, unlike the master key's
durable, indefinitely-outstanding wrapped data).

## 5. Destruction (crypto-erase)

Deleting a user's `user_keys` row makes every one of that user's `content_encrypted`/
`title_encrypted`/`summary_encrypted`/`StreamEvent.data` ciphertexts permanently
unrecoverable immediately — including any copy of the ciphertext lingering in a backup,
since the backup never contained the unwrapped data key in the clear either. Combined with
`rag_app.erasure`'s hard deletion, this is the defence-in-depth erasure path GDPR Article 17
relies on (`crypto.py`'s own module docstring; unchanged by this block). The master key
itself is never destroyed while any `user_keys` row it wraps still exists and is needed —
destroying the ONLY key able to unwrap a still-needed row is a data-loss bug, not a feature.

## 6. No-oversharing summary

- Master key: at most 2 live values cluster-wide during a rotation window (never per-replica
  drift — every replica reads the SAME `DATA_MASTER_KEY`/`DATA_MASTER_KEY_PREVIOUS` settings).
- Per-user data keys: exactly 1 per user, by construction, never shared between users, never
  logged, never returned by any API response.
- HMAC secrets: 1 each, never shared across CSRF/lockout/client-IP (domain separation).
