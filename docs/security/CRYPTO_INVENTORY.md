# SecRAG — Cryptographic inventory

> Block `asvs-crypto` (phase 15, DEC-156, ASVS V11.1.2). Every primitive, key and algorithm
> `backend/src` actually uses, by `file:line`, verified against the worktree at write time
> (never from memory — same discipline `docs/security/ASVS_L2_MATRIX.md` already follows).
> Kept honest by `backend/tests/security/test_crypto_inventory.py` (a drift test, scope
> `backend/src` only — see its own docstring for what it does and does not catch).

## 1. Master key (per-user key wrapping)

| Primitive | File:line | Key | Length | Holder | Purpose |
|---|---|---|---|---|---|
| `cryptography.fernet.MultiFernet` (AES-128-CBC + HMAC-SHA256, Fernet's own construction) | `crypto.py:45` | `DATA_MASTER_KEY` (current) + `DATA_MASTER_KEY_PREVIOUS` (old, decrypt-only, comma-separated) | 32 raw bytes (urlsafe-base64-encoded) per key | `.env` (native) / Azure Sealed Secret (k8s) / Container App secret (Azure CAE) — one shared value across every replica of one deployment | Wraps/unwraps every per-user data key (`crypto.wrap_key`/`unwrap_key`) and `UserMfa.secret_encrypted` |
| `cryptography.fernet.Fernet` (validation only, never used to encrypt/decrypt data) | `config.py:771`, `config.py:780` | same as above | same | same | Fail-fast start-up validation that `DATA_MASTER_KEY`/`DATA_MASTER_KEY_PREVIOUS` are well-formed Fernet keys |
| `cryptography.fernet.Fernet` | `keycheck.py:53` | `DATA_MASTER_KEY` (the CURRENT key only — the fingerprint check is deliberately single-key, see §4 of `KEY_MANAGEMENT.md`) | 32 raw bytes | same | `count_unreadable_keys`: R5-5 first-boot scan, proves every existing `user_keys` row unwraps before the fingerprint is ever stored |
| `cryptography.fernet.Fernet` | `keyrewrap.py:102` | `OLD_DATA_MASTER_KEY` / `NEW_DATA_MASTER_KEY` (operator-supplied, two SEPARATE env vars, never the app's own `DATA_MASTER_KEY*` settings) | 32 raw bytes each | operator's own shell, for the duration of one offline rotation run only | `rag_app.keyrewrap`'s own re-wrap of every `user_keys`/`user_mfa` row |
| `hmac.new(..., hashlib.sha256)` | `keycheck.py:48` | the CURRENT master key's 32 raw bytes | 256-bit output | n/a (derived, not stored) | Master-key fingerprint (`fingerprint()`) — a key check value, never reversible to the key |

## 2. Per-user data keys (content encryption)

| Primitive | File:line | Key | Length | Holder | Purpose |
|---|---|---|---|---|---|
| `cryptography.fernet.Fernet` | `crypto.py:65`, `crypto.py:69` | one fresh, random Fernet key per user (`generate_user_key`), stored WRAPPED (see §1) in `user_keys.wrapped_key` | 32 raw bytes | `user_keys` table, one row per user, wrapped — never stored in plaintext anywhere | `encrypt`/`decrypt`: `Message.content_encrypted`, `Conversation` title, `StreamEvent.data` (block asvs-crypto widened this to cover the streaming-v2 dormant feature, see §6), MFA secret (`UserMfa.secret_encrypted`, wrapped by the MASTER key instead — see §1) |
| `cryptography.fernet.Fernet` | `devtools/backup_drill.py:33,42,51` | a throwaway key generated inline, never persisted outside the drill's own disposable database | 32 raw bytes | process memory only, for the duration of one `backup_drill` CLI run | Dev-only restore-drill tool that proves a restored backup's ciphertext is still readable — never reachable from the running API |
| `cryptography.fernet.Fernet` | `privacy/export.py:316,317,362,413` | the SAME per-user data key as the row above (`_user_key`/`unwrap_key`) | 32 raw bytes | same as the per-user key above | GDPR data-export: encrypts the export ZIP and its one-time download token |

## 3. HMAC secrets (deliberately separate, never shared — see §3 of the ADR)

| Primitive | File:line | Key (setting) | Purpose |
|---|---|---|---|
| `hmac.new(..., hashlib.sha256)` | `audit.py:134` | `LOCKOUT_HMAC_SECRET` (reused here — both are "derive a one-way, per-identity audit/lockout key", not unrelated security boundaries) | `ip_hmac`: audit-log IP hashing, never the raw IP |
| `hmac.new(..., hashlib.sha256)` | `client_ip.py:49` | `CLIENT_IP_HMAC_KEYS` (comma-separated, current key first — rotation-ready) | Signs/verifies the BFF's `X-SecRAG-Client-IP` header |
| `hmac.new(..., hashlib.sha256)` | `csrf.py:38` | `CSRF_SECRET` | Double-submit CSRF token, bound to the session id |
| `hmac.new(..., hashlib.sha256)` | `lockout.py:65` | `LOCKOUT_HMAC_SECRET` | Per-account lockout counter key, keyed by email (never the email itself) |
| `hmac.new(..., hashlib.sha256)` | `email_abuse.py:102` | an in-process, randomly generated 256-bit salt (`secrets.token_bytes(32)`, `email_abuse.py:95` — never a setting, never persisted) | Hashes a recipient address for the per-process abuse-rate bucket |
| `hashlib.sha256` (key derivation, `sso/state.py:26`) + `hmac.new(..., hashlib.sha256)` (`sso/state.py:33,44`) | `sso/state.py` | `DATA_MASTER_KEY`, domain-separated with a fixed label before use — never the master key's own bytes directly | Signs/verifies the short-lived, HttpOnly SSO login-attempt cookie (OAuth `state` + PKCE verifier + OIDC `nonce`) carried between `/auth/sso/login` and `/auth/sso/callback`; no server-side storage |

`CSRF_SECRET`, `LOCKOUT_HMAC_SECRET` and `CLIENT_IP_HMAC_KEYS` are three DIFFERENT settings
on purpose (domain separation between unrelated security boundaries — see
`config.py:456`'s own comment) — "one place" (this block's title) means one shared
**algorithm** choice (HMAC-SHA256) and one documented **convention** (current key first,
comma-separated, for whichever of these ever needs rotation), never one shared secret
across them. See the ADR's §3 for the full resolution of this ambiguity.

## 4. Password hashing

| Primitive | File:line | Purpose |
|---|---|---|
| `argon2.PasswordHasher` (argon2id, library defaults: time_cost=3, memory_cost=65536 KiB, parallelism=4) | `security.py:22` | `hash_password`/`verify_password`; `dummy_password_hash` (T12.4.1, constant-time login) |

`security.py`'s `maybe_rehash_password` (block asvs-crypto) calls `PasswordHasher.
check_needs_rehash` on every successful login (`api/auth.py`'s `login()`, success path
only) and re-hashes in place when the stored hash's own embedded parameters no longer match
`_hasher`'s current ones — the crypto-agility mechanism for this primitive (ASVS V11.2.2).

## 5. Other hashes (SHA-256, non-key-derivation uses)

| Primitive | File:line | Purpose | Reversible to a secret? |
|---|---|---|---|
| `hashlib.sha256` | `agents/graph.py:82` | Draft-content hash for an internal dedup/cache key | no — content hash only |
| `hashlib.sha256` | `cache.py:207`, `cache.py:245` | Answer-cache key material (chunk content hash, overall cache key) | no |
| `hashlib.sha256` | `eval/gate.py:769` | Eval-fixture cache key | no |
| `hashlib.sha256` | `generation.py:209` | System-prompt version tag (cache invalidation on prompt change) | no |
| `hashlib.sha256` | `guardrails.py:293` | Guardrail-content hash | no |
| `hashlib.sha256` | `security.py:47` | `hash_token`: stores a hash of verification/reset/session tokens, never the raw token | no (one-way; the token itself is the secret) |
| `hashlib.sha256` | `security_signoff.py:65` | Sign-off source digest (audit trail, not a secret) | no |
| `hashlib.sha256` | `rollout.py:249` | Deterministic per-user rollout-percentage bucketing (`sha256(f"{feature_id}:{user_id}") % 100`) — never a secret, never reversed to anything sensitive | no |
| `hashlib.sha256` | `eval/validate_groundedness.py:141,142` | Provenance fingerprint for a judge-validation report (verifier prompt text, labels-file bytes) — proves which prompt/labels build a report was produced against, not a secret | no |
| `hashlib.sha256` | `sso/oidc.py:47` | PKCE `code_challenge` (RFC 7636 S256): a one-way transform of the random verifier below, sent to the IdP on `/auth/sso/login` | no — the verifier itself, never sent until the token exchange, is the secret |
| `hashlib.sha256` | `models_catalog/exam_gate.py:107` | Candidate-exam results-directory name (`_candidate_results_dir`): 12 hex chars of the raw model id's own hash, appended to the sanitised slug so two ids never collide on one directory — a non-security cache/directory-naming key, not a secret and never reversed | no |

## 6. CSPRNG token generation (`secrets` module)

| Call | File:line | Purpose | Bits |
|---|---|---|---|
| `secrets.token_urlsafe(32)` | `sessions.py:141` | Session id | 256 |
| `secrets.token_urlsafe(32)` | `security.py:42` | Email verification / password-reset token | 256 |
| `secrets.token_hex(16)` | `security.py:37` | `dummy_password_hash`'s never-issued password suffix (not a secret itself) | 128 |
| `secrets.token_hex(16)` | `config.py:605` | `canary_token` default (`Settings`, dev-only guard) | 128 |
| `secrets.token_bytes(32)` | `email_abuse.py:95` | Per-process HMAC salt for recipient hashing (§3) | 256 |
| `secrets.token_urlsafe(...)` / `secrets.token_hex(...)` | `admin.py:129`, `devtools/erasure_scale.py`, `devtools/negative_control.py` | Demo-account password; dev-only load-test/negative-control tool fixtures (throwaway emails, db names, in-process secrets for an isolated test database) — never reachable from the running API | n/a |
| `secrets.token_urlsafe(32)` | `api/sso.py:76,77` | OAuth `state` parameter and OIDC `nonce`, generated fresh on every `/auth/sso/login` call | 256 each |
| `secrets.token_urlsafe(PKCE_VERIFIER_BYTES)` | `sso/oidc.py:46` | PKCE code verifier (RFC 7636); `PKCE_VERIFIER_BYTES` is sized so the resulting base64url string meets the spec's 43-128 character range | n/a (byte count, not a fixed bit width) |

**Not covered by the drift test's regex scan (documented limitation, see the ADR):**
`mfa.py`'s `pyotp.random_base32()` (TOTP secret, 160 bits) and `secrets.choice` (MFA
recovery codes, `mfa.py:212`) are real CSPRNG/crypto primitives this inventory still lists
for completeness, but the automated scan only matches the literal `Fernet`, `MultiFernet`,
`hmac.new`, `hashlib.sha256`/`sha1`/`md5`, `PasswordHasher` and `secrets.token_*` call
shapes named in the plan — a different primitive name slipping in unlisted would not be
caught automatically; a human review at the next `asvs`-leaf re-score closes that gap.

| Primitive | File:line | Purpose | Bits |
|---|---|---|---|
| `pyotp.random_base32()` | `mfa.py:160` | TOTP secret generation | 160 |
| `secrets.choice` (over a fixed alphabet) | `mfa.py:212` | MFA recovery-code generation | n/a (alphabet-bounded, not raw bits) |

## 7. TLS (out of this block's runtime scope, listed for completeness)

| Primitive | Where | Status |
|---|---|---|
| TLS 1.2+ (reverse proxy termination) | Docker Compose (16a) / k3d ingress (16a after k8s HTTPS, DEC-156 Q4) | Scoped to block `asvs-internal-tls`; not implemented by `asvs-crypto` |
