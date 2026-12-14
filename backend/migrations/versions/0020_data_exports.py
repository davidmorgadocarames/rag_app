"""data_exports: GDPR/UK GDPR arts. 15+20 "export my data" (T15.19.1, block dsar-export)

Revision ID: 0020_data_exports
Revises: 0019_corpus_versions
Create Date: 2026-12-14

Written against `next`'s head at the time this block started (0019_corpus_versions); the merge
script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at merge time
if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the previous
image never reads or writes it.

See `rag_app.privacy.export` for the full read/write shape. One row per export request/run:

- `status`: `pending` (requested, MFA just proven) -> `running` (background job picked it up)
  -> `done` | `failed`.
- `download_token_hash`/`download_token_encrypted`: the one-use download token. Only the SHA-256
  hash is used to VERIFY a presented token (same discipline as every other single-use token in
  this codebase -- `rag_app.security.hash_token`, same atomic one-use `UPDATE ... RETURNING`
  shape as `rag_app.invites.redeem_invite`, X10); `download_token_encrypted` is the SAME raw
  token, Fernet-encrypted with the OWNER's own per-user data key (never the master key alone --
  same wrapping discipline as `messages.content_encrypted`) so the status endpoint can decrypt
  and show it back to the legitimate owner while it is still live, without ever persisting the
  plaintext. A stolen row of this table yields neither the plaintext token (needs the user's own
  data key, itself wrapped by `DATA_MASTER_KEY`) nor a working one via the hash alone.
- `file_encrypted`: the built ZIP, Fernet-encrypted with the same per-user key (crypto-shredded
  the moment `user_keys` is deleted, same as every other personal-data column in this schema) --
  nulled out by the download endpoint in the SAME transaction that consumes the token (bounds how
  long the ciphertext blob sits in the table at all), and opportunistically by the next request
  from the same user if a previous export expired unclaimed (documented residual in the block
  report: no dedicated age-based sweep Job for this table in this version).

**X3 purge step (erasure).** `user_id` is a real, direct FK to `users.id` -- caught by the X3
name-based scan (`user_id`). `rag_app.erasure.PURGE_STEPS` carries an explicit leaf-first DELETE
step (see that module's own new `data_exports` entry, right before `users`) -- defence in depth
with the `ON DELETE CASCADE` below, same "still explicit" shape as `sessions`/`user_mfa`/
`mfa_lockouts` (0006/0007/0016), never a reliance on the cascade alone.

Grants (X4 migration map):
- `secrag_app`: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on every
  future table -- `DELETE` is explicitly REVOKED here (same narrowing shape as 0013's
  `signup_invites`/0016's `mfa_lockouts`): the app only ever INSERTs a new request, UPDATEs its
  own row's status/blob/token columns -- it never deletes a row; the X3 purge step below is the
  only deleter.
- `secrag_purger`: `SELECT, DELETE, UPDATE (id)` -- same triple as `sessions`' own 0006 grant (the
  `UPDATE (id)` is for the row lock the purge step's `FOR UPDATE SKIP LOCKED` needs).
- `secrag_backup`: already covered by its own `ALTER DEFAULT PRIVILEGES` (SELECT) -- no explicit
  grant needed, same as every table since 0005.

Downgrade: always safe -- an export request/blob is reproducible, disposable operational state
(the user can simply request another one), never data that must outlive the table; DROP TABLE
unconditionally (same reasoning as 0016's/0018's).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0020_data_exports"
down_revision: str | None = "0019_corpus_versions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

DATA_EXPORTS_TABLE = """
    CREATE TABLE data_exports (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        status text NOT NULL DEFAULT 'pending'
            CHECK (status IN ('pending', 'running', 'done', 'failed')),
        requested_at timestamptz NOT NULL DEFAULT now(),
        completed_at timestamptz,
        expires_at timestamptz,
        download_token_hash text UNIQUE,
        download_token_encrypted bytea,
        downloaded_at timestamptz,
        file_encrypted bytea,
        error text,
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""

DATA_EXPORTS_USER_INDEX = "CREATE INDEX ix_data_exports_user_id ON data_exports (user_id)"


def _require_roles() -> None:
    bind = op.get_bind()
    present = set(
        bind.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:names)"),
            {"names": list(REQUIRED_ROLES)},
        ).scalars()
    )
    missing = [r for r in REQUIRED_ROLES if r not in present]
    if missing:
        raise RuntimeError(
            "0020 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(DATA_EXPORTS_TABLE)
    op.execute(DATA_EXPORTS_USER_INDEX)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only ever
    # inserts/updates its own rows, never deletes one -- the purger's X3 purge step is the only
    # deleter.
    op.execute("REVOKE DELETE ON data_exports FROM secrag_app")
    op.execute("GRANT SELECT, DELETE, UPDATE (id) ON data_exports TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON data_exports FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS data_exports")
