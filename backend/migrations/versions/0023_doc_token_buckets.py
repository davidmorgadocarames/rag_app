"""doc_token_buckets: per-account, per-channel token bucket for document requests
(T17.3b.6, block docgen-bucket, dormant/X13)

Revision ID: 0023_doc_token_buckets
Revises: 0022_last_login
Create Date: 2026-12-16

Written against `next`'s head at the time this block started (0022_last_login); the merge
script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at merge
time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the previous
image never reads or writes it.

See `rag_app.quota.doc_bucket` for the full read/write shape. One row per (user, channel):

- `channel`: `'web'` or `'mcp'` -- two INDEPENDENT buckets per account, so a stolen MCP PAT (or
  a burst from the chat UI) can never drain the other channel's allowance (PARALLEL_PLAN's own
  "an empty MCP bucket leaves the web bucket intact" acceptance test).
- `capacity`/`refill_seconds`: admin-editable (default by account type, code constants in
  `rag_app.quota.doc_bucket`, never stored here until a row exists) -- a row persists whatever
  values it was created or last admin-edited with.
- `tokens`/`refill_anchor`: the lazy-refill state (`rag_app.quota.doc_bucket.consume`'s own
  docstring has the exact formula) -- refilled on READ, never by a cron/Job.

**X3 purge step (erasure).** `user_id` is a real, direct FK to `users.id` -- caught by the X3
name-based scan. `rag_app.erasure.PURGE_STEPS` carries an explicit leaf-first DELETE step (see
that module's new `doc_token_buckets` entry, right after `data_exports`) -- defence in depth
with the `ON DELETE CASCADE` below, same "still explicit" shape as `daily_token_budget`'s own
0010 step: a pure usage counter, never a security record, nothing to keep once the account is
gone.

Grants (X4 migration map):
- `secrag_app`: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on every
  future table -- `DELETE` is explicitly REVOKED here (same narrowing shape as 0013's
  `signup_invites`/0020's `data_exports`): the app only ever upserts its own/admin-edited rows
  (consume, admin override), it never deletes one -- the X3 purge step below is the only
  deleter.
- `secrag_purger`: `SELECT, DELETE, UPDATE (user_id)` -- same triple as `data_exports`' own
  0020 grant (the `UPDATE (user_id)` is for the row lock the purge step's
  `FOR UPDATE SKIP LOCKED` needs).
- `secrag_backup`: already covered by its own `ALTER DEFAULT PRIVILEGES` (SELECT) -- no
  explicit grant needed, same as every table since 0005.

Downgrade: always safe -- a token-bucket row is pure, reproducible operational state (worst
case, an account gets a fresh full bucket after a restore), never data that must outlive the
table; DROP TABLE unconditionally (same reasoning as 0010's `daily_token_budget`/0020's
`data_exports`).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0023_doc_token_buckets"
down_revision: str | None = "0022_last_login"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

DOC_TOKEN_BUCKETS_TABLE = """
    CREATE TABLE doc_token_buckets (
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        channel text NOT NULL CHECK (channel IN ('web', 'mcp')),
        capacity integer NOT NULL CHECK (capacity >= 0),
        refill_seconds integer NOT NULL CHECK (refill_seconds >= 1),
        tokens integer NOT NULL,
        refill_anchor timestamptz NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, channel)
    )"""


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
            "0023 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(DOC_TOKEN_BUCKETS_TABLE)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only
    # ever upserts its own/admin-edited rows, never deletes one -- the purger's X3 purge step
    # is the only deleter.
    op.execute("REVOKE DELETE ON doc_token_buckets FROM secrag_app")
    op.execute("GRANT SELECT, DELETE, UPDATE (user_id) ON doc_token_buckets TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON doc_token_buckets FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS doc_token_buckets")
