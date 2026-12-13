"""switches: emergency switches + feature rollout, one table (T15.14.1, block
15-switches-be)

Revision ID: 0018_switches
Revises: 0017_answer_cache_generation
Create Date: 2026-12-13

Written against `next`'s head at the time this block started (0017_answer_cache_generation);
the merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head
at merge time if another block has landed a migration there first -- never renumbered by
hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

See `rag_app.db.models.Switch`'s own docstring for the full shape/semantics (one table for
both the six emergency-switch categories and feature rollout -- the dormant-code cascade's
own follow-up note: "rollout rows live in the switches table").

**X3 purge step (erasure).** `admin_user_id` is a real FK to `users.id` -- same
"pseudonymise, keep the row" shape as `admin_actions`/`signup_invites` (0008/0013): the
purger's own batched, leaf-first purge step nulls it (see `rag_app.erasure.PURGE_STEPS`'
new `switches` entry, right after `admin_actions`'), never relying on the FK's own
`ON DELETE SET NULL` alone.

Grants (X4 migration map):
- `secrag_app`: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on
  every future table -- the admin API INSERTs/UPDATEs/DELETEs its own rows (set/clear a
  switch), so no narrowing here (unlike `mfa_lockouts`/`signup_invites`, which revoke
  DELETE -- this table's own "clear a switch" action genuinely deletes a row).
- `secrag_purger`: `SELECT, UPDATE (admin_user_id)` -- same triple-less grant as
  `admin_actions`' own purge-step grant (0008): the purge step only ever nulls the column
  and takes the row lock its `FOR UPDATE SKIP LOCKED` needs, never deletes a row.
- `secrag_backup`: already covered by its own `ALTER DEFAULT PRIVILEGES` (SELECT) -- no
  explicit grant needed, same as every table since 0005.

Downgrade: always safe -- switches/rollout state is pure operational state, nothing that
must outlive the table; DROP TABLE unconditionally (same reasoning as 0016's/0017's).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0018_switches"
down_revision: str | None = "0017_answer_cache_generation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

SWITCHES_TABLE = """
    CREATE TABLE switches (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        switch_id text NOT NULL UNIQUE,
        category text NOT NULL,
        mode text NOT NULL,
        percentage integer,
        groups jsonb,
        reason text,
        admin_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
        expires_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""

SWITCHES_CATEGORY_INDEX = "CREATE INDEX ix_switches_category ON switches (category)"
SWITCHES_ADMIN_USER_INDEX = "CREATE INDEX ix_switches_admin_user_id ON switches (admin_user_id)"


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
            "0018 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(SWITCHES_TABLE)
    op.execute(SWITCHES_CATEGORY_INDEX)
    op.execute(SWITCHES_ADMIN_USER_INDEX)
    op.execute("GRANT SELECT, UPDATE (admin_user_id) ON switches TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON switches FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS switches")
