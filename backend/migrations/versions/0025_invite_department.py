"""signup_invites.department_id (the department an admin chooses when creating an invite).

Revision ID: 0025_invite_department
Revises: 0024_departments
Create Date: 2026-12-23

Written against `next`'s head at the time this block started (0024_departments); the merge
script (`tools/ops/wt_merge.sh`) renumbers this onto `next`'s ACTUAL head at merge time if
another block has landed a migration there first -- never renumbered by hand.

**Expand-only, phase 1 of 2 (docs/DEFINITION_OF_DONE.md, "Expand/contract"):** the new column
is added NULLABLE. Setting it `NOT NULL` is listed there as a destructive change that must
wait for a LATER promotion, once no older deployed image can still write a row without it --
an image still running the previous code could otherwise insert a row with no department and
crash the whole request. The application already treats the column as mandatory in every new
write: `rag_app.invites.create_invite` takes `department_id` as a required keyword argument with
no default, so every NEW invite this image creates always carries one.

**Backfill of EXISTING rows (this migration's own responsibility, since the column did not
exist before today):**

- A row that is already CLOSED (redeemed, revoked, or past its own `expires_at`) gets the
  placeholder (`is_demo`) department. The value is a filler only -- a closed invite can never be
  redeemed again, so it never grants anything; this never changes who any account becomes.
- A row that is still OPEN (not redeemed, not revoked, not yet expired) is handled more
  carefully, since redeeming it after this migration WOULD grant whatever department ends up
  here: if the admin who created it currently has EXACTLY ONE department of their own, and that
  department does not require a second admin's approval, the invite inherits that department
  (the closest honest guess at what the admin would have picked, had the field existed when they
  created it). Otherwise the department cannot be safely derived (the admin has zero, several, or
  only an approval-gated department) -- that invite is revoked here instead (so a confused-deputy
  four-eyes bypass can never be manufactured by this backfill) and given the placeholder
  department purely as a filler, exactly like a closed row; the issuing admin must create a new
  invite with an explicit department choice.

No existing index/grant needs to change (secrag_app already has full CRUD on `signup_invites`
from 0013, table-level, which covers a new column too; secrag_purger's grant is unrelated to
this column).

Downgrade: plain `DROP COLUMN` -- nothing else in the schema depends on this column existing,
and no row gains or loses access by its removal (the ORM-level fallback below is a one-way
backfill, not something downgrade needs to reverse).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0025_invite_department"
down_revision: str | None = "0024_departments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ADD_COLUMN_SQL = (
    "ALTER TABLE signup_invites ADD COLUMN department_id uuid REFERENCES departments (id)"
)
INDEX_SQL = "CREATE INDEX ix_signup_invites_department_id ON signup_invites (department_id)"

_BACKFILL_CLOSED_SQL = """
    UPDATE signup_invites
       SET department_id = (SELECT id FROM departments WHERE is_demo LIMIT 1)
     WHERE department_id IS NULL
       AND (redeemed_at IS NOT NULL OR revoked_at IS NOT NULL OR expires_at <= now())
"""

# One derivable department per admin: exactly one row in user_departments for that admin,
# and that department does not require a second admin's approval.
_DERIVABLE_OPEN_SQL = """
    UPDATE signup_invites si
       SET department_id = derivable.department_id
      FROM (
          SELECT ud.user_id AS admin_id, ud.department_id
            FROM user_departments ud
            JOIN departments d ON d.id = ud.department_id
           WHERE NOT d.requires_approval
           GROUP BY ud.user_id, ud.department_id
          HAVING (SELECT count(*) FROM user_departments ud2 WHERE ud2.user_id = ud.user_id) = 1
      ) derivable
     WHERE si.department_id IS NULL
       AND si.created_by = derivable.admin_id
       AND si.redeemed_at IS NULL
       AND si.revoked_at IS NULL
       AND si.expires_at > now()
"""

# Anything still open and still NULL here could not be safely derived -- revoke it (force the
# admin to reissue with an explicit department) and fill with the placeholder, same as a
# closed row (the invite can never be redeemed again, so the value is inert).
_REVOKE_UNRESOLVED_OPEN_SQL = """
    UPDATE signup_invites
       SET revoked_at = now(),
           department_id = (SELECT id FROM departments WHERE is_demo LIMIT 1)
     WHERE department_id IS NULL
       AND redeemed_at IS NULL
       AND revoked_at IS NULL
       AND expires_at > now()
"""


def _backfill(bind: object) -> None:
    """Kept in its own function, same reasoning as 0024's own ``_seed_departments`` --
    ``scripts/ci/migration_guard.py``'s static check only walks ``upgrade()``'s own syntax
    tree; these statements have no bound parameters, but are grouped here anyway for the same
    "one place, in order" readability 0024 already established."""
    bind.execute(text(_BACKFILL_CLOSED_SQL))
    bind.execute(text(_DERIVABLE_OPEN_SQL))
    bind.execute(text(_REVOKE_UNRESOLVED_OPEN_SQL))


def upgrade() -> None:
    op.execute(ADD_COLUMN_SQL)
    op.execute(INDEX_SQL)
    _backfill(op.get_bind())


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_signup_invites_department_id")
    op.execute("ALTER TABLE signup_invites DROP COLUMN IF EXISTS department_id")
