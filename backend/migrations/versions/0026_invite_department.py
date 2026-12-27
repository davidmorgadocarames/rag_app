"""signup_invites.department_id (the department an admin chooses when creating an invite).

Revision ID: 0026_invite_department
Revises: 0025_conversation_model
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
exist before today) -- ONE rule, applied the same way whatever the row's own state (open,
redeemed, revoked or expired): every pre-existing row gets the placeholder (`is_demo`)
department, nothing else. No row is revoked by this migration, and no department is ever
derived from the creating admin's own membership -- an admin never chose a department for an
invite that predates this column, so this migration never grants one on their behalf; the
placeholder is least-privilege (grants no membership the admin did not choose) and fully
reversible by `downgrade` (plain `DROP COLUMN`, no revoked_at it would need to undo). A
still-open, pre-existing invite therefore keeps working exactly as before -- redeeming it
now simply lands the new account in the placeholder department, same as today's dev-only
open-signup path; the issuing admin can move that account to a real department afterwards
through the normal admin flow.

No existing index/grant needs to change (secrag_app already has full CRUD on `signup_invites`
from 0013, table-level, which covers a new column too; secrag_purger's grant is unrelated to
this column).

Downgrade: plain `DROP COLUMN` -- nothing else in the schema depends on this column existing,
and no row gains or loses access by its removal (the backfill above never touches
`revoked_at`, so there is nothing destructive for downgrade to reverse).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_invite_department"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ADD_COLUMN_SQL = (
    "ALTER TABLE signup_invites ADD COLUMN department_id uuid REFERENCES departments (id)"
)
INDEX_SQL = "CREATE INDEX ix_signup_invites_department_id ON signup_invites (department_id)"

# Idempotent (`WHERE department_id IS NULL`): every pre-existing row, open or closed, gets
# the placeholder -- no revoke, no attempt to derive a real department from the admin who
# created it. A plain module-level string, passed straight to `op.execute` (no `sqlalchemy.
# text()` wrapper -- that call would make the argument statically unresolvable to
# `scripts/ci/migration_guard.py`'s own fail-closed check, same resolver ADD_COLUMN_SQL/
# INDEX_SQL already rely on) and kept directly in `upgrade()`, not a module-level helper
# function, so the guard's static walk of `upgrade()` actually sees it (the guard only
# walks `upgrade()` itself, not calls it makes to other module-level functions -- a real
# blind spot, tracked as a follow-up for the guard's own owner, not fixed here).
_BACKFILL_SQL = """
    UPDATE signup_invites
       SET department_id = (SELECT id FROM departments WHERE is_demo LIMIT 1)
     WHERE department_id IS NULL
"""


def upgrade() -> None:
    op.execute(ADD_COLUMN_SQL)
    op.execute(INDEX_SQL)
    op.execute(_BACKFILL_SQL)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_signup_invites_department_id")
    op.execute("ALTER TABLE signup_invites DROP COLUMN IF EXISTS department_id")
