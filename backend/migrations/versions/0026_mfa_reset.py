"""mfa_reset_requests + sessions.evicted_other_on_create (ASVS V6.4.4/V7.1.2): the
admin-assisted lost-MFA-factor reset workflow table and the concurrent-session-cap
eviction notice column.

Revision ID: 0026_mfa_reset
Revises: 0025_conversation_model
Create Date: 2026-12-25

Written against `next`'s head at the time this migration was created
(0025_conversation_model); the merge tooling renumbers this onto `next`'s ACTUAL head at
merge time if another change has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table and one new
column (boolean, ``DEFAULT false``) on an existing table -- no existing column changes shape,
the previous image never reads or writes either.

**mfa_reset_requests (ASVS V6.4.4):** the admin-assisted lost-MFA-factor reset workflow
object -- see ``rag_app.db.models.MfaResetRequest``'s own docstring for the state machine
and why ``target_user_id`` cascades while the two admin-id columns are ``SET NULL``.

**sessions.evicted_other_on_create (ASVS V7.1.2):** one boolean per session row, ``DEFAULT
false`` -- a pre-existing session backfills to ``false`` (it was never created by an
eviction-causing login), never NULL.

Grants (X4 migration map):
- ``secrag_app``: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on
  every future table and every future column of an existing one -- no explicit grant needed,
  same as `switches` (0018)/`departments` (0024).
- ``secrag_purger``: ``SELECT, DELETE, UPDATE (target_user_id)`` on ``mfa_reset_requests`` --
  the X3 purge step only deletes rows (never pseudonymises), the ``UPDATE`` is for the row
  lock ``FOR UPDATE SKIP LOCKED`` takes (same shape as ``department_grants_pending``'s 0024
  grant). The new ``sessions`` column needs no new grant -- ``secrag_purger``'s existing
  table-level grant already covers it.

Downgrade refuses once any ``mfa_reset_requests`` row still exists (the row IS the audit
trail of what was requested, approved or executed -- same discipline as 0024's
non-demo-department-assignment refusal) or any session has ``evicted_other_on_create`` set.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0026_mfa_reset"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

MFA_RESET_REQUESTS_TABLE = """
    CREATE TABLE mfa_reset_requests (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        target_user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        requesting_admin_id uuid REFERENCES users (id) ON DELETE SET NULL,
        approving_admin_id uuid REFERENCES users (id) ON DELETE SET NULL,
        status text NOT NULL,
        requested_at timestamptz NOT NULL DEFAULT now(),
        approved_at timestamptz,
        executes_at timestamptz,
        executed_at timestamptz
    )"""

TARGET_INDEX = (
    "CREATE INDEX ix_mfa_reset_requests_target_user_id ON mfa_reset_requests (target_user_id)"
)
STATUS_INDEX = "CREATE INDEX ix_mfa_reset_requests_status ON mfa_reset_requests (status)"

# DA review fix (concurrent double-create): `create_request`'s own existing-open-request
# check is a plain SELECT, not a row lock -- two genuinely concurrent transactions could
# both pass it before either commits. This partial unique index is the real guard (DB-level,
# not application-level): at most one OPEN (awaiting_approval/waiting) row per target,
# whatever the application race looks like. `create_request` maps the resulting
# `IntegrityError` to the same `OpenRequestExists` the sequential check already raises.
OPEN_STATUS_UNIQUE_INDEX = (
    "CREATE UNIQUE INDEX ux_mfa_reset_requests_target_open ON mfa_reset_requests"
    " (target_user_id) WHERE status IN ('awaiting_approval', 'waiting')"
)

SESSIONS_EVICTED_COLUMN = (
    "ALTER TABLE sessions ADD COLUMN evicted_other_on_create boolean NOT NULL DEFAULT false"
)

REFUSE_DOWNGRADE_SQL = """
    SELECT
        EXISTS (SELECT 1 FROM mfa_reset_requests)
        OR EXISTS (SELECT 1 FROM sessions WHERE evicted_other_on_create)
"""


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
            "0026 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()

    op.execute(MFA_RESET_REQUESTS_TABLE)
    op.execute(TARGET_INDEX)
    op.execute(STATUS_INDEX)
    op.execute(OPEN_STATUS_UNIQUE_INDEX)
    op.execute(SESSIONS_EVICTED_COLUMN)

    # UPDATE (target_user_id) is required IN ADDITION to SELECT/DELETE -- the X3 purge
    # step's own `FOR UPDATE SKIP LOCKED` row-locking needs UPDATE privilege on at least one
    # column, same as department_grants_pending's (0024) own grant.
    op.execute(
        "GRANT SELECT, DELETE, UPDATE (target_user_id) ON mfa_reset_requests TO secrag_purger"
    )


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0026: a mfa_reset_requests row or a session evicted by the"
            " concurrent-session cap exists. The downgrade is not a rollback path once such"
            " data exists — roll back images instead (ADR phase 11, Rollback)."
        )

    op.execute("REVOKE ALL ON mfa_reset_requests FROM secrag_purger")
    op.execute("ALTER TABLE sessions DROP COLUMN evicted_other_on_create")
    op.execute("DROP TABLE IF EXISTS mfa_reset_requests")
