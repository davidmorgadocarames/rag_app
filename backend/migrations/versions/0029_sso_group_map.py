"""sso_group_department_map + sso_identities: one table mapping an
IdP group claim value to a department id, and one table linking a stable (issuer, subject)
OIDC identity to a local account.

Revision ID: 0029_sso_group_map
Revises: 0028_jobs
Create Date: 2026-12-23

Written against the integration branch's head at the time this work started
(0024_departments); renumbered onto the migration already at the branch's ACTUAL head at this
merge, since another migration landed a sibling head with the same file number first -- the
merge tooling's own renumbering algorithm, run by hand at merge time, never mid-block.
Renumbered again (0027 -> 0029) at a later update-merge: the integration branch had landed
two more migrations at the 0027 slot in the meantime (`0027_audit_event_dedup`, then
`0028_jobs`), so this file now follows `0028_jobs` instead, again to keep a single head.

Expand-only: two brand-new tables, no change to any existing column (deliberately NOT a new
column on `users` -- see `rag_app.db.models.SsoIdentity`'s own docstring for why); the
previous image never reads or writes either. The SSO login/callback routes that read/write
them ship dormant (not mounted in the normal shape) -- both tables can exist, and an admin
can populate the mapping table, long before the feature is actually reachable.

`sso_group_department_map` carries no user-linked column (same reasoning as `departments`
itself): no purger grant, no erasure purge step. `sso_identities.user_id` IS a real FK to
`users.id` (`ON DELETE CASCADE`) and has its own explicit erasure purge-step entry (leaf-
first, before `users`, same shape as `user_departments`); the app itself INSERTs a
`sso_identities` row on first login and UPDATEs its `department_id` on every later one (the
department re-resolution this feature's login path does on every login), but never deletes
one itself, so `DELETE` is narrowed away from `secrag_app` and granted only to
`secrag_purger` (same shape as `data_exports`/`doc_token_buckets`)."""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0029_sso_group_map"
down_revision: str | None = "0028_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

SSO_GROUP_DEPARTMENT_MAP_TABLE = """
    CREATE TABLE sso_group_department_map (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        group_value text NOT NULL UNIQUE,
        department_id uuid NOT NULL REFERENCES departments (id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now()
    )"""

SSO_IDENTITIES_TABLE = """
    CREATE TABLE sso_identities (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,
        issuer text NOT NULL,
        subject text NOT NULL,
        -- The one department SSO itself last granted this account, re-resolved
        -- from the IdP's own group claim on EVERY login -- NULL ON DELETE so removing the
        -- department never blocks removing the identity link or the department row itself;
        -- never NOT NULL (a department can be removed by an admin at any time).
        department_id uuid REFERENCES departments (id) ON DELETE SET NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (issuer, subject)
    )"""

REFUSE_DOWNGRADE_SQL = """
    SELECT
        EXISTS (SELECT 1 FROM sso_group_department_map)
        OR EXISTS (SELECT 1 FROM sso_identities)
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
            "0029 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(SSO_GROUP_DEPARTMENT_MAP_TABLE)
    op.execute(SSO_IDENTITIES_TABLE)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only
    # ever inserts a sso_identities row, never deletes one -- the purger's X3 purge step is
    # the only deleter.
    op.execute("REVOKE DELETE ON sso_identities FROM secrag_app")
    op.execute("GRANT SELECT, DELETE, UPDATE (id) ON sso_identities TO secrag_purger")


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0029: an admin has already configured a group->department"
            " mapping or at least one SSO account exists. The downgrade is not a rollback"
            " path once such data exists -- roll back images instead (ADR phase 11, Rollback)."
        )
    op.execute("REVOKE ALL ON sso_identities FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS sso_identities")
    op.execute("DROP TABLE IF EXISTS sso_group_department_map")
