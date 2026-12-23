"""sso_group_department_map + sso_identities: one table mapping an
IdP group claim value to a department id, and one table linking a stable (issuer, subject)
OIDC identity to a local account.

Revision ID: 0025_sso_group_map
Revises: 0024_departments
Create Date: 2026-12-23

Written against the integration branch's head at the time this work started
(0024_departments); the merge tooling renumbers this onto the branch's ACTUAL head at merge
time if something else has landed a migration there first -- never renumbered by hand.

Expand-only: two brand-new tables, no change to any existing column (deliberately NOT a new
column on `users` -- see `rag_app.db.models.SsoIdentity`'s own docstring for why); the
previous image never reads or writes either. The SSO login/callback routes that read/write
them ship dormant (not mounted in the normal shape) -- both tables can exist, and an admin
can populate the mapping table, long before the feature is actually reachable.

`sso_group_department_map` carries no user-linked column (same reasoning as `departments`
itself): no purger grant, no erasure purge step. `sso_identities.user_id` IS a real FK to
`users.id` (`ON DELETE CASCADE`) -- no explicit erasure purge-step entry yet (a follow-up;
the CASCADE alone already makes a stray row impossible)."""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0025_sso_group_map"
down_revision: str | None = "0024_departments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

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
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (issuer, subject)
    )"""

REFUSE_DOWNGRADE_SQL = """
    SELECT
        EXISTS (SELECT 1 FROM sso_group_department_map)
        OR EXISTS (SELECT 1 FROM sso_identities)
"""


def upgrade() -> None:
    op.execute(SSO_GROUP_DEPARTMENT_MAP_TABLE)
    op.execute(SSO_IDENTITIES_TABLE)


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0025: an admin has already configured a group->department"
            " mapping or at least one SSO account exists. The downgrade is not a rollback"
            " path once such data exists -- roll back images instead (ADR phase 11, Rollback)."
        )
    op.execute("DROP TABLE IF EXISTS sso_identities")
    op.execute("DROP TABLE IF EXISTS sso_group_department_map")
