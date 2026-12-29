"""role_registry: role-instance heartbeat table (T16.8.1a, block 16b-roles-be)

Revision ID: 0028_role_registry
Revises: 0027_jobs
Create Date: 2026-12-29

Written against `next`'s head at the time this block started (0027_jobs); the merge
script renumbers this file at merge time (DEC-075) -- never done by hand ahead of that.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

**Why (T16.8.1a).** Each role instance (`ROLE=api|worker|all`, `rag_app.settings.roles`)
periodically heartbeats `{role, version, model(s), declared hardware}` to this small
registry table, read later by the admin panel (T16.8.7, dormant until launched) and the
topology map (T16.8.10). One row per running PROCESS (`instance_id`, generated once at
process startup, never reused across a restart) rather than per logical role, so a `worker`
scaled to N replicas shows N live rows -- staleness is decided purely by `last_seen_at`
(same "the row's own timestamp decides staleness, nothing external" shape 17-D1's own
job leases already use), never by any external signal. A row that stops being heartbeated
(the process died or was scaled down) is simply stale and filtered out by the reader's own
`stale_after` cutoff -- this migration does not prune rows; a stale row is informational
garbage, not a security or correctness problem, so no periodic-purge job is required for
T16.8.1a's own done-when (a follow-up for 16b-admin-hw/16b-topo, if the table ever grows
large enough to matter in practice, which a one-row-per-process table running on a handful
of instances will not).

Not user-linked (no `user_id`/FK to `users`): operational metadata about a server process,
never a single user's data -- no X3 purge step, no per-user encryption.

Grants (X4 migration map): `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives
`secrag_app` full CRUD and `secrag_backup` read-only SELECT on every future table -- no
extra grant needed, same as every table since 0005 with nothing narrower than the default.

Downgrade: always safe -- a heartbeat row is reproducible, ephemeral process state (lost on
rollback, recreated on the next heartbeat tick); DROP TABLE unconditionally.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0028_role_registry"
down_revision: str | None = "0027_jobs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ROLE_REGISTRY_TABLE = """
    CREATE TABLE role_heartbeats (
        instance_id uuid PRIMARY KEY,
        role text NOT NULL CHECK (role IN ('api', 'worker', 'all')),
        version text NOT NULL,
        models jsonb NOT NULL DEFAULT '[]'::jsonb,
        hardware jsonb NOT NULL DEFAULT '{}'::jsonb,
        started_at timestamptz NOT NULL DEFAULT now(),
        last_seen_at timestamptz NOT NULL DEFAULT now()
    )"""

# Readers (admin panel, topology map) filter by `role` and by a `last_seen_at` staleness
# cutoff -- both columns are queried together, never `role` alone (a handful of rows total
# makes a composite index unnecessary in practice, but this keeps the staleness scan cheap
# as the instance count grows with worker replicas).
ROLE_REGISTRY_INDEX = (
    "CREATE INDEX ix_role_heartbeats_last_seen_at ON role_heartbeats (last_seen_at)"
)


def upgrade() -> None:
    op.execute(ROLE_REGISTRY_TABLE)
    op.execute(ROLE_REGISTRY_INDEX)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS role_heartbeats")
