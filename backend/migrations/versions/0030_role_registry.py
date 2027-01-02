"""role_registry: role-instance heartbeat table

Revision ID: 0030_role_registry
Revises: 0029_export_session_hash
Create Date: 2026-12-29

Written against the current head at the time this was authored (0027_jobs); a later
merge may renumber this file onto a new head -- never done by hand ahead of that.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

**Why.** Each role instance (`SECRAG_ROLE=api|worker|all`, `rag_app.settings.roles`)
periodically heartbeats `{role, version, model(s), declared hardware}` to this small
registry table, read later by still-dormant admin/observability features. One row per
running PROCESS (`instance_id`, generated once at process startup, never reused across a
restart) rather than per logical role, so a `worker` scaled to N replicas shows N live
rows -- staleness is decided purely by `last_seen_at` (the same "the row's own timestamp
decides staleness, nothing external" shape the existing job queue's own lease already
uses), never by any external signal. A row that stops being heartbeated (the process died
or was scaled down) is simply stale and filtered out by the reader's own `stale_after`
cutoff -- this migration does not prune rows; a stale row is informational garbage, not a
security or correctness problem, so no periodic-purge job is required here (a follow-up if
the table ever grows large enough to matter in practice, which a one-row-per-process table
running on a handful of instances will not).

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

revision: str = "0030_role_registry"
down_revision: str | None = "0029_export_session_hash"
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

# Readers (admin panel, topology map) filter by a `last_seen_at` staleness cutoff, then
# group/sort by `role` in the result. A single-column index on `last_seen_at` keeps that
# staleness scan cheap as the instance count grows with worker replicas; `role` is not
# indexed (a handful of distinct values over a handful of rows).
ROLE_REGISTRY_INDEX = (
    "CREATE INDEX ix_role_heartbeats_last_seen_at ON role_heartbeats (last_seen_at)"
)


def upgrade() -> None:
    op.execute(ROLE_REGISTRY_TABLE)
    op.execute(ROLE_REGISTRY_INDEX)


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS role_heartbeats")
