"""stream_tasks + stream_events (T15.13.1, block 15-stream-be)

Revision ID: 0015_stream_events
Revises: 0014_security_alerts
Create Date: 2026-12-04

Placeholder revision id/number (DEC-075): renumbered to the real chain head by
`wt_merge.sh` at merge time -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): two brand-new tables backing
the Streaming v2 backend (dormant, X13 -- the previous image never reads or writes either
of them, and the feature's own router is not mounted in prod shape either way).

``stream_tasks`` is the durable task (``rag_app.db.models.StreamTask``'s own docstring has
the full design): one row per chat turn run through ``rag_app.streaming``, resumable via a
lease (``lease_owner``/``lease_expires_at``), cancellable via ``cancel_requested`` (the
"Stop" POST), with its own monotonic per-task SSE sequence counter (``next_seq``).
``conversation_id`` -- not ``user_id`` -- mirrors ``messages``' own shape: ownership is
always resolved by joining ``conversations``, and ``ON DELETE CASCADE`` means a purged
conversation (the existing ``messages``/``conversations`` leaf-first PURGE_STEPS) takes
every one of its stream tasks (and, transitively, their events) with it automatically -- see
this block's own ``erasure.X3_EXEMPTIONS`` entry for ``stream_tasks.conversation_id``.

``stream_events`` is one SSE event of a task, replayable by ``seq`` -- ``UNIQUE
(task_id, seq)`` below is what makes a ``Last-Event-ID`` reconnect duplicate-free by
construction (a repeated INSERT at the same ``seq`` is a constraint violation, never a
silent double-write). ``task_id`` targets ``stream_tasks``, not ``users``/``conversations``/
``messages`` -- outside the X3 FK-TARGET scan's scope by design, erased transitively the
moment its task's own cascade fires.

Both tables carry a ``v`` column (the envelope format version, ``rag_app.streaming.events.
ENVELOPE_VERSION``) from day one (16b-0, req F) -- a future format change ships an N/N-1
decoder in the client, never a breaking rename of this column.

Grants (X4 migration map):
- ``secrag_app``: ``db/roles.sql``'s ``ALTER DEFAULT PRIVILEGES`` already gives it full CRUD
  on every future table -- this migration immediately REVOKEs ``DELETE`` on both tables (the
  app only ever creates a task / appends events / sets its status or cancel flag; a row is
  removed only via the ``ON DELETE CASCADE`` from ``conversations`` above, which does not
  need an explicit app-side DELETE grant on either table).
- ``secrag_purger``: no grant yet -- this block ships no dedicated age-based retention sweep
  for these two tables (a documented follow-up; see the block report / the debt register),
  relying on the erasure cascade above and the feature's own dormant stage in the meantime.
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) on
  both tables -- no explicit grant needed, same as every table since 0005.

Downgrade: always safe -- neither table carries data that must outlive it (ephemeral SSE
replay state, not an audit record); DROP TABLE unconditionally (events first, the child).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0015_stream_events"
down_revision: str | None = "0014_security_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STREAM_TASKS_TABLE = """
    CREATE TABLE stream_tasks (
        id uuid PRIMARY KEY,
        conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
        kind varchar NOT NULL DEFAULT 'chat',
        status varchar NOT NULL DEFAULT 'running',
        cancel_requested boolean NOT NULL DEFAULT false,
        lease_owner varchar,
        lease_expires_at timestamptz,
        next_seq integer NOT NULL DEFAULT 1,
        v smallint NOT NULL DEFAULT 1,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""

STREAM_EVENTS_TABLE = """
    CREATE TABLE stream_events (
        id bigserial PRIMARY KEY,
        task_id uuid NOT NULL REFERENCES stream_tasks(id) ON DELETE CASCADE,
        seq integer NOT NULL,
        v smallint NOT NULL DEFAULT 1,
        event_type varchar NOT NULL,
        data jsonb NOT NULL DEFAULT '{}'::jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        CONSTRAINT uq_stream_events_task_seq UNIQUE (task_id, seq)
    )"""


def upgrade() -> None:
    op.execute(STREAM_TASKS_TABLE)
    op.execute("CREATE INDEX ix_stream_tasks_conversation_id ON stream_tasks (conversation_id)")
    op.execute(STREAM_EVENTS_TABLE)
    op.execute("CREATE INDEX ix_stream_events_task_id ON stream_events (task_id)")
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app never
    # deletes a row of either table directly -- only the conversations cascade does.
    op.execute("REVOKE DELETE ON stream_tasks FROM secrag_app")
    op.execute("REVOKE DELETE ON stream_events FROM secrag_app")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS stream_events")
    op.execute("DROP TABLE IF EXISTS stream_tasks")
