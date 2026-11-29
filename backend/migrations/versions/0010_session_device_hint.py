"""sessions.device_hint (expand)

Revision ID: 0010_session_device_hint
Revises: 0009_conversation_summary
Create Date: 2026-11-29

T15.2.1 (block 15-B): a short, coarse browser/OS label on each ``sessions`` row, computed
from the ``User-Agent`` header at session-creation time by
``rag_app.sessions.device_hint_from_user_agent`` -- never the raw header string, never an
IP address. Powers ``GET /account/sessions`` ("which of my devices is this").

Authored here, early, as the FIRST piece of migration 0010 (PARALLEL_PLAN.md 15-B notes):
block 15-C (T15.3.1, the security audit log) extends this SAME file with its own
``audit_events``/retention additions once it starts -- do not bump the revision number for
that; append to this file instead, same discipline as any other multi-task migration this
project has not needed before now (0010 is a new precedent, documented here so 15-C's own
author does not have to rediscover it).

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a plain, nullable column add --
the previous image keeps reading/writing ``sessions`` exactly as before (it simply never
sets or reads this column). No grant statement needed (X4 migration map): ``sessions``
already has its table-level grants from 0006 (``secrag_purger``'s leaf-table triple,
``secrag_backup``'s SELECT) -- a new COLUMN on an already-granted table needs nothing new,
same precedent as 0009's ``summary_encrypted``.

Purge (X3): no new ``PURGE_STEPS`` entry -- ``device_hint`` lives on the ``sessions`` table,
whose existing purge/erasure path already deletes the WHOLE row (``rag_app.erasure``,
``rag_app.sessions.revoke_all``); there is no separate per-column step for any other
``sessions`` column either.

Downgrade refuses while any session holds a (non-null) hint: losing it silently would be a
real (if minor) regression, not just an inconvenience -- same "never a rollback path once
such data exists" discipline as 0009's ``summary_encrypted``; roll back images instead (ADR
phase 11, Rollback).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0010_session_device_hint"
down_revision: str | None = "0009_conversation_summary"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REFUSE_DOWNGRADE_SQL = "SELECT EXISTS (SELECT 1 FROM sessions WHERE device_hint IS NOT NULL)"


def upgrade() -> None:
    op.execute("ALTER TABLE sessions ADD COLUMN device_hint varchar")


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0010: a session holds a device hint. The downgrade is"
            " not a rollback path once such data exists — roll back images instead (ADR"
            " phase 11, Rollback)."
        )
    op.execute("ALTER TABLE sessions DROP COLUMN IF EXISTS device_hint")
