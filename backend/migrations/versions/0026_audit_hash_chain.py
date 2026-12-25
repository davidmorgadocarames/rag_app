"""audit_events.prev_hash/hash/user_id_hmac (expand): per-row keyed hash chain for
tamper-evidence.

Revision ID: 0026_audit_hash_chain
Revises: 0025_conversation_model
Create Date: 2026-12-25

Written against this worktree's head at the time this block started
(0025_conversation_model); the merge script renumbers this onto `next`'s actual head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): three new, nullable text
columns. Existing rows get NULL in all three -- an honest "this row predates tamper-evidence
protection" marker rather than a backfilled chain that would overstate their integrity
guarantee (a row written before this migration was never hash-protected at write time;
computing one for it now would claim a guarantee that never actually held). The
application-level chain in `rag_app.audit.record_event` only ever looks at rows with a
non-NULL `hash` when finding the current tip, so these legacy rows are simply invisible to
new chain links, never treated as a broken one.

Grants (X4 migration map): no new grant needed -- all three columns live on the already-
granted `audit_events` table; `secrag_app`'s existing table-level `INSERT` (0010) already
covers every column with no column-level restriction narrowing it (the one COLUMN-level
grant 0010 added, `UPDATE (target)`, is narrower than the table default and untouched here --
`hash`/`prev_hash`/`user_id_hmac` are never UPDATEd after insert, so no UPDATE grant is
needed for them either).

Purge (X3): no PURGE_STEPS change -- these columns live on the `audit_events` row itself,
removed with it exactly like every other column on that table; `rag_app.erasure`'s
pseudonymisation step (nulls `user_id`) and its separate `target`-scrub step for
`login_failure`/`lockout` rows both already exclude `hash`/`prev_hash`/`user_id_hmac` from
what they touch, and `rag_app.audit.record_event`'s chain hash is computed only over
fields/derived values that step never mutates -- see that module's own docstring.

Downgrade: always safe (unconditional `DROP COLUMN`) -- the hash chain is a detection
mechanism; nothing else in the schema depends on these columns existing.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_audit_hash_chain"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE audit_events ADD COLUMN prev_hash text")
    op.execute("ALTER TABLE audit_events ADD COLUMN hash text")
    op.execute("ALTER TABLE audit_events ADD COLUMN user_id_hmac text")


def downgrade() -> None:
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS user_id_hmac")
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS hash")
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS prev_hash")
