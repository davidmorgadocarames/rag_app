"""audit_events.prev_hash/hash/user_id_hmac (expand): per-row keyed hash chain for
tamper-evidence.

Revision ID: 0027_audit_hash_chain
Revises: 0026_chunk_hidden_text
Create Date: 2026-12-25

Written against this worktree's head at the time this block started
(0025_conversation_model); renumbered onto `next`'s actual head (0026_chunk_hidden_text,
landed by a sibling block first) during this block's own update-merge -- never renumbered
by hand outside that process.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): three new, nullable text
columns. Existing rows get NULL in all three -- an honest "this row predates tamper-evidence
protection" marker rather than a backfilled chain that would overstate their integrity
guarantee (a row written before this migration was never hash-protected at write time;
computing one for it now would claim a guarantee that never actually held). The
application-level chain in `rag_app.audit.record_event` only ever looks at rows with a
non-NULL `hash` when finding the current tip, so these legacy rows are simply invisible to
new chain links, never treated as a broken one.

Grants (X4 migration map): `prev_hash`/`hash` need no new grant -- `secrag_app`'s existing
table-level `INSERT` (0010) already covers them with no column-level restriction narrowing
it, and they are never UPDATEd after insert. `user_id_hmac` is DIFFERENT: `rag_app.erasure`'s
`audit_events` purge step must null it in the SAME statement as `user_id` (a GDPR erasure
must leave no durably reversible link -- see `rag_app.audit`'s own docstring), so this
migration extends `secrag_purger`'s existing 0010 column-level grant (`UPDATE (user_id)`)
to also cover the new column -- a column-level grant on a table does NOT automatically
extend to a column added later, unlike `secrag_app`'s broad, unrestricted `INSERT`.

Purge (X3): no PURGE_STEPS *shape* change (still pseudonymise, not delete) but the SAME
step's SQL is widened by this migration's companion code change in `rag_app.erasure` to
null `user_id_hmac` alongside `user_id`. `hash`/`prev_hash` stay untouched by any purge
step -- the chain hash is computed only over fields that step never mutates.

Downgrade: always safe (unconditional `DROP COLUMN`) -- the hash chain is a detection
mechanism; nothing else in the schema depends on these columns existing. Dropping
`user_id_hmac` also drops its column-level grant automatically (Postgres ties a column
privilege to the column's lifetime), so no explicit `REVOKE` is needed either.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0027_audit_hash_chain"
down_revision: str | None = "0026_chunk_hidden_text"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE audit_events ADD COLUMN prev_hash text")
    op.execute("ALTER TABLE audit_events ADD COLUMN hash text")
    op.execute("ALTER TABLE audit_events ADD COLUMN user_id_hmac text")
    op.execute("GRANT UPDATE (user_id_hmac) ON audit_events TO secrag_purger")


def downgrade() -> None:
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS user_id_hmac")
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS hash")
    op.execute("ALTER TABLE audit_events DROP COLUMN IF EXISTS prev_hash")
