"""conversations.model_id (T15.16.1, block 15-model-be, dormant/X13)

Revision ID: 0024_conversation_model
Revises: 0023_doc_token_buckets
Create Date: 2026-12-21

Written against `next`'s head at the time this block started (0023_doc_token_buckets); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new, nullable column;
the previous image never reads or writes it.

A plain `text` column, deliberately WITHOUT a foreign key into the model catalogue: the
catalogue (`rag_app.models_catalog.catalog`) is a reviewed, git-tracked FILE, not a database
table (same "stage changed only by a reviewed commit" discipline as `rag_app.stage`'s own
`stage` field) -- there is nothing in Postgres for a FK to reference. Validity is enforced at
the application layer instead: `rag_app.api.models` (dormant, X13) only ever writes an id
`rag_app.models_catalog.catalog.get_available_model` already confirmed is enabled,
eval_passed and not retired; an invalid/un-offered id is refused there (404) before any
write. `model_id` is NEVER read or written through the ORM `Conversation` model
(`rag_app.db.models`, owned by a concurrently-running block at the time this was written) --
only through `text()`, the same precedent 0022's `users.last_login_at` and the purger/erasure
modules already established for a column added to a model class another block owns.

Purge (X3): no new `PURGE_STEPS` entry -- this column lives on the `conversations` row
itself, removed with it exactly like `title_encrypted`/`summary_encrypted` (same reasoning as
0022's own note).

Grants (X4 migration map): no new grant needed -- `conversations` already has its full
table-level grants (0001's initial schema); a new COLUMN on an already-granted table needs
nothing new, same precedent as 0022's `last_login_at`.

Downgrade: always safe (unconditional `DROP COLUMN`) -- a conversation's chosen model is a
pure, re-derivable-to-null preference (nothing else in the schema depends on it existing),
not a security record; no refusal guard needed.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0024_conversation_model"
down_revision: str | None = "0023_doc_token_buckets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE conversations ADD COLUMN model_id text")


def downgrade() -> None:
    op.execute("ALTER TABLE conversations DROP COLUMN IF EXISTS model_id")
