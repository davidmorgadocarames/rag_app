"""chunks.hidden_text + chunks.hidden_text_reasons (T21.4.6, DEC-212 P39).

Revision ID: 0026_chunk_hidden_text
Revises: 0025_conversation_model
Create Date: 2026-12-24

Written against `next`'s head at the time this block started (0025_conversation_model); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): two brand-new, defaulted columns
on an existing table; the previous image never reads or writes either.

``hidden_text`` (boolean, NOT NULL, default false): the hidden-text detector's document-level
flag (DEC-213 layered model -- a SOFT signal set at ingestion time, never a refusal; a chunk
is always wrapped as untrusted data regardless of this flag, see
``rag_app.guardrails.wrap_untrusted``). ``hidden_text_reasons`` (text, nullable): a
comma-joined list of opaque reason codes (``rag_app.hidden_text.REASON_CODES``) -- never the
flagged span's own text (no-copy rule, same "no PII" discipline as ``rag_app.audit``).

Purge (X3): no new ``PURGE_STEPS`` entry -- these columns live on the ``chunks`` row itself
(not per-user data; ``chunks`` is not in the erasure purge steps today either).

Grants (X4 migration map): no new grant needed -- ``chunks`` already has its full table-level
grants (0001's initial schema); a new COLUMN on an already-granted table needs nothing new,
same precedent as 0022's ``users.last_login_at`` / 0025's ``conversations.model_id``.

Downgrade: always safe (unconditional ``DROP COLUMN``) -- a document's hidden-text flag is a
pure, re-derivable-at-the-next-ingestion signal (nothing else in the schema depends on it
existing), not itself a security record (the audit log entry recorded when a flagged chunk is
actually cited lives in ``audit_events``, untouched by this migration); no refusal guard
needed.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_chunk_hidden_text"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE chunks ADD COLUMN hidden_text boolean NOT NULL DEFAULT false")
    op.execute("ALTER TABLE chunks ADD COLUMN hidden_text_reasons text")


def downgrade() -> None:
    op.execute("ALTER TABLE chunks DROP COLUMN IF EXISTS hidden_text_reasons")
    op.execute("ALTER TABLE chunks DROP COLUMN IF EXISTS hidden_text")
