"""data_exports.session_hash (block sec-dsar-export, P10 part 2)

Revision ID: 0026_export_session_hash
Revises: 0025_conversation_model
Create Date: 2026-12-25

Written against `next`'s head at the time this block started (0025_conversation_model); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new, nullable column;
the previous image never reads or writes it. `download_token_hash`/`download_token_encrypted`
(0020) are left untouched -- the old query-string-token download shape they supported is
replaced in application code, not in the schema (DEC-075: a column is never dropped at the
same time its last reader is removed).

A hash of the session id that requested the export (same `sha256` shape as
`rag_app.security.hash_token`, computed by the application, never by Postgres) -- the download
claim (`rag_app.privacy.export.consume_download_for_user`) matches it against the CURRENT
session's own hash, so a download only ever succeeds for the exact session that requested the
export.

Grants (X4 migration map): no new grant needed -- `data_exports` already has its full
table-level grants (0020's own migration); a new COLUMN on an already-granted table needs
nothing new, same precedent as 0022's `users.last_login_at`.

Purge (X3): no new `PURGE_STEPS` entry -- this column lives on the `data_exports` row itself,
removed with it exactly like every other column on that table (whole-row delete only, see
`rag_app.privacy.export.purge_expired_exports`).

Downgrade: always safe (unconditional `DROP COLUMN`) -- `session_hash` is a pure, re-derivable-
from-nothing correlation value (nothing else in the schema depends on it existing), not a
security record that itself needs preserving; no refusal guard needed.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0026_export_session_hash"
down_revision: str | None = "0025_conversation_model"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE data_exports ADD COLUMN session_hash text")


def downgrade() -> None:
    op.execute("ALTER TABLE data_exports DROP COLUMN IF EXISTS session_hash")
