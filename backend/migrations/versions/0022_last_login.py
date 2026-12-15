"""users.last_login_at (T15.19.2, block inactive-accounts)

Revision ID: 0022_last_login
Revises: 0021_request_log
Create Date: 2026-12-14

Written against `next`'s head at the time this block started (0019_corpus_versions, as
0020); renumbered onto `next`'s actual head (0021_request_log) at update-merge time, per
`tools/ops/wt_merge.sh`'s own renumbering contract (DEC-075) -- never renumbered by hand
except at this documented update-merge step.

A single, nullable `timestamptz` column: set to `now()` by `rag_app.sessions.create_session`
(raw SQL, not the ORM -- see that module's own comment for why) on every successful login,
read by `rag_app.accounts.inactivity.run_inactivity_cycle` (falling back to `created_at` for
an account that has never logged in) to decide warn/deactivate/erase per DEC-092 C2+C3.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a plain, nullable column add --
the previous image keeps reading/writing `users` exactly as before (it never reads or sets
this column). No grant statement needed (X4 migration map): `users` already has its full
table-level grants (0001's initial schema, extended since) -- a new COLUMN on an
already-granted table needs nothing new, same precedent as 0009's `summary_encrypted`/0012's
`must_change_password`.

Purge (X3): no new `PURGE_STEPS` entry -- this column lives on the `users` row itself,
removed with it exactly like every other `users` column.

Downgrade: always safe (unconditional `DROP COLUMN`) -- `last_login_at` is a pure,
re-derivable-from-nothing timestamp (nothing else in the schema depends on it existing), not
a security record like `must_change_password`/`device_hint`; no refusal guard needed.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0022_last_login"
down_revision: str | None = "0021_request_log"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE users ADD COLUMN last_login_at timestamptz")


def downgrade() -> None:
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS last_login_at")
