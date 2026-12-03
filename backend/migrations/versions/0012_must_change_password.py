"""users.must_change_password + new_accounts_daily (access modes, DEC-072 = E1 + D1)

Revision ID: 0012_must_change_password
Revises: 0011_totp_replay
Create Date: 2026-12-02

T15.9.1/T15.9.2 (block 15-G1): two additive pieces for the closed-signup / admin-created-
account feature.

1. ``users.must_change_password`` (boolean, ``NOT NULL DEFAULT false``): set True by an
   admin-created account until its own password-reset-token consume sets a real password
   (``rag_app.api.auth.reset_password``, which also clears it).

2. ``new_accounts_daily`` (``day`` PK + ``created_count``): the global daily new-account cap
   counter (``rag_app.signup_cap``), the SAME shape as ``usage_daily`` (0005) -- no personal
   data, no FK, one row per UTC day.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): both changes are purely
additive; the previous image keeps reading/writing ``users`` exactly as before (it never
reads/sets the new column) and never queries a table it does not know about.

Grants (X4 migration map): NEITHER change needs an explicit GRANT.
- ``users`` already has its full table-level grants (0001's initial schema); a new COLUMN on
  an already-granted table needs nothing new -- same precedent as 0009's
  ``summary_encrypted``, 0010's ``sessions.device_hint`` and 0011's ``last_totp_step``.
- ``new_accounts_daily`` is a brand-new table, but ``db/roles.sql``'s
  ``ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ... TO secrag_app`` / ``secrag_backup``
  (run once, by the SAME role that owns the schema and runs every migration) already covers
  every FUTURE table that role creates -- the exact precedent ``usage_daily`` (0005) itself
  relies on. No personal data and no per-user key here, so ``secrag_purger`` needs nothing
  (same reasoning as ``usage_daily``, which has no ``PURGE_STEPS``/``PURGER_GRANTS`` entry
  either).

Purge (X3): no new ``PURGE_STEPS`` entry for either change -- ``must_change_password`` lives
on the ``users`` row itself (removed with it, same as every other ``users`` column);
``new_accounts_daily`` carries no personal data and is never per-user (same as
``usage_daily``).

Downgrade: ``new_accounts_daily`` is always safe to drop (a pure, re-derivable-from-nothing
daily counter, same reasoning as ``usage_daily`` never getting a refusal check of its own).
``must_change_password`` downgrade REFUSES while any account still has it set to true --
losing the column silently would let that account skip its forced change entirely, a real
security regression, not just an inconvenience (same "never a rollback path once such data
exists" discipline as 0011's ``last_totp_step``). Roll back images instead (ADR phase 11,
Rollback).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0012_must_change_password"
down_revision: str | None = "0011_totp_replay"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REFUSE_DOWNGRADE_SQL = "SELECT EXISTS (SELECT 1 FROM users WHERE must_change_password IS TRUE)"

NEW_ACCOUNTS_DAILY_TABLE = """
    CREATE TABLE new_accounts_daily (
        day date PRIMARY KEY,
        created_count integer NOT NULL DEFAULT 0
    )"""


def upgrade() -> None:
    op.execute("ALTER TABLE users ADD COLUMN must_change_password boolean NOT NULL DEFAULT false")
    op.execute(NEW_ACCOUNTS_DAILY_TABLE)


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0012: an account has must_change_password set to true."
            " The downgrade is not a rollback path once such data exists — roll back images"
            " instead (ADR phase 11, Rollback)."
        )
    op.execute("DROP TABLE IF EXISTS new_accounts_daily")
    op.execute("ALTER TABLE users DROP COLUMN IF EXISTS must_change_password")
