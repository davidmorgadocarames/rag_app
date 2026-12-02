"""user_mfa.last_totp_step (TOTP anti-replay)

Revision ID: 0011_totp_replay
Revises: 0010_session_device_hint
Create Date: 2026-12-02

T15.2.12 (block 15-B2, DEBT-052): a nullable ``bigint`` column that remembers the LAST TOTP
time-step this account's code was accepted at (``rag_app.api.admin.claim_totp_step``). Every
code-acceptance path (``/account/mfa/confirm``, ``/account/mfa/step-up`` and
``/account/mfa/enroll``'s re-enrolment proof) runs the SAME atomic
``UPDATE user_mfa SET last_totp_step = :step WHERE user_id = :uid AND (last_totp_step IS NULL
OR last_totp_step < :step)`` (X10, same no-TOCTOU shape as ``claim_recovery_code``) before
treating a code as valid, so the SAME code (same time-step) can never be accepted twice for
one account -- not by two sequential calls, not by two concurrent ones.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a plain, nullable column add --
the previous image keeps reading/writing ``user_mfa`` exactly as before (it simply never
reads/sets this column). No grant statement needed (X4 migration map): ``user_mfa`` already
has its table-level grants from 0007 part 1 (``secrag_purger``'s leaf-table triple,
``secrag_backup``'s SELECT; the whole row is also covered by 0010's blanket
``secrag_app`` CRUD grant) -- a new COLUMN on an already-granted table needs nothing new,
same precedent as 0009's ``summary_encrypted`` and 0010's own ``sessions.device_hint``.

Purge (X3): no new ``PURGE_STEPS`` entry -- ``last_totp_step`` lives on the ``user_mfa``
table, whose existing purge/erasure path already deletes the WHOLE row (``rag_app.erasure``,
cascading from ``users``); there is no separate per-column step for any other ``user_mfa``
column either.

Downgrade refuses while any account has accepted at least one TOTP code since this column
started being written (a non-null ``last_totp_step``): losing it silently would reopen the
anti-replay window for that account for up to the code's own validity window -- a real (if
small) security regression, not just an inconvenience, same "never a rollback path once such
data exists" discipline as 0009's ``summary_encrypted``/0010's ``device_hint``. Roll back
images instead (ADR phase 11, Rollback).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0011_totp_replay"
down_revision: str | None = "0010_session_device_hint"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REFUSE_DOWNGRADE_SQL = (
    "SELECT EXISTS (SELECT 1 FROM user_mfa WHERE last_totp_step IS NOT NULL)"
)


def upgrade() -> None:
    op.execute("ALTER TABLE user_mfa ADD COLUMN last_totp_step bigint")


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0011: an account has accepted a TOTP code since this"
            " column started being written. The downgrade is not a rollback path once such"
            " data exists — roll back images instead (ADR phase 11, Rollback)."
        )
    op.execute("ALTER TABLE user_mfa DROP COLUMN IF EXISTS last_totp_step")
