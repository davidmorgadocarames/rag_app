"""mfa_lockouts: per-account MFA failure lockout counter (T15.11.1, block 15-H-mfa,
12-attack review req C1)

Revision ID: 0015_mfa_lockout
Revises: 0014_security_alerts
Create Date: 2026-12-04

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

Unlike ``login_lockouts`` (0007, keyed by an email HMAC, no FK -- a login attempt against
an email that is not even registered must still be throttled), ``mfa_lockouts`` is keyed
DIRECTLY by ``user_id`` with an ``ON DELETE CASCADE`` FK: every MFA verification route
(``rag_app.api.admin.mfa_step_up``) already requires an authenticated session, so there is
no enumeration-safety reason to hash the key, and the row is bounded one-per-user --
it disappears with the account and needs no retention sweep, unlike the open-ended,
HMAC-keyed ``login_lockouts`` table. See ``rag_app.mfa``'s module docstring for the atomic
counter/back-off (X10, same ``INSERT ... ON CONFLICT DO UPDATE`` shape as
``login_lockouts``/``security_alerts``).

Grants (X4 migration map):
- ``secrag_app``: ``db/roles.sql``'s ``ALTER DEFAULT PRIVILEGES`` already gives it full CRUD
  on every future table -- this migration immediately REVOKEs ``DELETE`` (least privilege,
  same narrowing shape as 0013's ``signup_invites``/0014's ``security_alerts``): the app
  only ever INSERTs/UPDATEs its own counter row (``rag_app.mfa.record_mfa_failure``/
  ``clear_mfa_lockout``) -- it never deletes one; an account's row disappears via the FK
  cascade when the account itself is erased, never through an app-level DELETE.
- ``secrag_purger``: no grant needed -- there is no retention sweep for this table (see
  above), unlike ``login_lockouts``' own age-based purge.
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) --
  no explicit grant needed, same as every table since 0005.

Downgrade: always safe -- a lockout counter is operational state, not data that must
outlive the table; DROP TABLE unconditionally (same reasoning as 0014's two tables).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0015_mfa_lockout"
down_revision: str | None = "0014_security_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MFA_LOCKOUTS_TABLE = """
    CREATE TABLE mfa_lockouts (
        user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
        failed_count integer NOT NULL DEFAULT 0,
        locked_until timestamptz,
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""


def upgrade() -> None:
    op.execute(MFA_LOCKOUTS_TABLE)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only
    # ever inserts/updates its own counter row, never deletes one.
    op.execute("REVOKE DELETE ON mfa_lockouts FROM secrag_app")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS mfa_lockouts")
