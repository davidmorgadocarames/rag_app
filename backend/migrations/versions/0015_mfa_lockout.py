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
no enumeration-safety reason to hash the key. See ``rag_app.mfa``'s module docstring for
the atomic counter/back-off (X10, same ``INSERT ... ON CONFLICT DO UPDATE`` shape as
``login_lockouts``/``security_alerts``).

**X3 purge step (erasure).** ``user_id`` is a real FK to ``users.id`` -- same shape as
``user_mfa``/``mfa_recovery_codes`` (0007), which ALSO carry ``ON DELETE CASCADE`` yet still
get an explicit ``rag_app.erasure.PURGE_STEPS`` entry: the purger's own batched, leaf-first
deletes are the PRIMARY mechanism (defence in depth with the FK), not a reliance on cascade
alone -- see this block's ``rag_app.erasure`` change (one more ``PurgeStep``, right after
``user_mfa``'s).

Grants (X4 migration map):
- ``secrag_app``: ``db/roles.sql``'s ``ALTER DEFAULT PRIVILEGES`` already gives it full CRUD
  on every future table -- this migration immediately REVOKEs ``DELETE`` (least privilege,
  same narrowing shape as 0013's ``signup_invites``/0014's ``security_alerts``): the app
  only ever INSERTs/UPDATEs its own counter row (``rag_app.mfa.record_mfa_failure``/
  ``clear_mfa_lockout``) -- it never deletes one; the X3 purge step above is the only
  deleter.
- ``secrag_purger``: ``SELECT, DELETE, UPDATE (user_id)`` -- same triple as ``user_mfa``'s
  own grant in 0007 (the ``UPDATE (user_id)`` is for the row lock the purge step's
  ``FOR UPDATE SKIP LOCKED`` takes).
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) --
  no explicit grant needed, same as every table since 0005.

Downgrade: always safe -- a lockout counter is operational state, not data that must
outlive the table; DROP TABLE unconditionally (same reasoning as 0014's two tables).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0015_mfa_lockout"
down_revision: str | None = "0014_security_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

MFA_LOCKOUTS_TABLE = """
    CREATE TABLE mfa_lockouts (
        user_id uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
        failed_count integer NOT NULL DEFAULT 0,
        locked_until timestamptz,
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""


def _require_roles() -> None:
    bind = op.get_bind()
    present = set(
        bind.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:names)"),
            {"names": list(REQUIRED_ROLES)},
        ).scalars()
    )
    missing = [r for r in REQUIRED_ROLES if r not in present]
    if missing:
        raise RuntimeError(
            "0015 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(MFA_LOCKOUTS_TABLE)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only
    # ever inserts/updates its own counter row, never deletes one -- the purger's X3 purge
    # step is the only deleter.
    op.execute("REVOKE DELETE ON mfa_lockouts FROM secrag_app")
    op.execute("GRANT SELECT, DELETE, UPDATE (user_id) ON mfa_lockouts TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON mfa_lockouts FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS mfa_lockouts")
