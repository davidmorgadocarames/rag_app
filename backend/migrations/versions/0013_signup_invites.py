"""signup_invites (access modes, DEC-072 = D1, block 15-G2)

Revision ID: 0013_signup_invites
Revises: 0012_must_change_password
Create Date: 2026-12-02

T15.9.4: one-time, expiring invite links an admin generates for ``AUTH_MODE=invite``'s public
registration (``POST /auth/register`` accepts ONLY a valid invite token in invite mode;
refused unconditionally in enterprise mode -- changes-since-plan item (b); T15.10.3/DEC-078
renamed the value from ``demo``). Only the SHA-256 hash of
the raw token is stored (``rag_app.security.hash_token``), the same discipline as
``password_reset_tokens``/``email_verification_tokens``.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a brand-new table; the previous
image never reads/writes it.

Grants (X4 migration map, changes-since-plan item (a)):
- ``secrag_app``: ``db/roles.sql``'s ``ALTER DEFAULT PRIVILEGES`` already gives it full CRUD
  on every future table (the SAME precedent 0012's ``new_accounts_daily`` relied on) -- this
  migration immediately REVOKEs ``DELETE`` (narrowed, same shape as 0010's own narrowing for
  ``secrag_app`` on ``audit_events``/``master_key_fingerprint``): the app itself only ever
  creates (``POST /admin/invites``), reads (``GET /admin/invites``) and updates (redeem,
  revoke) a row -- it never deletes one.
- ``secrag_purger``: ``SELECT, DELETE, UPDATE (created_by)`` -- TWO distinct jobs the SAME
  role/connection already runs:
  (1) the per-user X3 purge step (``rag_app.erasure.PURGE_STEPS``) nulls ``created_by`` when
      the creating admin is later erased (leaf-first, before the admin's own ``users`` row --
      same "pseudonymise, keep the row" shape as ``admin_actions.admin_user_id``);
  (2) the age-based retention sweep (``rag_app.invites.purge_expired_invites``, wired into
      ``rag_app.purger.Purger._run_locked`` right alongside the EXISTING
      ``purge_expired_lockouts`` call -- the SAME purger Job/compose loop, no new Job) DELETEs
      a whole invite row once it has been closed (redeemed, revoked or simply expired) for
      more than ``INVITE_RETENTION_DAYS``. **secrag_purger is the role that purges old
      invites** (changes-since-plan item (a)'s question).
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) --
  no explicit grant needed, same as every table since 0005.

Purge (X3): ``created_by`` is a real FK to ``users.id`` -- caught by
``rag_app.erasure.X3_FK_SCAN_SQL`` regardless of its column name (it does not match the
name-based scan's ``user_id``/``admin_id``/``*_hmac`` patterns) -- covered by the new
``PURGE_STEPS`` entry added in the same commit, never an ``X3_EXEMPTIONS`` entry.

Downgrade: always safe -- an invite link carries no data that must outlive the table (unlike
``must_change_password``, there is no "silently resurrects a security gap" risk): DROP TABLE
unconditionally.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0013_signup_invites"
down_revision: str | None = "0012_must_change_password"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

SIGNUP_INVITES_TABLE = """
    CREATE TABLE signup_invites (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        token_hash varchar NOT NULL UNIQUE,
        created_by uuid REFERENCES users(id) ON DELETE SET NULL,
        expires_at timestamptz NOT NULL,
        redeemed_at timestamptz,
        revoked_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )"""

PURGER_GRANT = "GRANT SELECT, DELETE, UPDATE (created_by) ON signup_invites TO secrag_purger"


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
            "0013 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(SIGNUP_INVITES_TABLE)
    op.execute("CREATE INDEX ix_signup_invites_created_by ON signup_invites (created_by)")
    # Narrow secrag_app's default-privilege grant (see the module docstring, item (a)):
    # the app never deletes an invite row — only the purger's retention sweep does.
    op.execute("REVOKE DELETE ON signup_invites FROM secrag_app")
    op.execute(PURGER_GRANT)


def downgrade() -> None:
    op.execute("REVOKE ALL ON signup_invites FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS signup_invites")
