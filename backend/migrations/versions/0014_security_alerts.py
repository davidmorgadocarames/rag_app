"""security_alerts + security_alert_daily (T15.11.2, block 15-H-alerts)

Revision ID: 0014_security_alerts
Revises: 0013_signup_invites
Create Date: 2026-12-04

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): two brand-new tables; the
previous image never reads or writes either of them.

``security_alerts`` is the dedup state for one alert *kind* (e.g. ``account_lockout``): the
app's own request path (any security code path, not just this block's own code) calls
``rag_app.alerts.record_security_event`` — ONE atomic ``INSERT ... ON CONFLICT DO UPDATE``
per occurrence (X10, same upsert shape as ``login_lockouts``/``usage_daily``), never a SELECT
followed by a separate UPDATE. ``dedup_key`` is a short, non-personal label chosen by the
caller (e.g. just the ``kind`` for a storm-wide dedup, or a caller-computed HMAC for a
narrower key) — it carries NO ``user_id``/email: this is a SECURITY OPERATIONS signal
(how many lockouts happened), never a per-account audit trail, so it needs no purge-step
entry (X3) beyond the age-based retention sweep below (same shape as ``login_lockouts``'s
own age-based sweep — no FK to ``users``, nothing name-matches the X3 scan's ``user_id``/
``*_hmac`` patterns).

``security_alert_daily`` is the GLOBAL daily cap counter — one row per UTC day, the same
atomic "reserve under a WHERE guard" shape as ``usage_daily``/``new_accounts_daily``:
``INSERT ... ON CONFLICT (day) DO UPDATE SET sent = sent + 1 WHERE sent < :cap RETURNING
sent``. No personal data, no FK.

Grants (X4 migration map):
- ``secrag_app``: ``db/roles.sql``'s ``ALTER DEFAULT PRIVILEGES`` already gives it full CRUD
  on every future table — this migration immediately REVOKEs ``DELETE`` on
  ``security_alerts`` (same narrowing shape as 0013's ``signup_invites``): the app only ever
  records an occurrence (insert/update its own dedup row); it never deletes one, and it never
  touches ``security_alert_daily`` at all (that table is the PURGER's — see below), so no
  grant on it is needed or wanted for ``secrag_app``.
- ``secrag_purger``: the hourly purge Job is where alert e-mails are actually SENT
  (``rag_app.alerts.process_pending_alerts``, wired into ``rag_app.purger.Purger._run_locked``
  right alongside the existing ``purge_expired_lockouts``/``purge_expired_invites`` calls — the
  SAME purger Job/compose loop, no new Job). It needs ``SELECT, UPDATE`` on
  ``security_alerts`` (find pending rows, mark ``sent_at``/clear ``pending_count``),
  ``DELETE`` on ``security_alerts`` (the age-based retention sweep below) and
  ``INSERT, UPDATE`` on ``security_alert_daily`` (the atomic daily-cap reserve).
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) on both
  tables — no explicit grant needed, same as every table since 0005.

Downgrade: always safe — neither table carries data that must outlive it (a security-alert
dedup row is operational noise, not an audit record); DROP TABLE unconditionally.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0014_security_alerts"
down_revision: str | None = "0013_signup_invites"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

SECURITY_ALERTS_TABLE = """
    CREATE TABLE security_alerts (
        dedup_key varchar PRIMARY KEY,
        kind varchar NOT NULL,
        detail varchar,
        first_seen_at timestamptz NOT NULL DEFAULT now(),
        last_seen_at timestamptz NOT NULL DEFAULT now(),
        occurrence_count bigint NOT NULL DEFAULT 1,
        pending_count integer NOT NULL DEFAULT 1,
        sent_at timestamptz
    )"""

SECURITY_ALERT_DAILY_TABLE = """
    CREATE TABLE security_alert_daily (
        day date PRIMARY KEY,
        sent integer NOT NULL DEFAULT 0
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
            "0014 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(SECURITY_ALERTS_TABLE)
    op.execute(
        "CREATE INDEX ix_security_alerts_pending ON security_alerts (last_seen_at)"
        " WHERE pending_count > 0"
    )
    op.execute(SECURITY_ALERT_DAILY_TABLE)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app only
    # records occurrences — only the purger's retention sweep deletes a row.
    op.execute("REVOKE DELETE ON security_alerts FROM secrag_app")
    op.execute("GRANT SELECT, UPDATE, DELETE ON security_alerts TO secrag_purger")
    op.execute("GRANT INSERT, UPDATE ON security_alert_daily TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON security_alert_daily FROM secrag_purger")
    op.execute("REVOKE ALL ON security_alerts FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS security_alert_daily")
    op.execute("DROP TABLE IF EXISTS security_alerts")
