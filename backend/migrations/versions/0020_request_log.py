"""request_log: metadata-only live requests panel log (T15.15.1, block 15-reqpanel-be)

Revision ID: 0020_request_log
Revises: 0019_corpus_versions
Create Date: 2026-12-14

Written against `next`'s head at the time this block started (0019_corpus_versions); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

See `rag_app.db.models.RequestLog`'s own docstring for the full shape/semantics (metadata
only -- time, pseudonymous user id, kind, result, latency, tokens, suspicion reason, IP as
HMAC only; never request/response content).

**X3 purge step (erasure).** `user_id` carries NO FK at all -- same shape as `audit_events`
(0010): the purger's own batched, leaf-first purge step nulls it (see
`rag_app.erasure.PURGE_STEPS`'s new `request_log` entry, added in the SAME commit as this
migration), never relying on a FK's `ON DELETE SET NULL` (there is none here).

**Retention (DEC-106, 7 days, configurable: `rag_app.request_log.store.
REQUEST_LOG_RETENTION_DAYS`).** Age-based, same shape as `rag_app.audit.retention_sweep` --
`secrag_retention` gets `SELECT, DELETE` on this table only, exactly like its existing grant
on `audit_events`.

Grants (X4 migration map). `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives
`secrag_app` full CRUD on this brand-new table (a fresh database) -- narrowed immediately
after, same "append-only" shape as `audit_events` (0010): `secrag_app` keeps only
`INSERT, SELECT` (this table is a request-time log, never read back and rewritten by the
app itself). `secrag_purger` gets `SELECT, UPDATE (user_id)` (X3 pseudonymisation).
`secrag_retention` gets `SELECT, DELETE` (the age-based sweep). `secrag_backup` is already
covered by its own `ALTER DEFAULT PRIVILEGES` -- no explicit grant needed.

Downgrade: always safe -- a metadata-only operational log never carries anything that must
outlive this table (same reasoning as 0018's `switches`); DROP TABLE unconditionally.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0020_request_log"
down_revision: str | None = "0019_corpus_versions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_app", "secrag_purger", "secrag_retention")

REQUEST_LOG_TABLE = """
    CREATE TABLE request_log (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        created_at timestamptz NOT NULL DEFAULT now(),
        user_id uuid,
        kind varchar NOT NULL,
        result varchar NOT NULL,
        latency_ms integer,
        tokens integer,
        suspicion_reason varchar,
        ip_hmac varchar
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
            "0020 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(REQUEST_LOG_TABLE)
    op.execute("CREATE INDEX ix_request_log_created_at ON request_log (created_at)")
    op.execute("CREATE INDEX ix_request_log_user_id ON request_log (user_id)")
    op.execute("CREATE INDEX ix_request_log_kind ON request_log (kind)")
    op.execute("CREATE INDEX ix_request_log_suspicion_reason ON request_log (suspicion_reason)")
    op.execute("REVOKE UPDATE, DELETE ON request_log FROM secrag_app")
    op.execute("GRANT SELECT, UPDATE (user_id) ON request_log TO secrag_purger")
    op.execute("GRANT SELECT, DELETE ON request_log TO secrag_retention")


def downgrade() -> None:
    op.execute("REVOKE ALL ON request_log FROM secrag_retention")
    op.execute("REVOKE ALL ON request_log FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS request_log")
