"""audit_event_dedup (T15.24.5, block asvs-audit, V16.3.2/V16.3.4)

Revision ID: 0027_audit_event_dedup
Revises: 0026_chunk_hidden_text
Create Date: 2026-12-22

Written against `next`'s head at the time this block started (0023_doc_token_buckets); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.
Renumbered 0024 -> 0026 and rechained onto `next`'s real head (2026-12-26 update merge):
`next` had landed two more migrations since this block's own 0023 pin --
`0024_departments` and `0025_conversation_model` -- so this file followed
`0025_conversation_model`, never 0023, to keep a single alembic head.
Renumbered again 0026 -> 0027 and rechained onto `0026_chunk_hidden_text` (2026-12-29 update
merge): `next` had landed another migration at the 0026 slot this file had already claimed
in the meantime, so this file now follows that one instead, again to keep a single head.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

``audit_event_dedup`` is the dedup/window state for `rag_app.audit.record_deduped_event`
(see that module's docstring, "Dedup" section): `EVENT_AUTHZ_DENIED` (a permission-probing
scanner must not flood `audit_events`, which stays strictly append-only) collapses repeat
occurrences of the SAME `dedup_key` within a short window into ONE atomic
`INSERT ... ON CONFLICT DO UPDATE` (X10, same upsert shape as `login_lockouts`/
`security_alerts`) -- never a SELECT followed by a separate UPDATE. `dedup_key` is a keyed
digest (`rag_app.audit.ip_hmac`, reused on arbitrary string material) -- no personal data,
no FK to `users`, nothing name-matches the X3 scan's `user_id`/`*_hmac` patterns, same
"no purge-step entry beyond the age-based retention sweep" shape as 0014's `security_alerts`
(this is short-lived flood-protection state, not a durable record of user activity).

Grants (X4 migration map):
- `secrag_app`: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on
  every future table -- this migration immediately REVOKEs `DELETE` on `audit_event_dedup`
  (same narrowing shape as 0014's `security_alerts`): the app only ever records an
  occurrence (insert/update its own dedup row); it never deletes one.
- `secrag_retention` (existing role, 0010): gets `SELECT, DELETE` on `audit_event_dedup` --
  the SAME role already sweeping `audit_events` on its own age-based cut-off
  (`rag_app.audit.retention_sweep`), now also running `rag_app.audit.sweep_event_dedup` in
  the SAME daily Job/compose loop, no new Job.

Downgrade: unconditional (no "never a rollback path once real data exists" guard -- this
table carries only short-lived, non-personal flood-protection counters, never a security
record worth refusing to lose).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0027_audit_event_dedup"
down_revision: str | None = "0026_chunk_hidden_text"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_app", "secrag_retention")

AUDIT_EVENT_DEDUP_TABLE = """
    CREATE TABLE audit_event_dedup (
        dedup_key varchar PRIMARY KEY,
        window_started_at timestamptz NOT NULL DEFAULT now(),
        occurrence_count integer NOT NULL DEFAULT 1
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
            "0024 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(AUDIT_EVENT_DEDUP_TABLE)
    op.execute(
        "CREATE INDEX ix_audit_event_dedup_window_started_at"
        " ON audit_event_dedup (window_started_at)"
    )
    op.execute("REVOKE DELETE ON audit_event_dedup FROM secrag_app")
    op.execute("GRANT SELECT, DELETE ON audit_event_dedup TO secrag_retention")


def downgrade() -> None:
    op.execute("REVOKE ALL ON audit_event_dedup FROM secrag_retention")
    op.execute("DROP TABLE audit_event_dedup")
