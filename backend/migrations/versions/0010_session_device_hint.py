"""sessions.device_hint (expand) + security audit log + daily token budget

Revision ID: 0010_session_device_hint
Revises: 0009_conversation_summary
Create Date: 2026-11-29

T15.2.1 (block 15-B): a short, coarse browser/OS label on each ``sessions`` row, computed
from the ``User-Agent`` header at session-creation time by
``rag_app.sessions.device_hint_from_user_agent`` -- never the raw header string, never an
IP address. Powers ``GET /account/sessions`` ("which of my devices is this").

Authored here, early, as the FIRST piece of migration 0010 (PARALLEL_PLAN.md 15-B notes):
block 15-C (T15.3.1, the security audit log) extends this SAME file with its own
``audit_events``/retention additions once it starts -- do not bump the revision number for
that; append to this file instead, same discipline as any other multi-task migration this
project has not needed before now (0010 is a new precedent, documented here so 15-C's own
author does not have to rediscover it).

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): a plain, nullable column add --
the previous image keeps reading/writing ``sessions`` exactly as before (it simply never
sets or reads this column). No grant statement needed (X4 migration map): ``sessions``
already has its table-level grants from 0006 (``secrag_purger``'s leaf-table triple,
``secrag_backup``'s SELECT) -- a new COLUMN on an already-granted table needs nothing new,
same precedent as 0009's ``summary_encrypted``.

Purge (X3): no new ``PURGE_STEPS`` entry -- ``device_hint`` lives on the ``sessions`` table,
whose existing purge/erasure path already deletes the WHOLE row (``rag_app.erasure``,
``rag_app.sessions.revoke_all``); there is no separate per-column step for any other
``sessions`` column either.

Downgrade refuses while any session holds a (non-null) hint: losing it silently would be a
real (if minor) regression, not just an inconvenience -- same "never a rollback path once
such data exists" discipline as 0009's ``summary_encrypted``; roll back images instead (ADR
phase 11, Rollback).

---

**T15.3.1 (block 15-C), appended to this SAME file (see the note above):** the security
audit log and the daily token-budget table (used by 15-D's per-user LLM cap), plus the
restricted "app" DB role's FIRST real grants.

``audit_events``: an opaque, nullable ``user_id`` with **no FK at all** (not even
``ON DELETE SET NULL`` -- stronger than ``admin_actions.admin_user_id``'s shape, because the
restricted app role must never be able to make an erasure fail by holding a lock the FK
would need, and the row must outlive the referenced account by design). ``admin_actions``
rows that exist today are copied in (one ``INSERT ... SELECT``) so the dashboard's history
is continuous; writes switch to ``audit_events`` from here on
(``rag_app.admin_audit.record_admin_action`` also writes the generic event now) --
``admin_actions`` itself is KEPT, not dropped (a later contract release drops it, per the
expand-only discipline this migration map already follows for every other table).

``daily_token_budget``: per-user, per-day token counter for 15-D's LLM cost cap -- created
here (not in 15-D's own migration) because Phase 15 authors exactly one migration (0010,
per PHASE_PLANNING's migration map); 15-D adds the code that reads/writes it. ``user_id`` HAS
a real FK (``ON DELETE CASCADE``) here, unlike ``audit_events`` -- it is a pure usage
counter, never a security record, so there is no reason to keep it once the account is gone;
the cascade is defence in depth, and the batched purge step below (leaf-first, before
``users``) is the primary, resumable mechanism (same split as every other table here).

Grants (X4 migration map). ``secrag_app`` (created ``NOLOGIN`` in ``db/roles.sql``; this is
the FIRST migration that grants it anything -- every earlier migration ran the app as the DB
OWNER) gets broad CRUD on every table that exists NOW via a blanket
``GRANT ... ON ALL TABLES`` (covers an in-place upgrade of an already-migrated database;
``db/roles.sql``'s own ``ALTER DEFAULT PRIVILEGES`` separately covers whatever a LATER
migration creates on a fresh database), narrowed immediately after for the three tables
where broad access is wrong: ``audit_events`` (append-only -- INSERT/SELECT only, T15.3.3),
``master_key_fingerprint`` (write-once at first boot, ``rag_app.keycheck`` -- INSERT/SELECT
only, never UPDATE/DELETE, or the mismatch check this table exists for could itself be
defeated) and ``purger_runs`` (purger/Job bookkeeping -- read-only for the app: SELECT only,
found needed for real once the app ran as secrag_app, T15.3.7/15-C2 -- the admin dashboard's
own erasure panel reads the latest run's status through the API's own session; it never
writes). A future append-only-shaped table must repeat the same narrow ``REVOKE`` pattern in ITS
OWN migration (``db/roles.sql``'s default privileges would otherwise hand it broad access
too). ``secrag_app`` gets exactly one column back on ``audit_events`` -- ``UPDATE (target)``
(15-C-fix3/15-C2) -- for the request-path erasure scrub, which runs through the API's own
session; every other column on that table stays append-only (T15.3.3, proven by a REAL
connection in ``security/test_db_roles.py``, including this one column's own negative
control). ``secrag_purger`` gets ``UPDATE (user_id)`` on ``audit_events`` (pseudonymisation,
leaf-first, same shape as the existing ``admin_actions`` step) and ``SELECT, DELETE`` on
``daily_token_budget`` (purge step, leaf-first). ``secrag_retention`` (new role, created
``NOLOGIN`` in ``db/roles.sql``) gets ``SELECT, DELETE`` on ``audit_events`` only -- the age
cut-off is enforced by the retention Job's own query (``rag_app.audit.retention_sweep``),
not by a DB-level constraint, same pattern as ``rag_app.lockout.purge_expired_lockouts``.

Purge steps (X3): ``audit_events`` (pseudonymise -- null ``user_id``, row KEPT, leaf-first
before ``users``) and ``daily_token_budget`` (delete -- no reason to keep a dead account's
usage counters) are both added to ``rag_app.erasure.PURGE_STEPS`` in the SAME commit as this
migration (see that module); ``X3_SCAN_SQL``'s name-based scan would otherwise flag both
tables' ``user_id`` column as uncovered.

Downgrade refuses while any ``audit_events`` row still carries a non-NULL ``user_id`` (same
"never a rollback path once real data exists" rule as every other table here) -- a fully
pseudonymised/empty audit log can be dropped; ``daily_token_budget`` has no such guard (pure
usage counters, never a security record) and is dropped unconditionally once the audit guard
and the pre-existing ``device_hint`` guard both pass. Grants are revoked in the reverse order
they were given.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0010_session_device_hint"
down_revision: str | None = "0009_conversation_summary"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REFUSE_DOWNGRADE_SQL = "SELECT EXISTS (SELECT 1 FROM sessions WHERE device_hint IS NOT NULL)"

AUDIT_REFUSE_DOWNGRADE_SQL = "SELECT EXISTS (SELECT 1 FROM audit_events WHERE user_id IS NOT NULL)"

# T15.3.1/T15.3.7: the first migration to grant the restricted app role anything -- it must
# already exist (db/roles.sql, applied before every migrate: compose, CI, the gate, Azure).
REQUIRED_AUDIT_ROLES = ("secrag_app", "secrag_retention", "secrag_purger")

AUDIT_EVENTS_TABLE = """
    CREATE TABLE audit_events (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        event_type varchar NOT NULL,
        user_id uuid,
        target varchar,
        result varchar NOT NULL,
        ip_hmac varchar,
        created_at timestamptz NOT NULL DEFAULT now()
    )"""

DAILY_TOKEN_BUDGET_TABLE = """
    CREATE TABLE daily_token_budget (
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        day date NOT NULL,
        tokens_used bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (user_id, day)
    )"""

COPY_ADMIN_ACTIONS_SQL = """
    INSERT INTO audit_events (event_type, user_id, target, result, created_at)
    SELECT 'admin_action', admin_user_id, action || ':' || COALESCE(target, ''), result,
           created_at
      FROM admin_actions
"""

AUDIT_GRANTS = (
    # secrag_app (X4): broad CRUD on every table that exists now, then narrowed below.
    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO secrag_app",
    "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO secrag_app",
    "REVOKE UPDATE, DELETE ON audit_events FROM secrag_app",
    "REVOKE UPDATE, DELETE ON master_key_fingerprint FROM secrag_app",
    # T15.3.7/15-C2: SELECT only (never INSERT/UPDATE/DELETE -- the purger/Job is the only
    # writer) -- found for real once the app ran as secrag_app: the admin dashboard's own
    # erasure panel (api/admin.py's _erasure_payload) reads the latest purger_runs row
    # through the API's own session to show "last run" status; it never writes to it.
    "REVOKE INSERT, UPDATE, DELETE ON purger_runs FROM secrag_app",
    # 15-C-fix3/15-C2 (T15.3.7 cutover): the request-path erasure scrub
    # (rag_app.erasure._short_step) pseudonymises audit_events.target for login_failure/
    # lockout rows WHILE the live email is still known, through the API's own session --
    # now genuinely secrag_app (T15.3.7), so it needs this one column back, never the whole
    # table (append-only still holds for every other column, T15.3.3).
    "GRANT UPDATE (target) ON audit_events TO secrag_app",
    # secrag_purger: pseudonymisation + token-budget purge step. UPDATE (user_id) on BOTH
    # tables -- even on daily_token_budget, whose purge step only ever DELETEs -- because
    # the leaf-first batched CTE's "FOR UPDATE SKIP LOCKED" row lock itself needs an UPDATE
    # privilege on some column, same as 0005's own "column UPDATE (id), for FOR UPDATE SKIP
    # LOCKED" precedent on messages/conversations/email_verification_tokens.
    "GRANT SELECT, UPDATE (user_id) ON audit_events TO secrag_purger",
    "GRANT SELECT, DELETE, UPDATE (user_id) ON daily_token_budget TO secrag_purger",
    # secrag_retention (T15.3.4): DELETE only, audit_events only.
    "GRANT SELECT, DELETE ON audit_events TO secrag_retention",
)


def _require_roles() -> None:
    bind = op.get_bind()
    present = set(
        bind.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:names)"),
            {"names": list(REQUIRED_AUDIT_ROLES)},
        ).scalars()
    )
    missing = [r for r in REQUIRED_AUDIT_ROLES if r not in present]
    if missing:
        raise RuntimeError(
            "0010 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    op.execute("ALTER TABLE sessions ADD COLUMN device_hint varchar")

    _require_roles()

    op.execute(AUDIT_EVENTS_TABLE)
    op.execute("CREATE INDEX ix_audit_events_created_at ON audit_events (created_at)")
    op.execute("CREATE INDEX ix_audit_events_event_type ON audit_events (event_type)")
    op.execute("CREATE INDEX ix_audit_events_user_id ON audit_events (user_id)")

    op.execute(DAILY_TOKEN_BUDGET_TABLE)

    op.execute(COPY_ADMIN_ACTIONS_SQL)

    for grant in AUDIT_GRANTS:
        op.execute(grant)


def downgrade() -> None:
    bind = op.get_bind()
    # DA-15-C-2: `AUDIT_REFUSE_DOWNGRADE_SQL` references `audit_events` directly, which
    # Postgres must resolve at PARSE time -- same reasoning as
    # `scripts/azure/sql/diag_counts.sql`'s own `to_regclass` guard note (a CASE/`to_regclass`
    # check INSIDE the same statement does not help; the table reference is still resolved
    # before any condition runs). A database that already ran a PRE-15-C-fix copy of this
    # SAME revision id (0010 was extended in place, not given a new revision -- see this
    # file's own module docstring) never created `audit_events` at all, so it must never even
    # be sent that query -- guarded here as a separate, existence-only statement first, same
    # two-step shape as diag_counts.sql's `\if :has_sessions`.
    audit_events_exists = bind.execute(
        text("SELECT to_regclass('audit_events') IS NOT NULL")
    ).scalar_one()
    if audit_events_exists and bind.execute(text(AUDIT_REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0010: an audit_events row still carries a user_id. The"
            " downgrade is not a rollback path once such data exists — roll back images"
            " instead (ADR phase 11, Rollback)."
        )
    if bind.execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0010: a session holds a device hint. The downgrade is"
            " not a rollback path once such data exists — roll back images instead (ADR"
            " phase 11, Rollback)."
        )

    op.execute("REVOKE ALL ON audit_events FROM secrag_retention")
    op.execute("REVOKE ALL ON daily_token_budget FROM secrag_purger")
    op.execute("REVOKE ALL ON audit_events FROM secrag_purger")
    op.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM secrag_app")
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM secrag_app")
    op.execute("DROP TABLE IF EXISTS daily_token_budget")
    op.execute("DROP TABLE IF EXISTS audit_events")
    op.execute("ALTER TABLE sessions DROP COLUMN IF EXISTS device_hint")
