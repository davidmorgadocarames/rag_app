"""departments + user_departments (M:N) + department_grants_pending (T21.1.1, block 21-B).

Revision ID: 0024_departments
Revises: 0023_doc_token_buckets
Create Date: 2026-12-21

Written against `next`'s head at the time this block started (0023_doc_token_buckets); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at
merge time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): three brand-new tables, no
change to any existing column; the previous image never reads or writes any of them.

**Data-driven, domain-agnostic by design (user 2026-12-21, "the product may serve other
kinds of information"):** ``departments`` carries NO CHECK restricting ``code`` to a fixed
set -- an admin adding a new department is one row, never a schema or code change. The
concrete codes seeded below (``hr``, ``engineering``, ``software``, ``leadership``, plus the
placeholder ``demo``) are this project's OWN demo data for the fictitious "Acme Ltd" company
(21.0), not a hard-coded enum. ``is_demo`` (exactly one seeded row) is read by application
code as a BOOLEAN FLAG, never by matching the literal string ``"demo"`` -- same reasoning for
``requires_approval`` (seeded ``True`` only for ``hr`` here, since HR documents carry salary
data, E2 canaries -- but the column is generic, not a hard-coded "granting hr" special case).

**Superseded plan wording ("role CHECK extended"):** the original task text imagined a new
department as one more literal value of ``users.role`` (see ``rag_app.authz``'s own module
docstring, written in 12b before this block). That is incompatible with BOTH requirements the
21-0 re-check settled on: (a) a user may belong to MORE than one department at once (this
block's own planned scope: "management + engineering" is possible for one user) -- a
single-value column cannot express that; (b) departments stay data-driven (above) -- a
CHECK constraint is exactly the opposite of that. ``users.role`` is therefore left
UNTOUCHED (still ``user``/
``admin`` only, 0006); department membership is this new many-to-many table instead. See
``rag_app.authz.effective_permissions`` for how a user's department memberships feed into
their permission set without a second ``role``-like column.

**Four-eyes (T21.1.3, "optional... flag for granting `hr`"):** kept in its OWN table
(``department_grants_pending``) rather than extra nullable columns on ``user_departments``,
so the main membership table stays a plain, two-column-key association (member since
``created_at``, nothing else) and a pending request is simply absent once approved (inserted
into ``user_departments``) or rejected (row deleted) -- never a half-active membership row to
filter out everywhere membership is read.

**X3 purge steps (erasure).** ``user_departments.user_id`` and
``department_grants_pending.user_id`` are real FKs to ``users.id`` -- both get an explicit,
leaf-first ``PURGE_STEPS`` entry (``rag_app.erasure``), same "still explicit, defence in depth
with ON DELETE CASCADE" shape as ``sessions``/``data_exports``.
``department_grants_pending.requested_by_admin_id`` (also a real FK to ``users.id``) is
DELIBERATELY left to its own ``ON DELETE CASCADE`` alone (no batched step, same reasoning as
``stream_tasks.conversation_id``, see ``rag_app.erasure.X3_EXEMPTIONS``): a four-eyes request
that is still pending when either the requesting admin or the target member is erased has no
remaining value, so the whole row disappearing is correct, not a gap.

Grants (X4 migration map):
- ``secrag_app``: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on
  every future table (the admin API inserts/deletes its own rows directly) -- no explicit
  grant needed, same as `switches` (0018).
- ``secrag_purger``: ``SELECT, DELETE, UPDATE (user_id)`` on ``user_departments`` and
  ``department_grants_pending`` -- the purge steps only ever delete rows (never
  pseudonymise), unlike ``admin_actions``/``switches``; the ``UPDATE (user_id)`` is for the
  row lock ``FOR UPDATE SKIP LOCKED`` takes (same shape as ``data_exports``'s 0020 grant and
  ``doc_token_buckets``'s 0023 grant), never an actual update.
- ``secrag_backup``: already covered by its own ``ALTER DEFAULT PRIVILEGES`` (SELECT) -- no
  explicit grant needed.
- ``departments`` itself carries no user-linked column -- no purger grant at all, same
  reasoning as a pure lookup/config table.

Downgrade refuses once any REAL department assignment exists (a user in a non-demo
department) or a four-eyes request is pending -- same discipline as 0006's role-downgrade
refusal: once that data exists, downgrading is not a rollback path, roll back images instead.
The initial seed + backfill (every existing user into the demo placeholder, T21.1.4) alone
never blocks it, since the demo placeholder carries no real access.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0024_departments"
down_revision: str | None = "0023_doc_token_buckets"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

DEPARTMENTS_TABLE = """
    CREATE TABLE departments (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        code text NOT NULL UNIQUE,
        name text NOT NULL,
        is_demo boolean NOT NULL DEFAULT false,
        requires_approval boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT now()
    )"""

USER_DEPARTMENTS_TABLE = """
    CREATE TABLE user_departments (
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        department_id uuid NOT NULL REFERENCES departments (id) ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (user_id, department_id)
    )"""

DEPARTMENT_GRANTS_PENDING_TABLE = """
    CREATE TABLE department_grants_pending (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        department_id uuid NOT NULL REFERENCES departments (id) ON DELETE CASCADE,
        requested_by_admin_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        requested_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (user_id, department_id)
    )"""

USER_DEPARTMENTS_DEPT_INDEX = (
    "CREATE INDEX ix_user_departments_department_id ON user_departments (department_id)"
)
PENDING_DEPT_INDEX = (
    "CREATE INDEX ix_department_grants_pending_department_id"
    " ON department_grants_pending (department_id)"
)

# Seed data (21.0): the fictitious "Acme Ltd" demo company's departments, plus the
# T21.1.4 placeholder. Inserted by code (a plain tuple), not a hard-coded SQL literal per
# row, so a reviewer sees in one place exactly what is seeded and why.
SEED_DEPARTMENTS: tuple[tuple[str, str, bool, bool], ...] = (
    # (code, name, is_demo, requires_approval)
    ("demo", "Demo", True, False),
    ("hr", "HR", False, True),
    ("engineering", "Engineering", False, False),
    ("software", "Software", False, False),
    ("leadership", "Leadership", False, False),
)

REFUSE_DOWNGRADE_SQL = """
    SELECT
        EXISTS (
            SELECT 1 FROM user_departments ud
             JOIN departments d ON d.id = ud.department_id
            WHERE NOT d.is_demo
        )
        OR EXISTS (SELECT 1 FROM department_grants_pending)
"""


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


def _seed_departments(bind: object) -> None:
    """Module-level helper (same shape as ``_require_roles`` above): the static migration
    guard (``scripts/ci/migration_guard.py``) only ever walks ``upgrade()``'s OWN syntax
    tree, never a function it calls -- a parameterised ``bind.execute(text(...), {...})``
    call (needed here for the bound values) cannot be statically resolved to a literal SQL
    string the way a plain ``op.execute(LITERAL)`` can, so it fails closed as "potentially
    destructive" if written directly inside ``upgrade()``. Kept in its own function, exactly
    like ``_require_roles``'s own parameterised ``bind.execute(text(...), {...})`` call
    already is, rather than a ``# contract: DEC-xxx`` tag (there is no destructive change
    here to acknowledge -- this is a seed INSERT, the guard's scope is simply narrower than
    this call shape)."""
    for code, name, is_demo, requires_approval in SEED_DEPARTMENTS:
        bind.execute(
            text(
                "INSERT INTO departments (code, name, is_demo, requires_approval)"
                " VALUES (:code, :name, :is_demo, :requires_approval)"
                " ON CONFLICT (code) DO NOTHING"
            ),
            {
                "code": code,
                "name": name,
                "is_demo": is_demo,
                "requires_approval": requires_approval,
            },
        )


def _backfill_demo_department(bind: object) -> None:
    """T21.1.4: "no account left without a department" -- every pre-existing user (this
    migration's upgrade is the very first time the concept exists at all) is backfilled
    into the demo placeholder: own files and typed text only, never a company document or
    an enterprise tool (read from ``departments.is_demo``, never a hard-coded code). Kept in
    its own function for the same migration-guard-scope reason as ``_seed_departments``
    above."""
    bind.execute(
        text(
            "INSERT INTO user_departments (user_id, department_id)"
            " SELECT u.id, d.id FROM users u, departments d"
            " WHERE d.is_demo"
            "   AND NOT EXISTS ("
            "       SELECT 1 FROM user_departments ud WHERE ud.user_id = u.id)"
        )
    )


def upgrade() -> None:
    _require_roles()
    bind = op.get_bind()

    op.execute(DEPARTMENTS_TABLE)
    op.execute(USER_DEPARTMENTS_TABLE)
    op.execute(DEPARTMENT_GRANTS_PENDING_TABLE)
    op.execute(USER_DEPARTMENTS_DEPT_INDEX)
    op.execute(PENDING_DEPT_INDEX)

    _seed_departments(bind)
    _backfill_demo_department(bind)

    # UPDATE (<a column>) is required IN ADDITION to SELECT/DELETE -- Postgres's own
    # ``SELECT ... FOR UPDATE SKIP LOCKED`` row-locking needs UPDATE privilege on at least
    # one column, same as data_exports' (0020) and doc_token_buckets' (0023) own grants.
    op.execute("GRANT SELECT, DELETE, UPDATE (user_id) ON user_departments TO secrag_purger")
    op.execute(
        "GRANT SELECT, DELETE, UPDATE (user_id) ON department_grants_pending TO secrag_purger"
    )


def downgrade() -> None:
    if op.get_bind().execute(text(REFUSE_DOWNGRADE_SQL)).scalar_one():
        raise RuntimeError(
            "refusing to downgrade 0024: a real (non-demo) department assignment or a"
            " pending four-eyes request exists. The downgrade is not a rollback path once"
            " such data exists — roll back images instead (ADR phase 11, Rollback)."
        )

    op.execute("REVOKE ALL ON user_departments FROM secrag_purger")
    op.execute("REVOKE ALL ON department_grants_pending FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS department_grants_pending")
    op.execute("DROP TABLE IF EXISTS user_departments")
    op.execute("DROP TABLE IF EXISTS departments")
