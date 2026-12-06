"""answer_cache_generation: cross-process answer-cache invalidation counter (M-1, block
cache-A-fix, 2026-12-05 audit of block cache-A)

Revision ID: 0017_answer_cache_generation
Revises: 0016_mfa_lockout
Create Date: 2026-12-06

Written against `next`'s head at the time this block started (0016_mfa_lockout); the merge
script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at merge
time if another block has landed a migration there first -- never renumbered by hand.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new, one-row table;
the previous image never reads or writes it.

**Why (M-1, the 2026-12-05 audit of block cache-A):** `rag_app.cache.AnswerCache.
invalidate_all()` only ever clears the CALLING process' own in-memory cache. The indexing
CLI (`python -m rag_app.indexing`) and the purger (its own container/CronJob, role
`secrag_purger`) each call it today after writing/purging data, but that flushes THEIR OWN
process' cache, never the backend's -- the one process actually serving cached answers to
chat requests. This one-row counter (`id = 1`), bumped by both of those processes every
time they flush (`rag_app.cache.bump_cache_generation`), lets the BACKEND notice a flush
happened elsewhere by reading this single row through its own, already-open request
session (`rag_app.cache._CrossProcessGenerationTracker`, polled at most once every a few
seconds -- a cheap `SELECT`, never a per-lookup round trip, and never a connection of its
own) and flush its OWN in-process cache the first time the number changes. Same "one row,
checked cheaply, written by whoever changed the underlying truth" shape as
`master_key_fingerprint` (migration 0005) -- `id smallint PRIMARY KEY CHECK (id = 1)`.

No personal data; a bare integer counter and a timestamp.

Grants (X4 migration map):
- `secrag_app`: covered by `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` (full CRUD on every
  future table) -- the backend only ever SELECTs this row; the indexing CLI (same
  `DATABASE_URL`/`secrag_app` role as the backend) UPDATEs it after a re-index.
- `secrag_purger`: no default privileges (unlike `secrag_app`/`secrag_backup`/
  `secrag_retention`, see `db/roles.sql`'s own header comment) -- needs an explicit grant,
  same shape as 0016's `mfa_lockouts` grant, since the purger container/CronJob runs under
  this role and must bump the SAME row after an erasure purge.
- `secrag_backup`: already covered by its own blanket `ALTER DEFAULT PRIVILEGES` (SELECT).

Downgrade: always safe -- a cache-invalidation counter is pure operational state, nothing
that must outlive the table; DROP TABLE unconditionally (same reasoning as 0016's).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0017_answer_cache_generation"
down_revision: str | None = "0016_mfa_lockout"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

ANSWER_CACHE_GENERATION_TABLE = """
    CREATE TABLE answer_cache_generation (
        id smallint PRIMARY KEY CHECK (id = 1),
        generation bigint NOT NULL DEFAULT 0,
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
            "0017 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(ANSWER_CACHE_GENERATION_TABLE)
    op.execute("INSERT INTO answer_cache_generation (id, generation) VALUES (1, 0)")
    op.execute("GRANT SELECT, UPDATE ON answer_cache_generation TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON answer_cache_generation FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS answer_cache_generation")
