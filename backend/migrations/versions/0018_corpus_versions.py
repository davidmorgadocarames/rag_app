"""corpus_versions: multi-version corpus coexistence (T17.pre.0, block 17-A)

Revision ID: 0018_corpus_versions
Revises: 0017_answer_cache_generation
Create Date: 2026-12-13

Written against `next`'s head at the time this block started (0017_answer_cache_generation); the
merge script (`tools/ops/wt_merge.sh`, DEC-075) renumbers this onto `next`'s ACTUAL head at merge
time -- block `15-switches-be` also targets `0018` on its own branch, so this number WILL collide
and be renumbered; never renumbered by hand here.

**Why (T17.pre.0; `artifacts.kind` dropped from this file's scope per the 17-0 re-check's finding
#2 -- the `artifacts` table does not exist yet, it gets its own migration 0013 in block 17-E):**
Phase 17.pre introduces a SECOND corpus (Cheat Sheet Series + ASVS) that must coexist with today's
OWASP corpus for a clean rollback ("activate the previous version", PHASE_PLANNING.md Sec 17.pre).
`corpus_versions` is the switch: exactly one row `active`. `chunks.corpus_version` (integer, FK)
replaces the implicit "there is only one corpus" assumption baked into `chunk_uid`'s GLOBAL
uniqueness -- a chunk id is only unique WITHIN a corpus version now: `(chunk_uid, corpus_version)`.

Backfill: every existing chunk becomes corpus_version 1; `corpus_versions` gets its one row,
`(1, active=true)`, matching -- today's 322 chunks, unaffected by this migration's own queries.

Index: the pre-existing GLOBAL HNSW index (`ix_chunks_embedding`, migration 0001) is replaced by a
PARTIAL HNSW index scoped to the active corpus version only (`WHERE corpus_version = 1` today) --
today's single-version corpus searches exactly the same rows either way, so eval/latency floors
are unaffected. Once a second version coexists, only the ACTIVE version's rows are indexed for ANN
search; `rag_app.indexing.activate_corpus_version` drops and recreates this partial index when the
active version changes (see that function's own docstring). pgvector's `hnsw.iterative_scan` (a
WHERE-filtered-ANN alternative that needs no index rebuild on activation) was considered instead
(T17.pre.0c's own text) but this repo's pinned `pgvector/pgvector:pg16` image was not checked to
confirm that GUC exists on it -- the partial-index approach (zero new runtime dependency, works on
every pgvector version this repo has ever pinned) is adopted instead; self-reported boundary, see
`docs/corpus/CORPUS_VERSIONS.md`.

**No purge of inactive versions after 30 days in this migration** -- that is a later operational
job (enough corpus versions must exist first to need one); this migration only prepares the
schema/index the switch itself needs.

Grants (X4 migration map): none needed -- `secrag_app` (full CRUD) and `secrag_backup` (SELECT)
both already cover every FUTURE table/column via `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES`
(confirmed against that file's own header comment); `secrag_purger`/`secrag_retention` have no
reason to touch corpus data.

Downgrade: drops the partial index, recreates the original global one, drops the composite unique
constraint + `corpus_version` column (restoring `chunk_uid`'s own global uniqueness) and drops
`corpus_versions` -- refused if more than one corpus version row exists (a downgrade at that point
would silently merge two corpora under one global `chunk_uid` namespace).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0018_corpus_versions"
down_revision: str | None = "0017_answer_cache_generation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CORPUS_VERSIONS_TABLE = """
    CREATE TABLE corpus_versions (
        version integer PRIMARY KEY,
        active boolean NOT NULL DEFAULT false,
        created_at timestamptz NOT NULL DEFAULT now(),
        retired_at timestamptz
    )"""


def upgrade() -> None:
    op.execute(CORPUS_VERSIONS_TABLE)
    op.execute("INSERT INTO corpus_versions (version, active) VALUES (1, true)")

    op.execute("ALTER TABLE chunks ADD COLUMN corpus_version integer")
    op.execute("UPDATE chunks SET corpus_version = 1")
    op.execute("ALTER TABLE chunks ALTER COLUMN corpus_version SET NOT NULL")
    op.execute("ALTER TABLE chunks ALTER COLUMN corpus_version SET DEFAULT 1")
    op.execute(
        "ALTER TABLE chunks ADD CONSTRAINT chunks_corpus_version_fkey "
        "FOREIGN KEY (corpus_version) REFERENCES corpus_versions(version)"
    )

    op.execute("ALTER TABLE chunks DROP CONSTRAINT chunks_chunk_uid_key")
    op.execute(
        "ALTER TABLE chunks ADD CONSTRAINT chunks_chunk_uid_corpus_version_key "
        "UNIQUE (chunk_uid, corpus_version)"
    )
    op.execute("CREATE INDEX ix_chunks_corpus_version ON chunks (corpus_version)")

    op.execute("DROP INDEX IF EXISTS ix_chunks_embedding")
    op.execute(
        "CREATE INDEX ix_chunks_embedding_active ON chunks "
        "USING hnsw (embedding vector_cosine_ops) WHERE corpus_version = 1"
    )


def downgrade() -> None:
    bind = op.get_bind()
    version_count = bind.execute(text("SELECT count(*) FROM corpus_versions")).scalar_one()
    if version_count > 1:
        raise RuntimeError(
            "refusing to downgrade 0018_corpus_versions: more than one corpus_versions row "
            "exists (downgrading would silently merge them under chunk_uid's restored GLOBAL "
            "uniqueness) -- retire every version except one first"
        )

    op.execute("DROP INDEX IF EXISTS ix_chunks_embedding_active")
    op.execute(
        "CREATE INDEX ix_chunks_embedding ON chunks USING hnsw (embedding vector_cosine_ops)"
    )
    op.execute("DROP INDEX IF EXISTS ix_chunks_corpus_version")
    op.execute("ALTER TABLE chunks DROP CONSTRAINT chunks_chunk_uid_corpus_version_key")
    op.execute("ALTER TABLE chunks ADD CONSTRAINT chunks_chunk_uid_key UNIQUE (chunk_uid)")
    op.execute("ALTER TABLE chunks DROP CONSTRAINT chunks_corpus_version_fkey")
    op.execute("ALTER TABLE chunks DROP COLUMN corpus_version")
    op.execute("DROP TABLE corpus_versions")
