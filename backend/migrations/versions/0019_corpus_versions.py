"""corpus_versions: multi-version corpus coexistence (T17.pre.0, block 17-A)

Revision ID: 0019_corpus_versions
Revises: 0018_switches
Create Date: 2026-12-13

Written against `next`'s head at the time this block started (0017_answer_cache_generation);
renumbered at merge time (fix round 1, 17-A-fix) onto `next`'s actual head after block
`15-switches-be` landed `0018_switches` first -- the collision this docstring warned about.
Renumbered manually in this fix round (the merge itself was done by the fix agent per the
orchestrator's authorization, not `wt_merge.sh`), following `migrations_renumber`'s exact
field convention (filename, `revision`, `down_revision`, `Revision ID:`/`Revises:` docstring
lines) so the result is indistinguishable from what the script would have produced.

**Why (T17.pre.0; `artifacts.kind` dropped from this file's scope per the 17-0 re-check's finding
#2 -- the `artifacts` table does not exist yet, it gets its own migration 0013 in block 17-E):**
Phase 17.pre introduces a SECOND corpus (Cheat Sheet Series + ASVS) that must coexist with today's
OWASP corpus for a clean rollback ("activate the previous version"). `corpus_versions` is the
switch: exactly one row `active`. `chunks.corpus_version` (integer, FK) is a new, ADDITIVE
dimension: a chunk is now unique within `(chunk_uid, corpus_version)` too.

**Expand-only (docs/DEFINITION_OF_DONE.md "Expand/contract"; DEC-075/076):** `chunk_uid`'s
PRE-EXISTING global `UNIQUE` constraint (migration 0001) and the pre-existing GLOBAL HNSW index
(`ix_chunks_embedding`) are both kept, unchanged -- only new columns/constraints/indexes are
added, nothing destructive. This is a DELIBERATE self-reported boundary, not an oversight: the
task text's "uniqueness (chunk_uid, corpus_version)" is satisfied by the ADDITIVE composite unique
constraint below; `chunk_uid` staying globally unique on top of that is a strictly STRONGER
guarantee (a chunk id can never be reused across two corpus versions, only within one), which this
repo's `scripts/ci/migration_guard.py` static check (T15.10.5) would otherwise flag as destructive
SQL requiring an owner-approved `# contract: DEC-xxx` tag. In practice this is never a real
limitation: the second corpus (Cheat Sheet Series + ASVS) produces entirely different document
slugs (hence different `chunk_uid` strings) from today's OWASP Top 10 corpus -- see
`rag_app.indexing._upsert_document`'s own docstring for the matching convention on `documents
.slug`. See `docs/corpus/CORPUS_VERSIONS.md` for the full self-reported-boundary note.

Backfill: every existing chunk becomes corpus_version 1; `corpus_versions` gets its one row,
`(1, active=true)`, matching -- today's 322 chunks, unaffected by this migration's own queries.

Index: a NEW partial HNSW index scoped to the active corpus version (`ix_chunks_embedding_active`,
`WHERE corpus_version = 1` today) is added ALONGSIDE the pre-existing global one -- today's
single-version corpus searches exactly the same rows either way, so eval/latency floors are
unaffected; `rag_app.indexing.activate_corpus_version` drops and recreates this partial index
(only this one, never the global one) when the active version changes. pgvector's
`hnsw.iterative_scan` (a WHERE-filtered-ANN alternative that needs no index rebuild on activation)
was considered instead (T17.pre.0c's own text) but this repo's pinned `pgvector/pgvector:pg16`
image was not checked to confirm that GUC exists on it -- the partial-index approach (zero new
runtime dependency, works on every pgvector version this repo has ever pinned) is adopted instead.
Retiring the now-redundant global index (a real, destructive change, same owner-approval shape as
above) is left to a later block, once it is actually a maintenance/cost concern.

**No purge of inactive versions after 30 days in this migration** -- that is a later operational
job (enough corpus versions must exist first to need one); this migration only prepares the
schema/index the switch itself needs.

Grants (X4 migration map): none needed -- `secrag_app` (full CRUD) and `secrag_backup` (SELECT)
both already cover every FUTURE table/column via `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES`
(confirmed against that file's own header comment); `secrag_purger`/`secrag_retention` have no
reason to touch corpus data.

Downgrade: safe unconditionally -- every statement below only reverses an ADD from `upgrade()`
(drop the new partial index, the new composite unique constraint, the new FK, the new plain index,
the new column, the new table); nothing pre-existing was ever touched.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0019_corpus_versions"
down_revision: str | None = "0018_switches"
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

    # ADDITIVE on top of chunk_uid's pre-existing GLOBAL unique constraint (kept, not
    # dropped -- see the module docstring's "Expand-only" section).
    op.execute(
        "ALTER TABLE chunks ADD CONSTRAINT chunks_chunk_uid_corpus_version_key "
        "UNIQUE (chunk_uid, corpus_version)"
    )
    op.execute("CREATE INDEX ix_chunks_corpus_version ON chunks (corpus_version)")

    # ADDITIVE alongside the pre-existing global `ix_chunks_embedding` (kept, not dropped).
    op.execute(
        "CREATE INDEX ix_chunks_embedding_active ON chunks "
        "USING hnsw (embedding vector_cosine_ops) WHERE corpus_version = 1"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_chunks_embedding_active")
    op.execute("DROP INDEX IF EXISTS ix_chunks_corpus_version")
    op.execute("ALTER TABLE chunks DROP CONSTRAINT chunks_chunk_uid_corpus_version_key")
    op.execute("ALTER TABLE chunks DROP CONSTRAINT chunks_corpus_version_fkey")
    op.execute("ALTER TABLE chunks DROP COLUMN corpus_version")
    op.execute("DROP TABLE corpus_versions")
