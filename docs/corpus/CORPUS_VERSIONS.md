# Corpus versions: multi-corpus coexistence + the extended fetch

> T17.pre.0 / T17.pre.0a / T17.pre.0b / T17.pre.0c / T17.pre.2 (block `17-A`); T17.pre.3 /
> T17.pre.5 (block `17-B`, ingest + activate + promotion procedure). Code:
> `backend/migrations/versions/0019_corpus_versions.py`, `backend/src/rag_app/indexing.py`,
> `backend/src/rag_app/retrieval.py`, `backend/src/rag_app/ingestion/pipeline.py`,
> `backend/src/rag_app/ingestion/__main__.py`, `scripts/fetch_corpus.py`,
> `scripts/promote_corpus_version.sh`. Tests: `backend/tests/test_corpus_versions.py`,
> `backend/tests/test_indexing.py`, `backend/tests/test_retrieval.py`,
> `backend/tests/test_fetch_corpus_extended.py`, `backend/tests/test_ingestion_pipeline.py`,
> `backend/tests/test_ingestion_main.py`.

## Why

Phase 17.pre loads a second corpus (the full OWASP Cheat Sheet Series + ASVS) that must
coexist with today's OWASP corpus, with a clean rollback path ("activate the previous
version"). Before this block there was no notion of "which corpus is this chunk from" at
all: `chunk_uid` was globally unique and every index run wiped and replaced the WHOLE
`documents`/`chunks` tables.

## Schema (migration 0018)

- `corpus_versions(version integer PRIMARY KEY, active boolean, created_at, retired_at)` --
  exactly one row is `active` at a time.
- `chunks.corpus_version integer NOT NULL REFERENCES corpus_versions(version)`, backfilled
  to `1` for every existing chunk; `corpus_versions` gets its matching `(1, active=true)`
  row.
- A new, ADDITIVE unique constraint `(chunk_uid, corpus_version)` on `chunks` -- the
  pre-existing GLOBAL `chunk_uid` unique constraint (migration 0001) is kept, not dropped
  (expand-only, see the migration's own docstring): `chunk_uid` stays unique across EVERY
  corpus version, a strictly stronger guarantee than the task text's composite uniqueness
  asked for, chosen specifically to avoid a destructive, owner-sign-off-requiring change.
- A new PARTIAL HNSW index scoped to the active version (`ix_chunks_embedding_active`,
  `WHERE corpus_version = 1` today) is added ALONGSIDE the pre-existing global
  `ix_chunks_embedding` (also kept, not dropped); `rag_app.indexing.activate_corpus_version`
  drops and rebuilds only the partial one whenever the active version changes.

## Indexing (`rag_app.indexing`)

- `index_chunks(..., corpus_version=1)`: scoped upsert, not a global wipe. `DELETE FROM
  chunks WHERE corpus_version = :v` replaces the old unconditional
  `session.query(Chunk).delete()`; documents are upserted by `slug`
  (`INSERT ... ON CONFLICT (slug) DO UPDATE`) instead of being wiped at all, so indexing
  one corpus version never cascades into deleting another version's documents/chunks
  through the `chunks.document_id` foreign key.
- `register_corpus_version(session, version, active=False)`: creates the `corpus_versions`
  row a new version needs before it can be indexed (the FK requires it to exist first).
- `activate_corpus_version(session, version)`: flips which version is `active` and
  rebuilds the partial HNSW index to match -- calling it with the PREVIOUS version IS the
  corpus rollback the plan calls for; no chunk/document data is touched.

## Retrieval (`rag_app.retrieval`)

`hybrid_search`/`_vector_uids`/`_bm25_uids`/`_load_chunks` all gained a `corpus_version`
parameter. `version` keeps meaning the OWASP **edition** filter ("2021", "2025", ...),
unchanged; `corpus_version` is the new, separate "which loaded corpus" filter. `None`
(every caller today) resolves to whichever `corpus_versions` row is `active`, in the SAME
SQL statement (`COALESCE(:corpus_version, (SELECT version FROM corpus_versions WHERE
active LIMIT 1))`) -- no extra round trip, and existing unit tests that monkeypatch these
functions away entirely are unaffected. Because today's whole corpus is backfilled as
version 1 = active, this changes nothing for the existing eval/latency floors.

## Fetch (T17.pre.2, `scripts/fetch_corpus.py`)

`--extended` fetches the FULL Cheat Sheet Series + ASVS (via the GitHub Contents API
directory listing, not a hand-typed subset) into their own directory/manifest
(`data/raw_md_extended/`, `data/corpus_manifest_extended.json`) -- the documented default
command (`python scripts/fetch_corpus.py`, README.md Sec 4) is unaffected. `write_manifest`
now validates every item's `title`/`notes`/`url` through `rag_app.corpus.metadata_validate`
(T17.pre.6) before writing, and records the corpus's CC BY-SA attribution
(`DEFAULT_PROFILE.attribution`) once at the manifest's top level -- the wiring
`docs/corpus/CORPUS_PROFILE.md`'s own "self-reported boundaries" named as not done yet.

## Ingesting a second corpus version (T17.pre.3, block 17-B)

The extended fetch's manifest is now wired into the ingestion pipeline, into its OWN
output directories so it never overwrites the default corpus (version 1):

```bash
# 1. fetch (heavy: real network, ~100+ files) -- already covered by block 17-A
python scripts/fetch_corpus.py --extended

# 2. ingest into separate dirs (never touches data/markdown or data/chunks)
cd backend && PYTHONPATH=src python -m rag_app.ingestion \
  --data-dir ../data \
  --manifest ../data/corpus_manifest_extended.json \
  --raw-md-dir ../data/raw_md_extended \
  --markdown-out ../data/markdown_extended \
  --chunks-out ../data/chunks_extended

# 3. index as corpus version 2, NOT active yet (register_corpus_version is automatic,
#    active=False by default -- see indexing.main)
PYTHONPATH=src python -m rag_app.indexing \
  --chunks ../data/chunks_extended/chunks.jsonl \
  --manifest ../data/chunks_extended/chunks.manifest.json \
  --corpus-version 2
```

## Promotion procedure (T17.pre.5, block 17-B)

Activating a new corpus version must never happen before the SAME eval gate every other
block runs (the existing golden sets, testing TODAY's questions) still passes against it --
"old metrics >= previous baseline" (per the corpus-version promotion plan, T17.pre.5). `scripts/
promote_corpus_version.sh <new_version> <rollback_version>` does exactly this, as one
step: activates `<new_version>`, runs `python -m rag_app.eval.gate --require-stack`
against it, and on FAIL re-activates `<rollback_version>` automatically (version 1's chunks
are never touched by any of this -- only which version `corpus_versions.active` points at).
On PASS the script prints, but does NOT itself run, the command to write the new baseline
(`--update-baseline --update-v2-baseline`) -- accepting a new baseline is a deliberate,
reviewed step, never an automatic side effect of a script a human might re-run.

```bash
scripts/promote_corpus_version.sh 2 1
```

Needs the real stack (Postgres + Ollama) reachable, same as `scripts/gate.sh --only eval
--require-stack`. **Not run in block 17-B** (HEAVY-WORK RULE: no real eval/Ollama run while
the user is on the PC) -- the orchestrator runs it once the corpus is actually fetched and
ingested (step 1 above is also not run in this block, same rule).

## Self-reported boundaries

- **No 30-day purge of inactive corpus versions yet.** The schema/index this block ships
  is what a purge job would act on; the job itself (enough versions must exist first to
  need one) is a later block.
- **`documents` has no `corpus_version` column.** A document is upserted by `slug` across
  every corpus version; this relies on the convention that different corpora produce
  different document slugs (true in practice for OWASP Top 10/Cheat Sheets vs ASVS). A
  slug reused by two simultaneously-active corpus versions is not specially handled -- it
  would upsert the later version's metadata onto the same document row. Explicit document
  removal (`corpus-retire`) is a separate, later block.
- **Partial HNSW index, not `pgvector`'s `hnsw.iterative_scan`.** The iterative-scan GUC
  (a WHERE-filtered-ANN alternative needing no index rebuild on activation) was
  considered, but this repo's pinned `pgvector/pgvector:pg16` image was not checked to
  confirm the GUC exists on it; the partial-index approach needs no new runtime
  dependency and works on every pgvector version this repo has ever pinned.
- **(17-A boundary, closed by 17-B) The extended fetch's manifest was not wired into
  `rag_app.ingestion.pipeline` at the end of block 17-A** -- `run_ingestion` only read
  `data/corpus_manifest.json` (the default/curated corpus). T17.pre.3 (block 17-B) added
  the `manifest_path`/`raw_md_dir`/`markdown_dir`/`chunks_dir` parameters (all optional,
  defaulting to the exact pre-existing behaviour) so `corpus_manifest_extended.json` can be
  ingested as corpus version 2 into its own output dirs -- see "Ingesting a second corpus
  version" above.
- **(17-B) The real `--extended` fetch + ingest + promote run has not happened yet.** This
  block wrote the CLI wiring, the promotion script and draft golden items only (HEAVY-WORK
  RULE); nobody has run `fetch_corpus.py --extended` against the real GitHub repos, so
  there is no real corpus version 2 in any database yet, and the draft golden items in
  `eval/golden_set_extended_draft.jsonl` have not been checked against a real manifest
  (their `expected_doc` slugs are best-effort from the public OWASP Cheat Sheet Series/ASVS
  filenames known at the time of writing -- they MUST be cross-checked against the actual
  `corpus_manifest_extended.json` once that heavy fetch runs, before any item moves into
  the gating golden set).
- **`chunk_uid` MUST stay globally unique even across two different corpus versions**
  (the pre-existing global unique constraint was deliberately kept, not dropped, to keep
  migration 0019 expand-only) -- relies on the convention that different corpora produce
  different document slugs (so different `chunk_uid` strings too); see `indexing.
  _upsert_document`'s own docstring. Retiring the now-redundant global constraint/index is
  left to a later, explicitly owner-approved migration, once it is a real maintenance/cost
  concern.
- **`version` (OWASP edition filter) vs. `corpus_version` (which loaded corpus) are the two
  real concepts; `version` was NOT renamed to `edition` (DA-17-A-4).** T17.pre.0b's plan
  text named the API parameter `edition`; this block kept `version` instead, for backward
  API compatibility with every existing caller/test of `hybrid_search` and friends (see the
  "Retrieval" section above for the exact semantics). Accepted as-is, cosmetic only -- a
  later block (17-B) must use these same two names, never introduce a third.
