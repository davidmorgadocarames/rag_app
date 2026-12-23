# Corpus versions: multi-corpus coexistence + the extended fetch

> T17.pre.0 / T17.pre.0a / T17.pre.0b / T17.pre.0c / T17.pre.2 (block `17-A`); T17.pre.3 /
> T17.pre.5 (block `17-B`, ingest + activate + promotion procedure); DEC-149 = A (block
> `corpus-v2-superset`, corpus v2 rebuilt as a superset of v1); DEC-151 (block
> `corpus-eval-process`, pre-flight + shadow exam + version-scoped golden labels, `docs/
> corpus/SCOPE_v2.md`, skill `corpus-change`). Code:
> `backend/migrations/versions/0019_corpus_versions.py`, `backend/src/rag_app/indexing.py`,
> `backend/src/rag_app/retrieval.py`, `backend/src/rag_app/ingestion/pipeline.py`,
> `backend/src/rag_app/ingestion/__main__.py`, `scripts/fetch_corpus.py`,
> `scripts/promote_corpus_version.sh`, `backend/src/rag_app/eval/preflight.py`,
> `backend/src/rag_app/eval/shadow.py`, `scripts/ci/check_ollama_num_parallel.sh`. Tests:
> `backend/tests/test_corpus_versions.py`, `backend/tests/test_indexing.py`,
> `backend/tests/test_retrieval.py`, `backend/tests/test_fetch_corpus_extended.py`,
> `backend/tests/test_ingestion_pipeline.py`, `backend/tests/test_ingestion_main.py`,
> `backend/tests/test_eval_preflight.py`, `backend/tests/test_eval_shadow.py`,
> `backend/tests/test_check_ollama_num_parallel_script.py`,
> `backend/tests/test_promote_corpus_version_script.py`.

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

### `--extended` is a SUPERSET of v1, not a disjoint corpus (DEC-149 = A)

**Problem (evidence `~/secrag-agent-logs/corpus-promote-v2-20261218.log`).** The first
real promotion attempt of corpus version 2 failed the eval gate with
`retrieval_recall=0.000`: 0 of the golden set's 6 expected `expected_doc` slugs existed in
v2 at all. Two separate gaps: (1) `cheatsheet_series_sources()`'s naive slug
(`cs-<filename>`) duplicated the `-cheat-sheet` suffix every real OWASP Cheat Sheet Series
filename already has (`cs-sql-injection-prevention-cheat-sheet` vs. v1's own
`cs-sql-injection-prevention`); (2) the extended fetch never included v1's documents at
all (the OWASP Top 10 editions, the 2 curated PDFs).

**Fix.** `scripts/fetch_corpus.py`:

- `_cheat_sheet_slug()` strips a trailing `-cheat-sheet` suffix from every extended cheat
  sheet slug -- the `cs-` prefix already says "this is a cheat sheet", so every extended
  slug now uses v1's own naming scheme, not just the ones DEC-149 happened to name.
- `superset_sources()` = v1's `SOURCES` (rebased into `EXTENDED_MD_DIR`/`EXTENDED_PDF_DIR`
  via `dataclasses.replace`) + every Cheat Sheet Series/ASVS item NOT already covered by a
  v1 slug (`_dedupe_by_slug`; v1's curated, `master`-pinned metadata wins any collision --
  never duplicated). `--extended`'s manifest IS this superset now; the plain default
  command (no `--extended`) is completely unaffected.

**The `chunk_uid`/document-slug collision this creates, and how it is avoided.**
`chunk_uid` stays GLOBALLY unique (migration 0001, kept by 0019 on purpose -- see "Schema"
above). Re-chunking the SAME document under its SAME v1 slug would reproduce the exact
`f"{slug}::{ordinal}"` ids v1's own chunks already own in the database, and
`indexing._upsert_document`'s DA-17-B-1 guard (`CorpusVersionSlugCollisionError`) was
written specifically to refuse a document slug that already has chunks under a different
corpus version -- exactly the situation a deliberate superset creates on purpose. Both are
now opt-in, narrow escape hatches (default `False`, every existing caller unaffected):

- `ingestion.pipeline.run_ingestion(..., allow_default_slug_overlap=True)` /
  `python -m rag_app.ingestion --allow-default-slug-overlap`: lets a manifest share slugs
  with the default corpus manifest, but ONLY when the colliding item's `title`/`url` are
  IDENTICAL to the default manifest's own entry (proof it is the same document, not an
  accidental rename -- any other mismatch still raises `SlugCollisionError`, unchanged).
  Every chunk of a COLLIDING slug gets its id namespaced with the manifest's own file stem
  (`f"{slug}::{manifest_path.stem}-{ordinal}"` -- **EXACTLY ONE `::`**, see
  DA-corpus-v2-superset-1 below) so it can never collide with the default manifest's own
  `chunk_uid` values in the database; a non-colliding slug's id is completely unchanged.
- `indexing.index_chunks(..., allow_cross_version_slug_reuse=True)` /
  `python -m rag_app.indexing --allow-cross-version-slug-reuse`: lets `_upsert_document`
  reuse a slug that already has chunks under a different corpus version, but ONLY when the
  EXISTING document row's `title`/`source` are IDENTICAL to the new record's -- otherwise
  `CorpusVersionSlugCollisionError` still raises exactly as before. (DA-corpus-v2-superset-3,
  low: this compares `title`/`source`; `run_ingestion`'s check above compares `title`/`url`
  -- the SAME value under the manifest's vs. the `documents` table's own field name;
  cross-referenced in both files' source, kept in sync on purpose.)

Both checks are symmetric and narrow on purpose: they let through a PROVEN-identical
document reuse (the only thing DEC-149 asks for) while still catching a genuine
accidental collision exactly as DA-17-B-1 originally intended.

**DA-corpus-v2-superset-1 (BLOCKER, caught in review, fixed same day).** The first version
of the namespaced id used TWO `::` separators (`f"{slug}::{manifest_path.stem}::
{ordinal}"`). Every consumer that recovers a chunk's document slug from `chunk_uid`
assumes EXACTLY one `::` (`chunk_uid.rsplit("::", 1)[0]` -- `retrieval.doc_slug`,
`agentic._doc_slug`, `features.py`'s 2 inline uses, `eval.benchmark._doc_slug`,
`eval.runner._doc_slug`, which feeds `retrieval_recall`/`noisy_recall`/
`follow_up_resolution`); with 2 separators, `rsplit` returned `"<slug>::<stem>"`, never the
real slug -- reproducing DEC-149's own motivating eval failure for exactly the 9
v1-overlap documents it exists to fix. Fixed to EXACTLY one `::`
(`f"{slug}::{manifest_path.stem}-{ordinal}"`, a hyphen joins the namespace and the
ordinal instead of a second `::`) -- safe because the ordinal is never parsed back out of
`chunk_uid` anywhere in this codebase (always read from its own `ordinal` field/column
instead). Proven against the REAL `retrieval.doc_slug`/`eval.runner._doc_slug` helpers in
`test_ingestion_pipeline.py::test_namespaced_chunk_id_still_recovers_the_real_slug_through_every_consumer`.

## Ingesting a second corpus version (T17.pre.3, block 17-B; DEC-149 updates step 1-3)

The extended fetch's manifest is now wired into the ingestion pipeline, into its OWN
output directories so it never overwrites the default corpus (version 1):

```bash
# 1. fetch (heavy: real network, ~100+ files) -- now the v1-superset (DEC-149)
python scripts/fetch_corpus.py --extended

# 2. ingest into separate dirs (never touches data/markdown or data/chunks); the v1
#    overlap is deliberate (DEC-149), hence --allow-default-slug-overlap
cd backend && PYTHONPATH=src python -m rag_app.ingestion \
  --data-dir ../data \
  --manifest ../data/corpus_manifest_extended.json \
  --raw-md-dir ../data/raw_md_extended \
  --raw-pdf-dir ../data/raw_pdfs_extended \
  --markdown-out ../data/markdown_extended \
  --chunks-out ../data/chunks_extended \
  --allow-default-slug-overlap

# 3. index as corpus version 2, NOT active yet (register_corpus_version is automatic,
#    active=False by default -- see indexing.main); --allow-cross-version-slug-reuse for
#    the same deliberate v1 overlap (DEC-149)
PYTHONPATH=src python -m rag_app.indexing \
  --allow-cross-version-slug-reuse \
  --chunks ../data/chunks_extended/chunks.jsonl \
  --manifest ../data/chunks_extended/chunks.manifest.json \
  --corpus-version 2
```

## Promotion procedure (T17.pre.5, block 17-B; pre-flight + shadow exam added by
block `corpus-eval-process`, DEC-151)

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

**Before any of that** (DEC-151, F114/`corpus-change` skill: a corpus change used to reveal
its problems one at a time, at the very end), the script now runs:

1. **Pre-flight** (`python -m rag_app.eval.preflight --corpus-version <new_version>
   --require-stack`, seconds, no LLM call): both manifests present (F113), every v1 slug a
   subset of v2 (DEC-149), every golden `expected_doc(s)` resolves in `<new_version>`'s own
   indexed chunks, and the exam environment (`eval/exam_env.toml` + the live Ollama digest).
   `scripts/ci/check_ollama_num_parallel.sh` (a standalone script, not a second copy of
   `gate.sh`'s own lock-holding `require_ollama_num_parallel` -- see its own docstring for
   why) verifies `OLLAMA_NUM_PARALLEL=1` on the native Ollama process. **A FAIL here refuses
   to activate** -- `<new_version>` is never touched.
2. **Shadow exam** (`python -m rag_app.eval.shadow --candidate-version <new_version>
   --active-version <rollback_version> --out eval/shadow_report.json`): runs the eval
   against `<new_version>` explicitly, WITHOUT activating it, and writes a per-item diff vs
   the active version's own last results (`pass_to_fail`/`fail_to_pass`/
   `abstention_reason_changed`/`new_item`/`removed_item`/`unchanged`). **Any `pass_to_fail`
   item fails this step** (exit 1) unless every one of them was reviewed and passed via
   `--accept <ids> --accept-ref <DEC-row>` -- `promote_corpus_version.sh` never does, so a
   real regression here always refuses to activate. A failure to even RUN it (not a finding
   IN its diff) also refuses to activate.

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
  **Amended by DEC-149 (block `corpus-v2-superset`):** the convention is now deliberately
  VIOLATED on purpose for v1/v2's overlapping documents (v2 is a superset of v1, same
  slug, same document) -- see the "`--extended` is a SUPERSET of v1" section above for the
  narrow, identity-checked opt-ins (`allow_default_slug_overlap` /
  `allow_cross_version_slug_reuse`) that make this safe without reopening the door to an
  accidental collision.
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
  the gating golden set). **DEC-149 (block `corpus-v2-superset`):** every draft item's
  `expected_doc` was renormalised (the `-cheat-sheet` suffix dropped) to match the fixed
  slug scheme -- still a best-effort filename guess, still not cross-checked against a
  REAL manifest (that heavy fetch has still not run).
- **`chunk_uid` MUST stay globally unique even across two different corpus versions**
  (the pre-existing global unique constraint was deliberately kept, not dropped, to keep
  migration 0019 expand-only) -- relies on the convention that different corpora produce
  different document slugs (so different `chunk_uid` strings too); see `indexing.
  _upsert_document`'s own docstring. Retiring the now-redundant global constraint/index is
  left to a later, explicitly owner-approved migration, once it is a real maintenance/cost
  concern. **Amended by DEC-149:** for the v1/v2 superset's intentionally-shared document
  slugs, `ingestion.pipeline.run_ingestion`'s `allow_default_slug_overlap` namespaces
  those specific chunk ids with the manifest's own file stem instead, so this global
  uniqueness constraint is still satisfied without relying on the (now intentionally
  broken, for those slugs only) "different corpora, different slugs" convention.
- **`version` (OWASP edition filter) vs. `corpus_version` (which loaded corpus) are the two
  real concepts; `version` was NOT renamed to `edition` (DA-17-A-4).** T17.pre.0b's plan
  text named the API parameter `edition`; this block kept `version` instead, for backward
  API compatibility with every existing caller/test of `hybrid_search` and friends (see the
  "Retrieval" section above for the exact semantics). Accepted as-is, cosmetic only -- a
  later block (17-B) must use these same two names, never introduce a third.
- **(corpus-eval-process, DEC-151) The shadow exam's "active" side can be stale.** By
  default `rag_app.eval.shadow.run_shadow_exam` reads the ACTIVE version's results from the
  last real gate run's cached `eval/results.json`/`eval/golden_set_v2_results.json` rather
  than re-running it (half the heavy LLM calls, and that run already IS the active
  version's own, already-verified result). `--rerun-active` forces a fresh pass when a human
  wants one regardless. **Resolved automatically otherwise:** `rag_app.eval.gate` now writes
  the corpus version, both golden-set sha256 hashes and the run's own verdict into both
  cache files, and `run_shadow_exam` only trusts a cache whose version/hashes match the
  CURRENT active version and golden sets and whose verdict is `PASS` -- any other case
  (edited golden set, a different active version, a FAIL/`--update-baseline` run) re-runs the
  active side instead of comparing against stale data.
- **(corpus-shadow-gate) The shadow exam blocks promotion, but `--accept` needs the operator
  to already know the DEC row.** `rag_app.eval.shadow.main` exits non-zero on any
  `pass_to_fail` item unless every one of them is listed in `--accept` together with
  `--accept-ref <DEC-row>`; `promote_corpus_version.sh` never passes `--accept` itself, so in
  practice a real regression must be fixed in the golden set (or the corpus) before a
  promotion can proceed -- `--accept` exists for the standalone shadow-exam run (skill step
  3/4), not as a promotion-script flag.
- **(corpus-eval-process) `scripts/ci/check_ollama_num_parallel.sh` only inspects a NATIVE
  `ollama serve` process** (no `docker inspect` fallback for a containerised Ollama, unlike
  `gate.sh`'s own `require_ollama_num_parallel`) -- this project's documented dev workflow
  always runs Ollama natively; a containerised-Ollama dev setup would need the same
  fallback added (see the script's own docstring for why it cannot simply source
  `gate.sh`'s copy instead).
- **(corpus-eval-process) Version-scoped golden labels (`Turn.corpus_min_version`/
  `effective()`) exist only on `eval/golden_set_v2.jsonl`'s `Turn`, not on v1's
  `GoldenItem`.** No v1 item needed scoping in this block (`expected_docs`, the other new
  v1 field, is corpus-version-agnostic by construction: a listed doc simply never resolves
  in a corpus that lacks it, which is already handled). If a future v1 item needs the same
  "answerable only from version N" scoping, the same pattern (current fields + `*_min_version`
  + `pre_version_*` fallback + an `effective()` resolved against a concrete corpus version)
  should be added to `GoldenItem` too, rather than inventing a different mechanism.
