# Phase 19 source catalogue

One row per source the lakehouse bronze layer is allowed to fetch (T19.0.2). `source_id` is the
allow-list `lakehouse.catalogue` enforces (`lakehouse/src/lakehouse/catalogue.py`) — a fetcher
asking for a `source_id` not listed here is rejected. Every source is public and carries no
personal data by construction (DEC-139): CVs, e-mail drafts, uploads, conversations, traces and
images never appear in this table and never enter the lakehouse.

"Already in v2?" is **computed**, not hand-typed: it is the output of
`lakehouse.catalogue.already_in_v2()` diffed against the `slug` values in
`data/corpus_manifest.json` + `data/corpus_manifest_extended.json` (both git-ignored, regenerate
with `python scripts/fetch_corpus.py` and `python scripts/fetch_corpus.py --extended`).
`lakehouse/tests/test_catalogue_vs_manifest.py` fails if this table drifts from that computation.

| source_id | URL | Format | Licence / attribution | Update frequency | Expected size | Already in v2? | Personal data |
|---|---|---|---|---|---|---|---|
| `owasp-top10` | https://github.com/OWASP/Top10 | markdown + pdf | CC BY-SA 4.0 — OWASP Top 10 Project, (c) OWASP Foundation | per edition (multi-year) | ~50 KB markdown + ~5 MB PDF per edition already fetched | Yes | none |
| `owasp-cheatsheets` | https://github.com/OWASP/CheatSheetSeries | markdown | CC BY-SA 4.0 — OWASP Cheat Sheet Series, (c) OWASP Foundation | rolling (community PRs) | ~10-15 KB per sheet, ~145 sheets already fetched | Yes | none |
| `owasp-asvs` | https://github.com/OWASP/ASVS | markdown | CC BY-SA 4.0 — OWASP ASVS, (c) OWASP Foundation | per major version (years) | ~5-10 KB per chapter, 22 chapters already fetched | Yes | none |
| `cwe` | https://cwe.mitre.org/data/xml/cwec_latest.xml.zip | xml (structured) | MITRE CWE Terms of Use (free use with attribution) | a few releases/year | ~1,400 weakness entries, ~15 MB XML | No | none | 
| `capec` | https://capec.mitre.org/data/xml/capec_latest.xml | xml (structured) | MITRE CAPEC Terms of Use (free use with attribution) | a few releases/year | ~600 attack pattern entries, ~5 MB XML | No | none |
| `cisa-kev` | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | json (structured) | U.S. Government work (public domain in the US) | daily | a few thousand rows, ~2-3 MB JSON | No | none |
| `nvd` | https://services.nvd.nist.gov/rest/json/cves/2.0 | json (structured, REST) | NIST/NVD public domain notice | daily | P19-D3: CVEs for corpus CWEs, last 3 years, <= 100k | No | none |

See `LICENSES-DATA.md` for the full attribution text each source requires.

## Size estimate (T19.0.3)

**Corpus v2 (OWASP), measured, not guessed** (2026-12-23, this block): running
`python -m rag_app.ingestion --manifest data/corpus_manifest_extended.json …` over the 173
documents returned by `scripts/fetch_corpus.py --extended` (owasp-top10 + owasp-cheatsheets +
owasp-asvs) produced **4,791 chunks**, average chunk size 668 characters (chunk_size=1200,
`backend/src/rag_app/config.py`). For scale: corpus v1 (active today) is 322 chunks
(`PHASE_TASKS.md` T17.pre.0c).

**CWE + CAPEC (P19-D2: embedded; KEV/NVD stay structured tables, never embedded).** CWE has
~1,400 weakness entries, CAPEC ~600 attack-pattern entries; both are short structured
descriptions (estimated, not measured — the actual fetchers/chunkers are built in 19-A2) — a
conservative 1-2 chunks/entry gives **~2,000-3,000 additional chunks**. Combined with corpus v2:
**~7,000-8,000 total embedded chunks/vectors** once Phase 19's CWE/CAPEC bronze→gold flow is
active, vs 322 today.

**HNSW build, measured on a throwaway `pgvector/pgvector:pg16` container (1024-dim vectors,
matching `backend/migrations/versions/0001_initial.py`'s `embedding vector(1024)`, default
`maintenance_work_mem=64MB`, the dev default):**

| rows | `CREATE INDEX … USING hnsw` time | table (incl. TOAST) | index size |
|---|---|---|---|
| 10,000 | 567 ms | 88 MB | 35 MB |
| 30,000 | 12.0 s (`NOTICE: hnsw graph no longer fits into maintenance_work_mem after 13,927 tuples`) | 1.5 MB* / 173 MB | 173 MB |

\* `pg_relation_size` only counts the main fork; the vector data lives in TOAST at this row
count, hence the small main-fork figure — `pg_total_relation_size` is the one to trust for disk
budget.

**Reading against the CNPG resource limits** (`deploy/k8s/base/cnpg/cluster.yaml`: 512Mi
request / 1Gi limit): container RSS during the 30,000-row build stayed at ~175-180 MiB (well
under the 1Gi limit; CPU pegged at ~100% of one core for the ~12 s build) — no OOM risk at this
scale. The real finding: **past ~14,000 rows the default 64 MB `maintenance_work_mem` is too
small for the HNSW graph to fit in memory**, and the build falls back to a much slower
(disk-spilling) path (567 ms → 12.0 s between 10k and 30k rows, non-linear). The projected
Phase-19 total (~7,000-8,000 chunks) stays under that 14,000-row cliff, so no `maintenance_work_mem`
change is needed for this phase; a future corpus that grows past it should bump
`maintenance_work_mem` for the reindex session (not a permanent server setting) before rebuilding
`ix_chunks_embedding_active`.

**Local disk budget:** at the measured ~8.8 KB/row total size (TOAST + vector + index, from the
10,000-row sample: 88 MB + 35 MB over 10,000 rows), ~8,000 chunks cost **under 100 MB** —
negligible against the local-path PVC sizes already in use elsewhere in `deploy/k8s/base/`. No
Azure sizing (DEC-091): this phase targets local Docker/local Kubernetes only.
