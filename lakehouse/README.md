# Phase 19 lakehouse

Source catalogue, bronze/silver/gold Delta tables, and Dagster orchestration for the project's
security-standards corpus at scale (CWE, CAPEC, CISA KEV, NVD, plus the OWASP documents already
fetched by `scripts/fetch_corpus.py`). **Local-dev-only tooling** (`docs/DEPLOYMENT_TARGETS.md`):
own Python project, own virtual environment, **never imported by or shipped in any backend
image** (TF50 — `deltalake`/`duckdb`/`dagster` are heavy and have no reason to be in the
request-serving container).

## Design

- **Postgres stays the source of truth for the active corpus version; this is history only**
  (DEC-139). Nothing here ever decides which corpus version the app serves — that is still
  `corpus_versions.active` (`backend/src/rag_app/indexing.py`). Dagster will call the existing
  exam/eval gate before any promotion (19-A2+), never duplicate it.
- **No personal data, ever** (DEC-139). `lakehouse.catalogue` is the allow-list: every source
  has a `personal_data` field that must be the literal string `"none"`, checked at load time
  (`load_catalogue()` raises otherwise), and fetchers (19-A2) can only resolve a `source_id`
  that is in this catalogue (`get_source()` raises `UnknownSourceId` for anything else). See
  `docs/corpus/SOURCES.md` for the full catalogue and `LICENSES-DATA.md` for attribution text.
- **Its own S3 store** (`deploy/k8s/base/services/lakehouse-s3.yaml`, DEC-175 Q2/P19-D1) —
  never the backup store (`seaweedfs.yaml`, DEC-147): a separate Deployment, PVC, Service and
  NetworkPolicy, with its own sealed identity (`scripts/k8s/seal-lakehouse-identity.sh`, run by
  the user, never an agent — F43). Host access is only `kubectl port-forward` on 127.0.0.1; this
  store is never reachable from any other in-cluster pod.

## Known boundaries (self-reported)

- **The PVC is not the backup.** `local-path` storage on k3d survives pod restarts but **not**
  `cluster-down.sh` (the PV is tied to the node's local disk, which that script tears down).
  The real durability promise is the encrypted 14-day local backup routine
  (`scripts/backup/local/lakehouse_backup.sh`: mirror the bucket → tar → age-encrypt → prune by
  `BACKUP_RETENTION_DAYS`), not the PVC.
- **Single-caller trust model.** Unlike the backup store (which splits a write-only identity
  from an admin identity because CNPG, a human operator and an install-time Job all have
  different trust levels), this store has exactly one legitimate caller — the lakehouse
  tooling itself, always via port-forward — so one `"Admin"`-scoped identity is used. If a
  second distinct caller is ever added, split the identity the same way the backup store does
  first.
- **delta-rs commit safety (TF55) is not yet proven on this pinned store.** Conditional-PUT
  (`If-None-Match`) support must be verified once the bucket exists (needs the user's sealed
  identity — a stop point in this block, see the block report); if unsupported, Dagster's run
  queue must be configured for a single concurrent writer instead. Do not assume concurrent
  Delta writers are safe here until that evidence is recorded.
- **The bucket-init Job cannot complete yet.** `lakehouse-s3-init-job.yaml` uses the slim
  `jobs` image, which is still `:placeholder` (the same pre-existing boundary
  `backup-objlock-init` already documents) — use the manual
  `kubectl port-forward` + `init-plain-bucket` command in
  `scripts/k8s/seal-lakehouse-identity.sh`'s own header comment until a real `jobs` image
  exists.

## Development

```bash
cd lakehouse
uv venv --python 3.12 .venv
uv pip sync requirements.lock.txt --python .venv/bin/python
uv pip install --python .venv/bin/python pytest==8.3.4   # dev-only, not in the lock file
PYTHONPATH=src .venv/bin/python -m pytest tests/
```

Regenerate `requirements.lock.txt` after changing `pyproject.toml`'s dependencies:

```bash
uv pip compile pyproject.toml --generate-hashes -o requirements.lock.txt
```
