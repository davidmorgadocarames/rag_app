# OSINT + threat intelligence checklist (T22.0.5, block 22-osint-ti)

Self-assessment of **this own project** (authorised; repo owner = the user), run against
`davidmorgadocarames/rag_app`, worktree HEAD `fc0e5c7` (base of block `22-osint-ti`). Scripts:
`scripts/attack/osint/*`. Every tool run below is read-only: no credential was used or
verified (trufflehog ran with `--no-verification`), no write happened on GitHub, no package
was published.

## 1. Secrets over the full git history (`secrets_history.sh`)

Two independently-ruled scanners, both pinned by release + sha256 (never a floating tag),
over the **entire** git history (862 commits at run time), not just the working tree.

| Tool | Version | Commits scanned | Findings |
|---|---|---|---|
| gitleaks | 8.30.1 (same pin as `.pre-commit-config.yaml` / CI) | 862 | 0 |
| trufflehog | 3.100.2 | — (10 405 chunks) | 12 (0 verified, 12 unverified — verification never attempted) |

gitleaks: **0 findings** — consistent with `scripts/gate.sh`'s own `gitleaks` step (same
binary/version) already running this exact check, redacted, on every push.

trufflehog's 12 hits are all its `Postgres` detector (connection-string shape), all in
test fixtures / a doc example / compose defaults — never a live credential:

| File | Commit | Line | Type (redacted, first 12 chars) | Verdict | Action |
|---|---|---|---|---|---|
| `backend/tests/test_devtools.py` | `7a953a78` | 848 | `postgresql:/` (`rag:rag@unexpected-host`) | **False positive** — known dev placeholder (`.gitleaks.toml`'s documented `rag:rag@` allow-listed fixture) | none |
| `backend/tests/test_devtools.py` | `1559e2cb` | 577 | `postgresql:/` (`appuser:` + 15-char placeholder@`db.example.com`) | **False positive** — `example.com`, fixture | none |
| `backend/tests/test_db_tunnel.py` | `72ce3bd7` | 437 | `postgresql:/` (`u:` 1-char@`h:5432`) | **False positive** — single-letter placeholder parsing fixture | none |
| `backend/tests/test_startup.py` | `f5f15e27` | 60 | `postgresql:/` (`u:` 13-char placeholder@`h:5432`) | **False positive** — same fixture family | none |
| `docker-compose.yml` | `b53e5d4d` | 43 | `postgresql:/` (`rag:rag@db:5432`) | **False positive** — the project's own documented dev-only default (`rag`/`rag`, local Compose network only, never reachable outside it) | none |
| `backend/tests/test_db_harness.py` | `226f7020` | 24 | `postgresql:/` (`u:` 1-char@`db.example.com:55432`) | **False positive** — `example.com` fixture | none |
| `backend/tests/test_db_harness.py` | `226f7020` | 25 | `postgresql:/` (`u:` 1-char@`secrag-db.postgres.database.azure.com:5432`) | **False positive** — test fixture string literally commented `# Azure`; credential is a 1-char placeholder, hostname shape only (Azure resource names are not secrets) | none |
| `backend/src/rag_app/config.py` | `bc7c6613` | 30 | `postgresql:/` (`user:` 4-char placeholder@`host:5432`) | **False positive** — docstring/example in a settings module | none |
| `backend/tests/test_db.py` | `bc7c6613` | 19 | `postgresql:/` / `postgres://u` (two matches, same line range) | **False positive** — parsing fixtures (`u:` 1-char@`host`) | none |
| `backend/tests/test_db.py` | `bc7c6613` | 26 | `postgresql:/` (`u:` 1-char@`host:5432`) | **False positive** — same fixture family | none |
| `backend/tests/test_db_tunnel.py` | `89352d94` | 330 | `postgresql:/` (`u:` 1-char@`h:5432`) | **False positive** — same fixture family | none |

**No REAL secret found.** 0 of 12 trufflehog hits and 0 gitleaks hits required rotation.

## 2. Image/document metadata (`metadata_scan.py`)

Scans every git-**tracked** file whose extension is an image or a document format (PDF,
Office). Result: **0 files scanned, 0 findings** — this repo does not currently track any
image or document asset (confirmed separately with `git ls-files | grep -Ei
'\.(png|jpe?g|gif|tiff?|bmp|webp|ico|avif|heic|pdf|docx?|xlsx?|pptx?)$'`, zero matches).

True negative: nothing to triage today. The script is repeatable and ready for the day a
mockup screenshot, a generated PDF or a sample document gets committed — it is exercised
against a disposable fixture repo in `scripts/attack/osint/tests/test_osint_scripts.py`
(including a corrupt-file case, so one bad future asset cannot crash the whole scan).

## 3. Dependency-confusion (`dependency_confusion.sh`)

Read-only lookups of our own package names against the public PyPI/npm registries (never a
publish, never an install):

| Registry | Name | HTTP status | Verdict |
|---|---|---|---|
| PyPI | `rag-app-backend` (backend/pyproject.toml `name`) | 404 | unclaimed |
| PyPI | `rag_app` (import name) | 404 | unclaimed |
| PyPI | `rag-app` | 404 | unclaimed |
| npm | `rag-app-frontend` (frontend/package.json `name`) | 404 | unclaimed |
| npm | `rag-app` | 404 | unclaimed |

No squatting package exists today. Residual risk (accepted, low): this project has no
private package index, so a dependency-confusion attack would only matter if a future
internal tool resolved one of these names by querying the public registry directly instead
of a local path/lockfile install — neither backend nor frontend is installed that way today
(`pip install -e .` / `npm ci` from the committed lockfile). Re-run this check if that ever
changes.

## 4. External exposure (`external_exposure.sh`)

| Surface | Finding | Verdict |
|---|---|---|
| Repo visibility | `public` | Expected — intentionally public project (README states this) |
| GitHub Pages | disabled (404) | Nothing published |
| Wiki | `has_wiki: true` but the `/wiki` URL redirects back to the repo root (no page exists) | No content exposed |
| Releases | none | Nothing to review |
| Workflows (main) | `CI`, `CD`, `Demo guard`, plus GitHub's own Dependabot jobs | All standard, repo-owned; `cd.yml`/`demo-guard.yml` reviewed read-only for `echo`-ing a token/secret/password/key — none found |
| README / commit authorship | the user's real name + e-mail appear in every commit (public repo) | Known, accepted — same identity already on the README/LICENSE; not a new exposure |

No new externally-visible gap found.

## Priorities for the scenario catalogue (T22.0.4 `SCENARIO_CATALOGUE.yaml`)

Everything above is clean (0 real secrets, 0 media-metadata leaks, 0 registry squats, 0 new
external exposure), so this run adds **no new attack scenario** to the catalogue. The one
durable control worth naming there: gitleaks' full-history scan is already a continuous gate
step (`scripts/gate.sh` `gitleaks`), which is WHY this OSINT pass found nothing new on that
front — a regression there would already fail every push before it reached this checklist.

## How to re-run

```
scripts/attack/osint/secrets_history.sh [repo_root]        # gitleaks + trufflehog, full history
python3 scripts/attack/osint/metadata_scan.py [repo_root]   # tracked image/document metadata
scripts/attack/osint/dependency_confusion.sh                # PyPI/npm name lookups
scripts/attack/osint/external_exposure.sh [owner/repo]      # Pages/releases/workflows/wiki
```

Raw reports are written outside the repo (`~/secrag-attack-results/<run>/osint/`, never
committed — same convention as block 22-A's wrappers).
