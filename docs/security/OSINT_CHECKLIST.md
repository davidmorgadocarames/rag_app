# OSINT + threat intelligence checklist (T22.0.5, block 22-osint-ti)

Self-assessment of **this own project** (authorised; repo owner = the user), run against
`davidmorgadocarames/rag_app`, worktree HEAD `fc0e5c7` (base of block `22-osint-ti`). Scripts:
`scripts/attack/osint/*`. Every tool run below is read-only: no credential was used or
verified (trufflehog ran with `--no-verification`), no write happened on GitHub, no package
was published.

## 1. Secrets over the full git history (`secrets_history.sh`)

Two independently-ruled scanners, both pinned by release + sha256 (never a floating tag),
over the **entire** git history (862 commits at the original run; re-run below).

| Tool | Version | Commits scanned | Findings |
|---|---|---|---|
| gitleaks | 8.30.1 (same pin as `.pre-commit-config.yaml` / CI) | 862 | 0 |
| trufflehog | 3.100.2 | — (10 405 chunks) | 12 (0 verified, 12 unverified — verification never attempted) |

**Fix round 1 re-run (same HEAD range, +44 later commits, 906 commits scanned):** gitleaks
**0** findings, trufflehog **12** findings, same 12 file/commit/line triples as the table
below (`backend/tests/test_devtools.py:848`@`7a953a78`,
`backend/tests/test_devtools.py:577`@`1559e2cb`,
`backend/tests/test_db_tunnel.py:437`@`72ce3bd7`,
`backend/tests/test_startup.py:60`@`f5f15e27`, `docker-compose.yml:43`@`b53e5d4d`,
`backend/tests/test_db_harness.py:24,25`@`226f7020`,
`backend/src/rag_app/config.py:30`@`bc7c6613`, `backend/tests/test_db.py:19,26`@`bc7c6613`,
`backend/tests/test_db_tunnel.py:330`@`89352d94`) — no new hit, no regression. Also confirms
the fix-round hardening (DA-22-osint-ti-1/2): the report on disk no longer carries
`Raw`/`RawV2`/`SecretParts`/`StructuredData` (`Redacted` kept), the run directory is `0700`
and both report files `0600`, and the script now exits non-zero on a scanner crash or a
missing/unparseable report instead of silently printing "0 findings".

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
| `backend/tests/test_db_harness.py` | `226f7020` | 24 | `postgresql:/` (`u:` 1-char@`secrag-db.postgres.database.azure.com:5432`) | **False positive** — test fixture string literally commented `# Azure`; credential is a 1-char placeholder, hostname shape only (Azure resource names are not secrets) | none |
| `backend/tests/test_db_harness.py` | `226f7020` | 25 | `postgresql:/` (`u:` 1-char@`db.example.com:55432`) | **False positive** — `example.com` fixture | none |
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

**Multi-index surface (own-name coverage is complete — only `backend/pyproject.toml` and
`frontend/package.json` declare a package name; no `.npmrc`/`pip.conf`/`uv` index config
exists — but the real multi-index confusion vector is CI/`backend/Dockerfile`'s own install
command, not a name lookup):** both pip install with `--extra-index-url
https://download.pytorch.org/whl/cpu` (the classic "a malicious package on a second index
resolves ahead of the real one" vector). The control already in place is `--require-hashes`
lock files (`backend/requirements.txt`/`requirements-dev.txt`), which make an index-confusion
substitution fail closed on a hash mismatch rather than silently installing the wrong
package. No action needed; recorded here per DA-22-osint-ti-4.

## 4. External exposure (`external_exposure.sh`)

| Surface | Finding | Verdict |
|---|---|---|
| Repo visibility | `public` | Expected — intentionally public project (README states this) |
| GitHub Pages | disabled (404) | Nothing published |
| Wiki | `has_wiki: true` but the `/wiki` URL redirects back to the repo root (no page exists) | No content exposed |
| Releases | none | Nothing to review |
| Workflows (main) | `CI`, `CD`, `Demo guard`, plus GitHub's own Dependabot jobs | All standard, repo-owned; `cd.yml`/`demo-guard.yml` reviewed read-only for `echo`-ing a token/secret/password/key — none found |
| Actions artifacts | **1639** total, 90-day retention (observed `expires_at` window `2026-12-24`…`2027-03-22`): 1097 `.dockerbuild` build-context records + 542 `gitleaks-results.sarif` scan reports, 0 unclassified names | Downloadable by any signed-in GitHub user on a public repo — accepted (CI's own build/scan metadata, not application secrets; `gitleaks-results.sarif` is itself a gitleaks report and holds no raw secret value since gitleaks already redacts) |
| GHCR packages | 4 public container images: `rag_app-backend`, `rag_app-frontend`, `rag_app-jobs`, `rag_app-ollama` | Pullable by anyone (intentional — same deployment images CD already publishes); layer/ENV/history is a real OSINT surface for a future pass, not re-scanned here (deferred, DA-22-osint-ti-3) |
| Environments | `azure` | Expected — matches the single Azure Container Apps target already documented |
| Topics | none set | No extra metadata exposed |
| README / commit authorship | the user's real name + e-mail appear in every commit (public repo) | Known, accepted — same identity already on the README/LICENSE; not a new exposure |

No new externally-visible gap found. `gh` errors (auth/rate-limit/network) now abort this
script instead of being printed as "(none)" (DA-22-osint-ti-3) — the "(none)"/"no items"
lines above reflect a genuinely empty, successfully-queried list, not a masked error.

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
