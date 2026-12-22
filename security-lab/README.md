# security-lab — Phase 22 attack lab (block `22-A`)

T22.0.1/T22.0.2/T22.0.3/T22.0.7. Everything here is isolated, no-egress by default, and only
ever points at the targets `docs/security/PENTEST_ROE.md` §1 allows. Read that file first.

## Layout

| Path | What | Status tonight (2026-12-22, no-PC-load block) |
|---|---|---|
| `compose.attack.yml` | `secrag-attack` project: throwaway DB, Mailpit, mock LLM provider, backend/frontend target, isolated network | **Written, not brought up** — bringing it up needs `docker compose up` (heavy, deferred) |
| `compose.juiceshop.yml` | OWASP Juice Shop on its own isolated network (positive control, T22.0.3) | **Written, not brought up** — same deferral |
| `mock_llm/server.py` | Stdlib-only fake Ollama (`/api/chat`, `/api/embed`) so the lab never needs GPU/cost for scans that don't care about real model behaviour | **Built and unit-tested tonight** (`python3 -m unittest` in `mock_llm/`, 4/4 pass, no install needed) |
| `promptfoo/promptfooconfig.yaml` | Promptfoo no-egress config (`PROMPTFOO_DISABLE_REMOTE_GENERATION=true`, local judge) — T22.0.7 | **Written, not run** — running it needs the container image (heavy, deferred) |
| `k3d/` | k3d-as-a-second-target config: audit policy for log collection — T22.0.7 | **Config written only.** The senior/red-team agents never create/start/stop the k3d cluster themselves (project hard rule, F84) — this only prepares what the orchestrator's cluster will load |
| `images.lock` | Tool image pin tracker (tag now, digest once resolved) | ZAP reuses the gate's own already-pinned digest; the rest are tags with a TODO — resolving them needs `docker pull` + `inspect` (heavy, deferred) |
| `LICENSES.md` | Licence record per tool (T22.0.2) | Filled in for every tool named in `PHASE_PLANNING.md`'s toolset table; confirmed against each project's own licence file (no `docker run` needed to read a licence) |

## DA fix round (same night, 2026-12-22)

- **DA-22-A-1** — both networks are now `internal: true` (real egress block, not only a
  comment); `scripts/attack/tests/test_network_isolation.py` fails loud if either compose file
  ever drops it (proven tonight to fail on the pre-fix files, pass on the fixed ones).
- **DA-22-A-2** — `attack_require_pinned_image` (`scripts/attack/lib/common.sh`) refuses a live
  run (`DRY_RUN=0`) when the tool's image has no `@sha256:` pin; `nuclei.sh`/`dalfox.sh`/
  `sqlmap.sh` are still unpinned tonight, so they now refuse to go live until `images.lock` is
  resolved (heavy, deferred). `zap.sh` is already pinned and unaffected.
- **DA-22-A-3** — `attack_run_with_kill_watch` + `attack_poll_kill_switch`
  (`scripts/attack/lib/common.sh`) implement the mid-scan polling the RoE always described:
  live runs background the tool, poll for `KILL` every `ATTACK_KILL_POLL_SECONDS` (default
  2 s), and `docker kill` the named container the moment it appears.
- **DA-22-A-4** — `docs/security/PENTEST_ROE.md` §4 now names the real function
  (`attack_roe_guard`, not `roe_guard`).
- **DA-22-A-5** — `DRY_RUN` now defaults to **on** everywhere (`attack_maybe_run`,
  `attack_require_pinned_image`, `attack_run_with_kill_watch`); a live run needs the explicit
  `DRY_RUN=0`, never an implicit unset variable.

## Kill switch

Every `scripts/attack/*.sh` wrapper checks for `~/secrag-attack-results/<run>/KILL` before
starting (`attack_kill_switch_check`) and, once live (`DRY_RUN=0`), a background watcher polls
for it throughout the scan and kills the container the moment it appears
(`docs/security/PENTEST_ROE.md` §4) — touching that file (any content, only its existence
matters) stops the run. `~/secrag-attack-results/` is outside the repo tree; raw tool output is
never committed (§5).

## Bringing the lab up (heavy — orchestrator schedules; NOT run tonight)

```sh
cd security-lab
docker compose -p secrag-attack -f compose.attack.yml up -d
docker compose -p secrag-attack-juiceshop -f compose.juiceshop.yml up -d
scripts/attack/accounts.sh create http://localhost:<attack-backend-port>
```

Tear-down mirrors the gate project's own discipline (`down -v`, only this project's
resources) — never the development stack's `rag_ia_pgdata` volume.
