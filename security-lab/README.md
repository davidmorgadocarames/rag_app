# security-lab — attack lab

Everything here is isolated, no-egress by default, and only ever points at the targets
`docs/security/PENTEST_ROE.md` §1 allows. Read that file first.

## Layout

| Path | What | Status (initial build) |
|---|---|---|
| `compose.attack.yml` | `secrag-attack` project: throwaway DB, Mailpit, mock LLM provider, backend/frontend target, isolated network | **Written, not brought up** — bringing it up needs `docker compose up` (heavy, deferred) |
| `compose.juiceshop.yml` | OWASP Juice Shop on its own isolated network (positive control) | **Written, not brought up** — same deferral |
| `mock_llm/server.py` | Stdlib-only fake Ollama (`/api/chat`, `/api/embed`) so the lab never needs GPU/cost for scans that don't care about real model behaviour | **Built and unit-tested** (`python3 -m unittest` in `mock_llm/`, 4/4 pass, no install needed) |
| `promptfoo/promptfooconfig.yaml` | Promptfoo no-egress config (`PROMPTFOO_DISABLE_REMOTE_GENERATION=true`, local judge) | **Written, not run** — running it needs the container image (heavy, deferred) |
| `k3d/` | k3d-as-a-second-target config: audit policy for log collection | **Config written only.** The senior/red-team agents never create/start/stop the k3d cluster themselves (project hard rule) — this only prepares what the orchestrator's cluster will load |
| `images.lock` | Tool image pin tracker (tag now, digest once resolved) | ZAP reuses the gate's own already-pinned digest; the rest are tags with a TODO — resolving them needs `docker pull` + `inspect` (heavy, deferred) |
| `LICENSES.md` | Licence record per tool | Filled in for every tool named in this project's own toolset plan; confirmed against each project's own licence file (no `docker run` needed to read a licence) |

## Independent-review fix round

- Both compose networks are now `internal: true` (real egress block, not only a
  comment); `scripts/attack/tests/test_network_isolation.py` fails loud if either compose file
  ever drops it (proven to fail on the pre-fix files, pass on the fixed ones).
- `attack_require_pinned_image` (`scripts/attack/lib/common.sh`) refuses a live
  run (`DRY_RUN=0`) when the tool's image has no `@sha256:` pin; `nuclei.sh`/`dalfox.sh`/
  `sqlmap.sh` are still unpinned for now, so they now refuse to go live until `images.lock` is
  resolved (heavy, deferred). `zap.sh` is already pinned and unaffected.
- `attack_run_with_kill_watch` + `attack_poll_kill_switch`
  (`scripts/attack/lib/common.sh`) implement the mid-scan polling the RoE always described:
  live runs background the tool, poll for `KILL` every `ATTACK_KILL_POLL_SECONDS` (default
  2 s), and `docker kill` the named container the moment it appears.
- `docs/security/PENTEST_ROE.md` §4 now names the real function
  (`attack_roe_guard`, not an earlier placeholder name).
- `DRY_RUN` now defaults to **on** everywhere (`attack_maybe_run`,
  `attack_require_pinned_image`, `attack_run_with_kill_watch`); a live run needs the explicit
  `DRY_RUN=0`, never an implicit unset variable.

## Kill switch

Every `scripts/attack/*.sh` wrapper checks for `~/secrag-attack-results/<run>/KILL` before
starting (`attack_kill_switch_check`) and, once live (`DRY_RUN=0`), a background watcher polls
for it throughout the scan and kills the container the moment it appears
(`docs/security/PENTEST_ROE.md` §4) — touching that file (any content, only its existence
matters) stops the run. `~/secrag-attack-results/` is outside the repo tree; raw tool output is
never committed (§5).

## Bringing the lab up (heavy — orchestrator schedules; not run as part of this change)

```sh
cd security-lab
docker compose -p secrag-attack -f compose.attack.yml up -d
docker compose -p secrag-attack-juiceshop -f compose.juiceshop.yml up -d
scripts/attack/accounts.sh create http://localhost:<attack-backend-port>
```

Tear-down mirrors the gate project's own discipline (`down -v`, only this project's
resources) — never the development stack's own persistent data volume.
