# security-lab — attack lab

Everything here is isolated, no-egress by default, and only ever points at the targets
`docs/security/PENTEST_ROE.md` §1 allows. Read that file first.

## Layout

| Path | What | Status (initial build) |
|---|---|---|
| `compose.attack.yml` | `secrag-attack` project: throwaway DB, Mailpit, mock LLM provider, backend/frontend target, a SECOND isolated Ollama (garak-only, `qwen` model, host folder read-only), isolated network | **Written, not brought up** — bringing it up needs `docker compose up` (heavy, deferred) |
| `compose.prod-mode.override.yml` | Second target: the real repo-root `docker-compose.yml`, `ENV=prod`, under its own project, joined to the SAME tool network | **Written, not brought up** — merge verified with `docker compose config` (no containers started); bringing it up is the same heavy deferral |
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

## Network reach (T22)

Every `scripts/attack/*.sh` wrapper's `docker run` now joins `--network "$ATTACK_NETWORK"`
(default `secrag_attack_net`) and targets the container DNS name
(`secrag-attack-backend`/`secrag-attack-ollama`/`juice-shop`, `container_name:` in the compose
files) — never `localhost`/`host.docker.internal`, which from inside a bridge-networked tool
container is the tool container itself, not the target. `scripts/attack/juiceshop_calibration.sh`
overrides `ATTACK_NETWORK` to Juice Shop's own `secrag_attack_juiceshop_net` (a separate,
isolated network — the two targets are never on the same one).

## accounts.sh: admin + MFA

`accounts.sh create` seeds the plain user through `/auth/register` (the real signup path) and
the admin through `python -m rag_app.admin create` (the ONLY code path that ever writes
`role='admin'`, run inside the target's own backend container via `docker compose exec`,
password piped on stdin — never an argument or an environment variable). BOTH accounts then
enrol TOTP (`/account/mfa/enroll` + `/account/mfa/confirm`, a stdlib-only RFC 6238 code
computed from the secret the enrol call returns) before `accounts.sh create` returns — which is
before any scanner step runs (`campaign.sh` always calls `accounts.sh create` first). The TOTP
secrets, recovery-code response and account passwords live only in `$creds_file`
(`~/secrag-attack-results/<run>/accounts.env`, `chmod 600`), never printed, never committed.

## New wrappers (T22)

`wapiti.sh`, `nikto.sh`, `ffuf.sh`, `schemathesis.sh`, `garak.sh` follow the exact same shape as
every existing wrapper (RoE guard, kill switch, pinned-digest refusal, network join). None has a
resolved digest yet (`images.lock`, same deferred `docker pull`/`inspect` step as
`nuclei`/`dalfox`/`sqlmap`) — `DRY_RUN` still exercises the full argument path. `garak.sh` is the
odd one out: its target is this project's OWN isolated Ollama container
(`http://secrag-attack-ollama:11434`, `compose.attack.yml`), never a cloud LLM endpoint — its
REST generator config is written fresh per run under the results directory, never committed.

## Docker prod-mode target (T22, X12)

`compose.prod-mode.override.yml` stands the real `docker-compose.yml` up under its own project
(`secrag-attack-prod`), `ENV` left unset (defaults to `prod`, so `docs_url`/`openapi_url` are
both absent) and `AUTH_ALLOW_OPEN_SIGNUP` forced `"false"` (the root compose file's own
`${AUTH_ALLOW_OPEN_SIGNUP:-true}` default would otherwise make the backend refuse to start
outright under `ENV=prod` — `auth_allow_open_signup` is a `dev_only_flag`). `ports`/`networks`
use the Compose Specification's `!override`/`!reset` merge tags — plain YAML would UNION with
the base compose file's own ports, republishing `127.0.0.1:8000`/`3000`/`5432` a second time (a
bind conflict with the already-running dev stack) — verified with `docker compose config`
(pure YAML merge, no pull/build/container). `db` gets its own throwaway `ATTACK_PROD_DB_PASSWORD`
and NO volume at all (`!override []`) — never the dev stack's `external: true`, named
`pgdata`/`rag_ia_pgdata` volume (the developer's real data); `db-roles`/`migrate`'s
`DATABASE_URL` are overridden to match the same throwaway password. `scripts/attack/
prod_mode_smoke.sh` is the live reachability + `docs_url`-absence check once both targets are
actually brought up (heavy, deferred, same as everything else in this file).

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
ATTACK_PROD_DB_PASSWORD=... \
  docker compose -p secrag-attack-prod -f ../docker-compose.yml -f compose.prod-mode.override.yml \
  up -d backend frontend
scripts/attack/accounts.sh create http://localhost:<attack-backend-port>
```

Tear-down mirrors the gate project's own discipline (`down -v`, only this project's
resources) — never the development stack's own persistent data volume.
