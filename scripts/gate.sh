#!/usr/bin/env bash
# Phase gate: enforce the project's Definition of Done (docs/DEFINITION_OF_DONE.md).
# Non-zero exit == blocked. Modes (the project plan §1 rule 4, T11.0.5):
#
#   scripts/gate.sh [--fast]          fast steps only, no stack needed (default; pre-push
#                                     on phase branches)
#   scripts/gate.sh --full            fast + stack steps, in the isolated gate project
#                                     (compose.gate.yml): up → seed → steps → down -v.
#                                     A missing tool or an unreachable stack FAILS.
#   scripts/gate.sh --final           T15.10.6 (DEC-076): same steps as --full, PLUS the
#                                     `dormant` step fails if ANY registry entry is still
#                                     `stage == "dormant"` -- the pre-Phase-22-freeze,
#                                     zero-dormant-features promotion gate. Never publishes
#                                     `secrag/gate-full` (that is --full's own job only).
#   scripts/gate.sh --only a,b        just these steps (stack started only if one needs it);
#                                     a missing tool FAILS, as in --full
#   scripts/gate.sh --make-seed       (re)build the gate seed dump from data/chunks with
#                                     Ollama embeddings (corpus, embedding model or
#                                     migrations changed)
#   scripts/gate.sh --k8s             (T16.1.8) k8s-chaos/k8s-autoscale/k8s-policies/
#                                     k8s-restart-check/k8s-eval against an ALREADY-RUNNING
#                                     k3d cluster (scripts/k8s/cluster-up.sh) -- never brings
#                                     one up or tears one down itself. A step whose real
#                                     prerequisite does not exist yet (KEDA/16-D, Kyverno
#                                     /16-E, no scripted app-image build+push yet) is an
#                                     explicit SKIP with a reason, never a fake PASS.
#   scripts/gate.sh --list            step names, modes and time budgets
#   scripts/gate.sh --timing          runs ONLY the "timing" step class (erasure-scale,
#                                     latency -- wall-clock-threshold assertions, sensitive
#                                     to machine load). Refuses to start if the 1-min load
#                                     average is above GATE_TIMING_MAX_LOAD (default 4;
#                                     configurable). Aborts and prints GATE: INCONCLUSIVE
#                                     (exit 4, never a PASS) if load rises above that
#                                     threshold between steps. Records the result (sha,
#                                     PASS/FAIL/INCONCLUSIVE, timestamp) under
#                                     ~/.cache/secrag/timing-lane.state.
#   scripts/gate.sh --full --no-timing   same as --full but skips the timing step class (for
#                                     merge trains: timing steps run in the separate
#                                     --timing lane instead, never duplicated per train).
#                                     Plain --full is unchanged and still runs every step.
#   scripts/gate.sh --timing-status   prints the last recorded --timing result
#   scripts/gate.sh --timing-trend    a SHORT (~5 min) run of the same timing-class steps,
#                                     with fewer repetitions, used right before a push to
#                                     `main`: records elapsed seconds per step (sha,
#                                     timestamp, 1-min load) under
#                                     ~/.cache/secrag/timing-trend.history and compares each
#                                     step against the MEAN of its last 5 GOOD runs there --
#                                     more than 20% slower BLOCKS (exit 1, names the step, the
#                                     number and the baseline); fewer than 5 good samples for a
#                                     step warns (baseline-building) rather than blocking. This
#                                     check always runs live instead of trusting how old a
#                                     previously recorded `--timing` PASS is. Under load it
#                                     waits and retries (GATE_TIMING_MAX_LOAD, up to 3
#                                     attempts) before giving up with GATE: INCONCLUSIVE (exit
#                                     4, never a PASS).
#   scripts/gate.sh ... --cache       OFF by default (plain --full/--only/--final behave
#                                     exactly as before). With --cache, a named heavy step
#                                     (eval, zap-baseline, security-headers, restart-check,
#                                     backup-drill, docker-prod, the real --k8s steps) whose
#                                     own declared fingerprint did not change since the last
#                                     recorded PASS for this tree reuses that PASS ("PASS
#                                     (reused from <sha>)") instead of running again; a FAIL
#                                     is never reused (docker-prod-static, the fast-tier
#                                     companion step, is cheap enough it is never cached).
#                                     --full/--final with --cache also run only
#                                     `ci-parity`, never the duplicate `pytest` (same test
#                                     suite twice) -- a developer's own --fast is unaffected.
#   scripts/gate.sh ... --no-cache    always wins over --cache, even passed together: every
#                                     heavy step runs for real and the dedicated test suite is
#                                     never dropped. Mandatory before a push to `main` and at a
#                                     phase close (`--full --no-cache`).
#
# Gate log (C8c, T11c.E1): every real run's full output is also written to a file under
# GATE_LOG_DIR (default ~/secrag-gate-logs) -- never under /tmp, which is tmpfs and is wiped
# when WSL stops, losing the "--full PASS log for the exact SHA" a promotion needs
# (docs/DEFINITION_OF_DONE.md "Promotion evidence"). The directory is not pruned here; it is
# plain evidence the developer can clean up any time. --list/-h/--help and the script's own
# re-entrant calls (--run-step, --build-venv) never open a log file.
#
# Every step runs in its own process under `timeout <budget>`; exceeding the budget fails.
# Native steps always see the GATE's DATABASE_URL / OLLAMA_HOST (exported below), never the
# development database: in --fast the DB URL points at the (stopped) gate port (GATE_DB_PORT, default 15432).
#
# Paths: REPO_ROOT is the tree being checked (a temporary worktree at the pushed SHA when
# run by .githooks/pre-push); MAIN_ROOT is the main working tree, which provides the
# git-ignored seed (.gate/), data/ and .env files. The backend venv must match REPO_ROOT's
# pins (DA-B-4): the main venv when it does, otherwise a venv cached per requirements hash
# under the git common dir (built with uv). GATE_VENV=<dir> overrides the choice.
set -uo pipefail

# --- F24 guard: refuse a manual-background launch (DA-13-HI-2, 2026-11-25) -------------
# `cmd &`, `nohup cmd &` and `( cmd & )` in a non-interactive, non-job-control shell make
# bash set BOTH SIGINT and SIGQUIT to ignored for that backgrounded command (POSIX
# "asynchronous list" semantics) -- and once ignored, that disposition survives every
# exec() this process or its children do (an exec() only resets signals that are *caught*
# back to default; SIG_IGN is preserved), which is exactly what broke the
# test_db_tunnel.py signal tests three times on 2026-11-25 (F24) -- that test file was
# removed from `next` with the rest of the Azure-only CD tooling (DEC-098, AZ-freeze-fix)
# and now exists only on branch `azure`, but the underlying signal-disposition risk this
# guard defends against (any child process, incl. `psql`) is general and still live. A
# plain foreground
# invocation (incl. this script's own `bash "$SELF" --run-step ...` re-entrant children,
# the pre-push hook, CI's `gate.sh --only ...`, and the Bash-tool's own
# run_in_background mechanism -- verified empirically: it does not set SIGINT to
# ignored, only this environment's own baseline SIGQUIT-ignored quirk, which alone never
# trips this check) never has SIGINT ignored, so checking SIGINT *and* SIGQUIT together
# (not either alone) tells a real manual background apart from every sanctioned launch.
# Read from /proc instead of `trap -p` so the check is independent of anything this
# script traps later and survives even if bash's own trap bookkeeping doesn't surface an
# inherited (pre-exec) ignore. Escape hatch for a deliberate, understood use:
# GATE_BACKGROUND_OK=1 (named in the F24 failures.md note).
check_not_backgrounded() {
  [ -n "${GATE_BACKGROUND_OK:-}" ] && return 0
  local sigign status_file="/proc/$$/status" hexval
  [ -r "$status_file" ] || return 0   # no /proc (non-Linux) -- cannot check, don't block
  sigign="$(awk '/^SigIgn:/{print $2}' "$status_file" 2>/dev/null)"
  [ -n "$sigign" ] || return 0
  hexval=$((16#$sigign)) 2>/dev/null || return 0
  # SIGINT=2 -> bit 0x2, SIGQUIT=3 -> bit 0x4; manual backgrounding sets BOTH.
  if [ $((hexval & 0x6)) -eq 6 ]; then
    echo "FAIL (F24): scripts/gate.sh refuses to start — SIGINT and SIGQUIT are both" >&2
    echo "  ignored, which means this shell launched it as a manual background job" >&2
    echo "  (\`cmd &\`, \`nohup cmd &\`, or \`( cmd & )\`). That changes signal disposition" >&2
    echo "  for every child process (incl. psql) -- it broke test_db_tunnel.py's signal" >&2
    echo "  tests (DA-13-HI-2) before that file moved to branch 'azure' (DEC-098); the" >&2
    echo "  same risk is general. Run it in the foreground, via the pre-push hook, via CI," >&2
    echo "  or via the sanctioned tool's own background-run mechanism instead." >&2
    echo "  Deliberate override: GATE_BACKGROUND_OK=1 scripts/gate.sh ..." >&2
    exit 1
  fi
}
check_not_backgrounded

export PATH="$HOME/.local/bin:$PATH"
hash -r 2>/dev/null || true

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
REPO_ROOT="$(cd "$(dirname "$SELF")/.." && pwd)" || exit 1
cd "$REPO_ROOT" || exit 1
GIT_COMMON="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || echo "$REPO_ROOT/.git")"
MAIN_ROOT="${GATE_MAIN_ROOT:-$(dirname "$GIT_COMMON")}"
MAIN_VENV="$MAIN_ROOT/backend/.venv"
VENV="${GATE_VENV:-$MAIN_VENV}"   # final choice: resolve_venv
PY="$VENV/bin/python"
GATE_STATE="$MAIN_ROOT/.gate"
ROLES_ENV="$GATE_STATE/roles.env"   # local role passwords (git-ignored, 0600; T11.0.13)
# T16.1.8: the pre-push hook's own record of the last `--k8s` PASS (exact SHA, like the
# `secrag/gate-full` promotion-evidence pattern) -- git-ignored, same directory as every
# other gate-local state file above.
K8S_PASS_MARKER="$GATE_STATE/k8s-pass"
# The last `--timing` lane result (sha/result/at), same git-ignored-state-file shape as
# K8S_PASS_MARKER above but under ~/.cache/secrag/ (already home to the global
# gate lock, GATE_LOCK_FILE) rather than per-worktree $GATE_STATE -- the timing lane is run
# once machine-wide by the driver, not per worktree. GATE_TIMING_STATE_FILE overrides it
# (tests only). GATE_TIMING_MAX_LOAD is the 1-min load-average refusal/abort threshold
# (configurable; the default is a conservative "machine is doing real other work" line, not
# tuned to any particular CPU count).
GATE_TIMING_STATE="${GATE_TIMING_STATE_FILE:-$HOME/.cache/secrag/timing-lane.state}"
GATE_TIMING_MAX_LOAD="${GATE_TIMING_MAX_LOAD:-4}"
# Test-only hook (same shape as GATE_LOCK_TEST_SLEEP): default 0 = no-op, the real code path
# never sets it. Gives a test a deterministic window to rewrite GATE_LOADAVG_FILE between
# two timing steps without racing the real (sub-second) step execution.
GATE_TIMING_TEST_STEP_DELAY="${GATE_TIMING_TEST_STEP_DELAY:-0}"
# Per-step elapsed/measured numbers recorded by every `--timing-trend` run (sha,
# elapsed, timestamp, load, GOOD/BAD) -- a SEPARATE file from GATE_TIMING_STATE above (that
# one is the dedicated, idle-only `--timing` lane's own last PASS/FAIL/INCONCLUSIVE marker;
# this one is the short live check's own trend history, read back by itself on every run,
# never by `--timing-check`). GATE_TIMING_HISTORY_FILE overrides it (tests only).
GATE_TIMING_HISTORY="${GATE_TIMING_HISTORY_FILE:-$HOME/.cache/secrag/timing-trend.history}"
GATE_TIMING_TREND_BASELINE_N="${GATE_TIMING_TREND_BASELINE_N:-5}"
GATE_TIMING_TREND_MAX_RATIO="${GATE_TIMING_TREND_MAX_RATIO:-1.2}"   # >20% slower blocks
GATE_TIMING_TREND_MAX_ATTEMPTS="${GATE_TIMING_TREND_MAX_ATTEMPTS:-3}"
GATE_TIMING_TREND_RETRY_SLEEP="${GATE_TIMING_TREND_RETRY_SLEEP:-60}"   # seconds; tests shrink this
# Test-only hook (same shape as GATE_TIMING_TEST_STEP_DELAY above): when set, every step's
# recorded elapsed value is THIS number instead of the real wall-clock measurement -- the
# real steps in TIMING_STEPS finish in well under a second, which leaves no room to test the
# regression arithmetic (an exact 20% boundary, an outlier in the last 5, ...) against a real
# run. Empty (the default) never changes the real code path.
GATE_TIMING_TREND_TEST_ELAPSED="${GATE_TIMING_TREND_TEST_ELAPSED:-}"
# scripts/gate_cache.py is stdlib-only (its own module docstring) -- it never needs the
# backend venv that $PY points at, so the heavy-step cache uses a plain interpreter on PATH
# instead of coupling it to resolve_venv()'s own (possibly failed) choice. GATE_CACHE_PY
# overrides it (tests only).
GATE_CACHE_PY="${GATE_CACHE_PY:-python3}"
# F31 (2026-11-25): one seed per alembic head under $GATE_STATE/seeds/<head>/{seed.dump,
# seed.meta} -- $GATE_STATE is shared across every worktree (MAIN_ROOT), so a single
# top-level seed.dump/seed.meta broke every branch whose alembic head differed from
# whichever branch last ran --make-seed (14-C3 rebuilt it at 0009_conversation_summary,
# failing eval/latency/e2e on every 0008 branch, main included). seed_dir_for_head()
# below resolves the right directory; SEED/SEED_META (legacy top-level path, pre-F31) are
# kept only as a read-only fallback for a tree whose head still matches them -- --make-seed
# never writes there again.
SEEDS_DIR="$GATE_STATE/seeds"
SEED="$GATE_STATE/seed.dump"
SEED_META="$GATE_STATE/seed.meta"
CHUNKS="$MAIN_ROOT/data/chunks/chunks.jsonl"

# Venvs for trees whose pins differ from the main venv (DA-B-4).
PYTORCH_INDEX="https://download.pytorch.org/whl/cpu"  # DEBT-008: torch's own index (CPU wheels)
VENV_CACHE="$GIT_COMMON/secrag-gate/venvs"
VENV_RECIPE=3                     # bump when build_venv changes (3: DEBT-008 hash-locked install from requirements-dev.lock.txt, --require-hashes)
VENV_BUILD_BUDGET=900
VENV_CACHE_KEEP=2                 # ~1.5 GB each (torch)

COMPOSE_PROJECT="secrag-gate"
COMPOSE_FILE="$REPO_ROOT/compose.gate.yml"
# Below the Windows dynamic range: Hyper-V reserves blocks of 49152-65535 (55432 failed).
GATE_DB_PORT="${GATE_DB_PORT:-15432}"
export GATE_DB_PORT
GATE_DB_USER="secrag_gate"
GATE_DB_NAME="secrag_gate"
# T12.4.4: the gate's own Mailpit (compose.gate.yml), brought up on demand by
# e2e_start_backend -- different host ports from the dev stack's Mailpit (8025/1025) so both
# can run at once.
GATE_MAILPIT_SMTP_PORT="${GATE_MAILPIT_SMTP_PORT:-11025}"
GATE_MAILPIT_API_PORT="${GATE_MAILPIT_API_PORT:-18026}"
export GATE_MAILPIT_SMTP_PORT GATE_MAILPIT_API_PORT
FULL_TARGET_SECONDS=1800   # X5: --full target in Phase 11

# --- global gate lock (T13.14.4, Paralelo-B problem #2; fixed path T13.20.8/Par-C-app) --
# One scripts/gate.sh run at a time, any mode, incl. the pre-push path: concurrent gates
# share the same fixed compose project/ports/volume (COMPOSE_PROJECT, GATE_DB_PORT, ...)
# and the same native Ollama, and would corrupt each other (down -v races, port clashes).
# scripts/dev/with-lock.sh takes the SAME lock for an agent's own Docker/e2e/dev-server
# runs outside gate.sh. Released automatically on process exit or kill -9 (flock/fd
# semantics on the held file descriptor -- no trap needed). Plain unit tests (no Docker)
# never need this lock. GATE_LOCK_TEST_SLEEP is a test-only hook (default 0 = no-op): the
# real code path never sets it. Only GATE_LOCK_FILE's own directory is ever created (never
# a separately-defaulted GATE_LOCK_DIR) so an explicit override never touches $HOME.
# Fixed to $HOME/.cache/secrag/gate.lock -- no XDG_RUNTIME_DIR fallback (T13.20.8,
# Concurrency C5, review-r4 #9/minimal-subset item 5): XDG_RUNTIME_DIR is an ambient,
# per-session value that need not be identical across the invocation contexts of two
# worktrees (an interactive shell vs a VS Code task vs a cron-like agent run), which could
# silently point two worktrees' gates at two DIFFERENT lock files instead of making them
# queue on the one lock every worktree (and the pre-push hook, which never sets
# GATE_LOCK_FILE) must share.
GATE_LOCK_FILE="${GATE_LOCK_FILE:-$HOME/.cache/secrag/gate.lock}"
GATE_LOCK_HOLDER_FILE="$GATE_LOCK_FILE.holder"
GATE_LOCK_TIMEOUT="${GATE_LOCK_TIMEOUT:-3600}"   # seconds; 60 min default, configurable
GATE_LOCK_TEST_SLEEP="${GATE_LOCK_TEST_SLEEP:-0}"

# name | needs the gate stack: - (no) / db (gate DB) / seed (DB + seed + Ollama) /
#        docker (own throwaway compose projects, not in --fast) | budget (s)
STEP_TABLE="
environment      - 10
secrets          - 10
git-modes        - 10
pinned-deps      - 10
venv             - 10
ruff-lint        - 60
ruff-format      - 60
mypy             - 240
pytest           - 300
ci-parity        - 300
gitleaks         - 180
shellcheck       - 60
workflow-lint    - 60
schema-check     - 30
adr-links        - 30
private-names    - 30
governance       - 30
threat-catalogue - 30
scenario-catalogue - 30
registry         - 60
dormant          - 20
parity           - 30
manifests        - 90
migration-guard  - 20
frontend         - 600
dependency-audit - 240
third-party-licences - 30
docker-prod-static - 20
db-tests         db 300
security-suite   db 180
defence-suite    db 240
migrations-roundtrip db 180
backup-drill     db 300
erasure-scale    db 600
latency          seed 900
restart-check    docker 900
docker-prod      docker 900
exam-env         seed 30
eval             seed 1200
adversarial-eval seed 120
e2e              seed 600
security-headers db 300
zap-baseline     db 600
email-e2e        db 180
"
STACK_BUDGET=300   # up + migrate + seed restore

step_names() { awk 'NF==3 {print $1}' <<<"$STEP_TABLE"; }
step_field() { awk -v n="$1" -v f="$2" 'NF==3 && $1==n {print $f}' <<<"$STEP_TABLE"; }
is_step() { [ -n "$(step_field "$1" 1)" ]; }

# The "timing" step class -- steps whose OWN pass/fail assertion compares measured
# wall-clock time against a fixed threshold, which makes them fail on a correct commit if
# the machine is merely busy (a false FAIL, not a real regression). A deliberate, separate
# list rather than a 4th STEP_TABLE column: keeps the table above single-purpose (stack
# need + budget) and readable, while still letting --full/--only run these steps exactly as
# before (membership here only changes behaviour under --timing/--no-timing). The
# backend/tests/security/ anti-timing-attack tests (test_register_timing.py,
# test_password_reset.py) also measure wall-clock time but are a security control that must
# always run, with their own jitter-tolerant design (ABBA-ordered, median of 3 trials); they
# stay in `security-suite` and are deliberately NOT in this list.
#
# STEP_TABLE above deliberately places BOTH timing-class steps (erasure-scale, latency)
# before the LLM-heavy steps (restart-check, exam-env, eval, adversarial-eval): a local LLM
# run under `eval` drives CPU load far above GATE_TIMING_MAX_LOAD for a while after it
# finishes, which made `latency` (it used to run right after `eval`/`adversarial-eval`) false-
# FAIL on a correct commit in a manual --full/--only that runs both classes together -- never
# an issue for the dedicated --timing lane itself (it only ever runs TIMING_STEPS on their
# own), but a real false-FAIL risk whenever a plain --full interleaves the two.
TIMING_STEPS="${GATE_TIMING_STEPS:-erasure-scale latency}"  # GATE_TIMING_STEPS: tests only
is_timing_step() {
  local n
  for n in $TIMING_STEPS; do [ "$n" = "$1" ] && return 0; done
  return 1
}

# resolve_steps_for_mode <mode> <exclude_timing 0|1> <cache_enabled 0|1>: one step name per
# line. The single source of truth for "which steps does mode X run", shared by main() and
# the --resolve-steps test-only introspection below -- `only` is NOT handled here (it has
# its own user-supplied list + unknown-step validation in main(): a caller that explicitly
# asks for a step by name always gets it, never silently dropped).
resolve_steps_for_mode() {
  local mode="$1" exclude="${2:-0}" cache="${3:-0}" steps=() s
  case "$mode" in
    fast) mapfile -t steps < <(awk 'NF==3 && $2=="-" {print $1}' <<<"$STEP_TABLE") ;;
    full | final)
      mapfile -t steps < <(step_names)
      if [ "$exclude" -eq 1 ] 2>/dev/null; then
        local kept=()
        for s in "${steps[@]}"; do is_timing_step "$s" || kept+=("$s"); done
        steps=("${kept[@]}")
      fi
      if [ "$cache" -eq 1 ] 2>/dev/null; then
        # A caller that enables the heavy-step cache also drops the plain `pytest` step: it
        # is the exact same unit test suite `ci-parity` already runs, CI-strict -- running it
        # twice only matters to a developer's own --fast, which never passes cache_enabled=1.
        local kept2=()
        for s in "${steps[@]}"; do [ "$s" = pytest ] && continue; kept2+=("$s"); done
        steps=("${kept2[@]}")
      fi
      ;;
    k8s) mapfile -t steps < <(k8s_step_names) ;;
    timing | timing-trend)
      # shellcheck disable=SC2206 # TIMING_STEPS is our own fixed, space-separated list (no
      # globbing/injection risk) -- intentional word splitting, one step name per element.
      # `--timing-trend` runs the exact same step list, only with fewer
      # repetitions (set by main() before the steps run) and its own history/regression
      # check instead of (or in addition to) the dedicated lane's PASS/FAIL marker.
      steps=($TIMING_STEPS)
      ;;
  esac
  printf '%s\n' "${steps[@]}"
}

# T16.1.8: `--k8s` mode steps. A SEPARATE table from STEP_TABLE above -- these need an
# ALREADY-RUNNING k3d cluster (scripts/k8s/cluster-up.sh), never the compose gate stack, and
# never bring one up or tear one down themselves (RAM: a concurrent --full elsewhere needs the
# same Docker Desktop budget -- cluster lifecycle stays the operator's own, explicit step).
# Never mixed into --fast/--full/--only's own counts.
K8S_STEP_TABLE="
k8s-chaos         600
k8s-autoscale      10
k8s-policies       10
k8s-restart-check  10
k8s-eval           10
k8s-backup-objlock 60
"
k8s_step_names() { awk 'NF==2 {print $1}' <<<"$K8S_STEP_TABLE"; }
k8s_step_budget() { awk -v n="$1" 'NF==2 && $1==n {print $2}' <<<"$K8S_STEP_TABLE"; }
is_k8s_step() { [ -n "$(k8s_step_budget "$1")" ]; }

# Steps whose last recorded PASS the heavy-step cache (--cache, below) is allowed to reuse --
# kept here as an explicit list, not derived from scripts/gate_cache.py at runtime, so a
# surprising value coming back from that script never silently changes which STEP_TABLE/
# K8S_STEP_TABLE rows this script treats as cacheable. scripts/gate_cache.py independently
# refuses (prints UNDECLARED) for any step name it does not itself declare a fingerprint for,
# so a mismatch between the two lists only ever falls back to running the step for real,
# never to a silent cache hit.
# docker-prod now has its own STEP_TABLE row, so the entry below is live from the start --
# is_cache_step() matches it and cache_try/cache_save apply to it exactly like the other
# heavy `docker`/`db`/`seed` steps. docker-prod-static (the fast-tier, pure-YAML-parsing
# companion step) is deliberately NOT listed: it is cheap (20 s budget) and already covered
# by the fast tier's
# own low cost, the same reason no other fast ("-") step is cacheable here.
CACHE_STEPS="eval zap-baseline security-headers restart-check backup-drill docker-prod k8s-chaos k8s-backup-objlock k8s-autoscale k8s-policies k8s-restart-check k8s-eval"
is_cache_step() {
  local n
  for n in $CACHE_STEPS; do [ "$n" = "$1" ] && return 0; done
  return 1
}

compose() { docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" "$@"; }

# Exported to every step (each runs in its own process).
export GATE_MODE="${GATE_MODE:-fast}" REPO_ROOT MAIN_ROOT VENV PY
export PYTHONPATH="$REPO_ROOT/backend/src"

# --- helpers used inside steps ---------------------------------------------------------

# missing_tool <message>: SKIP only in --fast; FAIL in --full and --only (W22, DA-B-2:
# a step that was asked for, or a promotion gate, never passes without running).
missing_tool() {
  if [ "$GATE_MODE" != fast ]; then
    echo "  FAIL (missing tooling under --$GATE_MODE): $1"
    return 1
  fi
  echo "  SKIP (missing tooling): $1"
  return 3
}
need_venv() { [ -x "$PY" ] || { echo "  FAIL: backend venv missing at $VENV"; return 1; }; }

# frontend_lock_fresh: fails fast when frontend/node_modules does not match
# frontend/package-lock.json (F77, 2026-12-04: wt/next's node_modules was built against an
# older package-lock.json -- Next 15.5.29 installed vs 16.5.0 pinned -- and every e2e run
# against it looked like a real, code-unrelated flake for a whole day before the stale
# install was found by hand). The check reuses npm's OWN bookkeeping: on every successful
# `npm ci`/`npm install`, npm writes a snapshot of what it actually installed to
# frontend/node_modules/.package-lock.json. Comparing each non-optional package's pinned
# version in frontend/package-lock.json against that snapshot is cheap (one `node -e`, no
# network, no re-resolving) and reliable (the exact signal npm itself keeps for this purpose
# -- see docs/DEFINITION_OF_DONE.md's note on this check for the fuller justification and the
# alternatives considered). `optional` entries are skipped: npm legitimately omits
# platform-specific optional packages the current OS/arch does not need, which is not
# staleness. Unlike a MISSING frontend/node_modules (missing_tool above: a legitimate "not
# installed yet" state, SKIP in --fast / FAIL otherwise), a version MISMATCH means
# node_modules exists but is WRONG -- running real lint/typecheck/build/e2e steps against the
# wrong versions silently produces a misleading result, so this FAILs in every mode,
# including --fast (never a SKIP).
frontend_lock_fresh() {
  command -v node >/dev/null 2>&1 || { missing_tool "node (frontend toolchain)"; return; }
  local lock="$REPO_ROOT/frontend/package-lock.json"
  local installed="$REPO_ROOT/frontend/node_modules/.package-lock.json"
  [ -f "$lock" ] || { echo "  FAIL: $lock missing"; return 1; }
  if [ ! -f "$installed" ]; then
    echo "  FAIL: frontend/node_modules has no .package-lock.json (not produced by npm ci) -- run: (cd frontend && npm ci)"
    return 1
  fi
  local mismatch
  mismatch="$(node -e '
    const fs = require("fs");
    const lock = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const installed = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
    for (const [key, val] of Object.entries(lock.packages || {})) {
      if (key === "" || val.optional) continue;
      const got = installed.packages && installed.packages[key];
      if (!got) { console.log(key + ": in package-lock.json but missing from node_modules"); process.exit(0); }
      if (got.version !== val.version) {
        console.log(key + ": package-lock.json pins " + val.version + ", node_modules has " + got.version);
        process.exit(0);
      }
    }
  ' "$lock" "$installed" 2>/dev/null)"
  if [ -n "$mismatch" ]; then
    echo "  FAIL: frontend/node_modules does not match frontend/package-lock.json ($mismatch) -- run: (cd frontend && npm ci)"
    return 1
  fi
  return 0
}

# deferred_to <block> <reason>: an EXPLICIT, PLANNED skip for a --k8s step whose real
# prerequisite genuinely does not exist yet in THIS codebase (never a missing-tool situation
# -- that is missing_tool above, which FAILs outside --fast). T16.1.8: "steps whose
# prerequisites arrive in 16-D/16-E are explicit SKIP with a reason, not fake PASS" -- this is
# that explicit reason, always visible in the gate's own output, never silently swallowed.
deferred_to() {
  echo "  SKIP (deferred to $1): $2"
  return 3
}

# Every tracked shell script: *.sh, .githooks/*, and any file with a sh/bash shebang.
tracked_scripts() {
  local path
  while IFS= read -r path; do
    case "$path" in
      *.sh | .githooks/*) echo "$path"; continue ;;
    esac
    [ -f "$path" ] || continue
    head -n 1 "$path" 2>/dev/null | grep -Eq '^#!.*[/ ](ba)?sh([[:space:]]|$)' && echo "$path"
  done < <(git ls-files)
}

# hook_status <clone root>: the pre-push gate is active for that clone (DA-B-1). Git runs
# the hook from the working-tree file and silently ignores it when it is not executable
# or when core.hooksPath does not point at .githooks.
hook_status() {
  local root="$1" hooks_path
  hooks_path="$(git -C "$root" config --get core.hooksPath 2>/dev/null)"
  if [ "$hooks_path" != .githooks ]; then
    echo "  FAIL: core.hooksPath is '${hooks_path:-unset}' in $root — the pre-push gate is NOT active (git config core.hooksPath .githooks)"
    return 1
  fi
  if [ ! -x "$root/.githooks/pre-push" ]; then
    echo "  FAIL: $root/.githooks/pre-push is not executable on disk — git ignores it silently (chmod +x .githooks/pre-push)"
    return 1
  fi
  echo "  pre-push hook active in $root (core.hooksPath=.githooks, executable on disk)"
}

# --- steps ------------------------------------------------------------------------------

step_environment() {
  grep -qi microsoft /proc/version 2>/dev/null \
    || { echo "  FAIL: not running under WSL2 (norm #1)"; return 1; }
}

step_secrets() {
  local tracked
  tracked="$(git ls-files -- .env '*/.env' '.env.*' '*/.env.*' | grep -v '\.env\.example$')"
  [ -z "$tracked" ] || { echo "  FAIL: .env files tracked by git: $tracked"; return 1; }
}

# Scripts executable in git and on disk; the pushing clone's pre-push hook active (DA-B-1).
step_git-modes() {
  local scripts=() path bad_index="" bad_disk="" rc=0
  mapfile -t scripts < <(tracked_scripts)
  echo "  ${#scripts[@]} tracked scripts"
  for path in "${scripts[@]}"; do
    [ "$(git ls-files -s -- "$path" | awk '{print $1}')" = 100755 ] || bad_index="$bad_index $path"
    [ -x "$path" ] || bad_disk="$bad_disk $path"
  done
  if [ -n "$bad_index" ]; then
    echo "  FAIL: not 100755 in git (git update-index --chmod=+x):$bad_index"
    rc=1
  fi
  if [ -n "$bad_disk" ]; then
    echo "  FAIL: not executable on disk (chmod +x; UNC writes from Windows drop it):$bad_disk"
    rc=1
  fi
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "  pre-push hook activation: not applicable in CI (checked locally by gate.sh and check.sh)"
  else
    hook_status "$MAIN_ROOT" || rc=1
  fi
  return "$rc"
}

step_pinned-deps() {
  # DEBT-008: requirements*.txt now also matches the hash-locked *.lock.txt files (every
  # pinned entry spans several lines: "name==version \" then indented "--hash=sha256:…"
  # continuation lines). Strip leading whitespace FIRST so an indented "--hash=…" line is
  # recognised by the -*/directive skip below (it used to only match a literal leading "-",
  # never an indented one, and `tr -d '[:space:]'` on it looks like an unpinned "pkg").
  local unpinned="" line stripped pkg
  while IFS= read -r line; do
    stripped="${line#"${line%%[![:space:]]*}"}"
    case "$stripped" in '' | '#'* | -*) continue ;; esac
    pkg="$(tr -d '[:space:]' <<<"${stripped%%[\\#]*}")"
    [ -z "$pkg" ] && continue
    case "$pkg" in *==*) ;; *) unpinned="$unpinned $pkg" ;; esac
  done < <(cat backend/requirements*.txt 2>/dev/null)
  [ -z "$unpinned" ] || { echo "  FAIL: unpinned dependencies:$unpinned"; return 1; }
}

# The venv has exactly this tree's pins (DA-B-4): otherwise tests, mypy and the audit
# would describe other packages than the ones being pushed.
step_venv() {
  need_venv || return 1
  echo "  $("$PY" --version 2>&1) at $VENV"
  "$PY" -m rag_app.devtools.venv_sync --root "$REPO_ROOT" 2>&1 | sed 's/^/  /'
  [ "${PIPESTATUS[0]}" -eq 0 ] || { echo "  FAIL: fix with: $VENV/bin/pip install --require-hashes --extra-index-url $PYTORCH_INDEX -r backend/requirements-dev.lock.txt"; return 1; }
}

step_ruff-lint() { need_venv && (cd backend && "$VENV/bin/ruff" check .); }
step_ruff-format() { need_venv && (cd backend && "$VENV/bin/ruff" format --check .); }
step_mypy() { need_venv && (cd backend && "$VENV/bin/mypy" src); }

step_pytest() {
  need_venv || return 1
  (cd backend && env -u TEST_DATABASE_URL -u SECRAG_REQUIRE_DB_TESTS \
    "$VENV/bin/pytest" -m "not db" -p no:cacheprovider)
}

# DEBT-076/F52 (CI parity, 15-C2): the step above runs from `backend/` on purpose (local
# convenience, same ambient backend/.env a developer's own shell sees) -- but
# pydantic-settings resolves its OWN `env_file=".env"` relative to the process CWD at
# Settings()-construction time, so that same convenience silently hands every non-db test
# DATABASE_URL/DATA_MASTER_KEY/etc. for free. That masked a missing test-isolation fixture
# THREE times (test_csp_report.py, test_wake.py, test_admin_audit.py — status/failures.md
# F52): each passed locally only because backend/.env filled in what should have been
# absent, and only failed in CI, where no backend/.env exists at all. This step reproduces
# CI's own shape locally: a brand-new, guaranteed-EMPTY directory as CWD (the real
# backend/.env -- a symlink outside this worktree -- is never read, printed or moved; it
# simply never enters the picture because ".env" resolves relative to THIS cwd, not
# backend/) plus every app secret explicitly unset. Same non-db selection as `pytest` above.
step_ci-parity() {
  need_venv || return 1
  local workdir rc
  workdir="$(mktemp -d)" || return 1
  (cd "$workdir" && env -u TEST_DATABASE_URL -u SECRAG_REQUIRE_DB_TESTS \
      -u DATABASE_URL -u DATA_MASTER_KEY -u CSRF_SECRET -u LOCKOUT_HMAC_SECRET \
      -u CLIENT_IP_HMAC_KEYS -u JWT_SECRET -u PURGER_DATABASE_URL -u ENV \
      "$VENV/bin/pytest" -m "not db" -p no:cacheprovider "$REPO_ROOT/backend/tests")
  rc=$?
  rm -rf "$workdir"
  return "$rc"
}

step_gitleaks() {
  [ -x "$VENV/bin/pre-commit" ] || { missing_tool "pre-commit not installed in the venv"; return; }
  # The committed history of the checked tree (as CI scans it) and the staged changes.
  "$VENV/bin/pre-commit" run gitleaks-history --hook-stage manual --all-files \
    && "$VENV/bin/pre-commit" run gitleaks --all-files
}

step_shellcheck() {
  command -v shellcheck >/dev/null \
    || { missing_tool "shellcheck (scripts/prereqs/install.sh shellcheck)"; return; }
  local files=()
  mapfile -t files < <(tracked_scripts)
  echo "  ${#files[@]} files: ${files[*]}"
  shellcheck -x "${files[@]}"
}

# T15.12.2: static analysis over the workflow YAML itself -- actionlint (syntax/semantics +
# its own shellcheck integration on `run:` steps, config at .github/actionlint.yaml) and
# zizmor (GitHub Actions-specific security audit: unpinned actions, excessive permissions,
# credential persistence, template injection). Both must be clean, or every remaining
# zizmor finding carries an inline `# zizmor: ignore[rule] <reason>` comment (DEBT-045's
# expression-injection class is one of the audits zizmor's `template-injection` rule
# covers going forward). Stack-free (safe for --fast); CI's cheap-checks job runs the same
# two commands server-side.
step_workflow-lint() {
  command -v actionlint >/dev/null \
    || { missing_tool "actionlint (scripts/prereqs/install.sh actionlint)"; return; }
  need_venv || return 1
  [ -x "$VENV/bin/zizmor" ] \
    || { missing_tool "zizmor (pip install -r backend/requirements-dev.txt)"; return; }
  local files=(.github/workflows/*.yml)
  actionlint "${files[@]}" \
    && "$VENV/bin/zizmor" "${files[@]}"
}

step_schema-check() {
  need_venv && "$PY" -m rag_app.devtools.schema_check --root "$REPO_ROOT" --chunks "$CHUNKS"
}

# RUNBOOK_PATH (private runbook outside the repo) is optional: unset → explicit SKIP line.
step_adr-links() { need_venv && "$PY" -m rag_app.devtools.adr_links --root "$REPO_ROOT"; }

# DEBT-026: no public, tracked Markdown file names a private planning file.
step_private-names() { need_venv && "$PY" -m rag_app.devtools.private_names --root "$REPO_ROOT"; }

# scripts/github/test_apply_governance.py used to run only when someone happened to invoke
# it by hand -- neither the gate nor CI ever ran it, so a regression there (e.g. a dropped
# required check or bypass actor) protected nothing automatically. The pre-push hook's own
# tests already live under backend/tests/ and are already covered by the `pytest`/`ci-parity`
# steps above. Same "standalone pytest file, outside the backend/tests tree" shape as
# step_backup-drill's test_s3_objlock.py call.
step_governance() {
  need_venv || return 1
  "$VENV/bin/pytest" -p no:cacheprovider "$REPO_ROOT/scripts/github/test_apply_governance.py"
}

# T12.0.5: every THREAT_MODEL.md catalogue entry has a phase + test ID; mitigated entries
# point at a test that exists.
step_threat-catalogue() { need_venv && "$PY" -m rag_app.devtools.threat_catalogue --root "$REPO_ROOT"; }

# T22.0.4 (DEC-092 C8): every SCENARIO_CATALOGUE.yaml entry has a valid pentest-scenario
# shape; the catalogue leaves no OWASP category blind and holds both box levels plus a
# 3+ step chain.
step_scenario-catalogue() { need_venv && "$PY" -m rag_app.devtools.scenario_catalogue --root "$REPO_ROOT"; }

# T13.0.5: router tags/metrics/modules match rag_app.features.REGISTRY; every health probe
# answers <= 2s. T14.5.3 (DEBT-049): the single-item misspelling quality probe is now
# must-pass -- it FAILS the step whenever a live DB is reachable (the gate's own
# DATABASE_URL -- a stopped port in --fast, the real gate DB once --full/--only has brought
# the stack up) and the probe itself comes back "failed" (a genuine regression); the harder
# `misspelling-tolerance-variants` probe stays a tracked, non-blocking gap (DEBT-049).
step_registry() { need_venv && "$PY" -m rag_app.devtools.registry_check --root "$REPO_ROOT"; }

# T15.10.6 (DEC-076): overdue launch_target warnings on every run (never fails on their own);
# `--final` additionally requires ZERO `stage == "dormant"` registry entries (GATE_FINAL=1,
# set by main() below) -- the promotion gate before Phase 22's freeze.
step_dormant() {
  need_venv || return 1
  local check_mode=--warn
  [ "${GATE_FINAL:-0}" = 1 ] && check_mode=--final
  bash "$REPO_ROOT/scripts/gate/dormant_check.sh" "$check_mode"
}

# T15.10.2 (X12 dual/three-target parity rule, DEC-073): registry vs docs/DEPLOYMENT_TARGETS.md
# exceptions, the settings matrix, and an overlays/compose render smoke -- see that script's
# own header for the three checks. Stack-free (safe for --fast), unlike the heavier `manifests`
# step below (which also runs kubeconform/kube-linter on the same k8s overlay).
step_parity() {
  need_venv && bash "$REPO_ROOT/scripts/gate/parity.sh"
}

# T15.12.3 (15-OSS-migr, on top of 15-migr-guard-static's detector): every migration under
# backend/migrations/versions runs through the static destructive-op scan (already covered
# by `pytest`'s own test_migration_guard_existing.py, but never as a NAMED step with its own
# PASS/FAIL line until now) plus the code-owner-approval/CODEOWNERS check. Stack-free, safe
# for --fast and CI's cheap-checks job.
step_migration-guard() { need_venv && "$PY" "$REPO_ROOT/scripts/ci/migration_guard.py"; }

# T16.1.7: kustomize build both overlays + kubeconform + kube-linter (deploy/k8s/.kube-linter.yaml
# -- the project-wide exceptions, see that file's own header) + the T16.1.2 "aks has no dev-only
# flag" assertion. No cluster needed (fast tier + CI's cheap-checks job). Delegates to
# scripts/k8s/smoke-16-1.sh so the same check runs identically from a developer's shell.
#
# gate_replicas_preflight (gaps-ops, THREAT_MODEL.md:332-338): the in-memory rate limiters
# (ratelimit.py) are correct only for exactly ONE live replica -- a multi-IP flood could bypass
# them entirely the moment a second replica runs, each with its own independent buckets. The
# shared store that would make this safe (16-D/DEBT-097, Valkey-backed) has not landed, and
# nothing in the repo proves it exists yet. Rather than trust every future manifest edit to
# remember that, the gate itself refuses any rendered Deployment/ScaledObject whose
# `replicas`/`maxReplicaCount` is > 1 -- fails loudly, names the overlay and the exact line, and
# points at 16-D. Pulled out as its own re-entrant `--check-replicas-preflight <file>` entry
# point (same pattern as --resolve-seed-files) so it is unit-testable on a plain YAML fixture,
# with no kustomize/kubeconform/kube-linter toolchain required.
gate_check_replicas_preflight() {
  local file="$1" overlay="${2:-overlay}" bad_lines
  bad_lines="$(grep -nE '^[[:space:]]*(replicas|maxReplicaCount):[[:space:]]*[2-9][0-9]*[[:space:]]*$' "$file" || true)"
  if [ -n "$bad_lines" ]; then
    echo "FAIL: $overlay sets replicas/maxReplicaCount > 1, but the shared rate-limiter store (16-D, DEBT-097) is not proven yet -- in-memory limiters (ratelimit.py) are correct for exactly one live replica (THREAT_MODEL.md). Land 16-D (Valkey-backed shared store) before raising this."
    echo "$bad_lines"
    return 1
  fi
  return 0
}

# DA-gaps-ops-1: renders one overlay for the replicas pre-flight below. smoke-16-1.sh (called
# first in step_manifests) already rendered this same overlay once; a failure HERE, on an
# identical second build, is unexpected but must never be a silent skip -- fail loudly and name
# the overlay instead of letting the loop fall through with `rc` untouched. Pulled out as its
# own re-entrant `--render-overlay-or-fail <dir> <out-file> [overlay-name]` entry point (same
# pattern as --check-replicas-preflight) so the failure path is unit-testable with a stub
# `kustomize` on PATH, no real overlays tree required.
gate_render_overlay_or_fail() {
  local dir="$1" out="$2" overlay="${3:-overlay}"
  if kustomize build --load-restrictor LoadRestrictionsNone "$dir" > "$out" 2>/dev/null; then
    return 0
  fi
  echo "  FAIL: could not render $overlay for the replicas pre-flight (second kustomize build)"
  return 1
}

step_manifests() {
  command -v kustomize >/dev/null \
    || { missing_tool "kustomize (scripts/k8s/install-tools.sh kustomize)"; return; }
  command -v kubeconform >/dev/null \
    || { missing_tool "kubeconform (scripts/k8s/install-tools.sh kubeconform)"; return; }
  command -v kube-linter >/dev/null \
    || { missing_tool "kube-linter (scripts/k8s/install-tools.sh kube-linter)"; return; }
  bash "$REPO_ROOT/scripts/k8s/smoke-16-1.sh" || return 1
  local overlay rendered rc=0
  for overlay in local aks; do
    rendered="$(mktemp)"
    if gate_render_overlay_or_fail "$REPO_ROOT/deploy/k8s/overlays/$overlay" "$rendered" "$overlay"; then
      gate_check_replicas_preflight "$rendered" "$overlay" || rc=1
    else
      rc=1
    fi
    rm -f "$rendered"
  done
  return $rc
}

# --- --k8s mode steps (T16.1.8) ----------------------------------------------------------
# All of them assume an ALREADY-RUNNING k3d cluster (scripts/k8s/cluster-up.sh) and never
# manage its lifecycle themselves.
K8S_NS=secrag

k8s_cluster_reachable() { kubectl get namespace >/dev/null 2>&1; }

# k8s-chaos (T16.2.4 generalises the single T16.1.8 check into the full drill set the task list
# 16.2 names). Deploys the local overlay in the project's own enforced order
# (scripts/k8s/deploy-local.sh, DA-16-B-1) with short stage timeouts -- APPLY_FOUNDATION
# (Valkey, PDBs, same category as every other in-cluster service/policy) happens before CNPG/
# roles/migrate, so it is already applied by the time deploy-local.sh fail-closes on the still-
# placeholder jobs/backend/frontend images (expected, X1 convention; any OTHER exit code
# before APPLY_FOUNDATION -- no cluster, controllers not ready -- is a real failure). Real
# drills that need no app image: Valkey pod-kill recovery, crash-loop back-off, CNPG failover
# (marker row survives a primary deletion + promotion). Drills that need a real backend/
# frontend image are an explicit, named SKIP (see the end of this function) -- never a fake
# PASS; this block manually verified them once with hand-built local images instead (recorded
# in the 16-C2 block review, never scripted here).
#
# k8s-tooling-fix (2026-12-17): the admin-identity `secrag-backups` bucket-ensure step (16a-s3-
# auth fix round 2's `k8s_ensure_backup_bucket()`) moved from here into
# `scripts/k8s/deploy-local.sh` itself (`stage_backup_bucket`, between APPLY_FOUNDATION and
# APPLY_CNPG) so every real bring-up recreates it, not only a `gate.sh --k8s` run -- see that
# script and docs/adr/adr_phase16_kubernetes.md's "Fix round 2"/"Fix round 3" sections. That is
# why `deploy_rc`'s own exit code (below) now also covers `EXIT_BACKUP_BUCKET_FAILED`.
step_k8s-chaos() {
  command -v kubectl >/dev/null || { missing_tool "kubectl (scripts/k8s/install-tools.sh kubectl)"; return; }
  k8s_cluster_reachable || { echo "  FAIL: no k3d cluster reachable -- run scripts/k8s/cluster-up.sh first"; return 1; }

  echo "  applying the local overlay (deploy-local.sh, short stage timeouts)"
  local deploy_rc=0
  CONTROLLER_TIMEOUT=60s CNPG_TIMEOUT=20s ROLES_TIMEOUT=20s MIGRATE_TIMEOUT=20s ROLLOUT_TIMEOUT=20s \
    "$REPO_ROOT/scripts/k8s/deploy-local.sh" || deploy_rc=$?
  case "$deploy_rc" in
    0 | 4 | 5 | 6 | 7)
      echo "  deploy-local.sh exit $deploy_rc (APPLY_FOUNDATION reached -- see that script's own exit codes)" ;;
    8)
      echo "  FAIL: deploy-local.sh exited 8 -- could not ensure the secrag-backups bucket (admin identity) before CNPG's Cluster was applied (see output above)"
      return 1 ;;
    *)
      echo "  FAIL: deploy-local.sh exited $deploy_rc before APPLY_FOUNDATION (no cluster / controllers not ready)"
      return 1 ;;
  esac

  echo "  waiting for the Valkey Deployment to be Available"
  kubectl -n "$K8S_NS" wait --for=condition=Available deployment/valkey --timeout=60s \
    || { echo "  FAIL: valkey Deployment never became Available"; return 1; }

  local old_uid new_uid elapsed=0
  old_uid="$(kubectl -n "$K8S_NS" get pod -l app.kubernetes.io/name=valkey -o jsonpath='{.items[0].metadata.uid}')"
  [ -n "$old_uid" ] || { echo "  FAIL: no valkey pod found before the kill"; return 1; }
  echo "  killing the valkey pod (uid $old_uid)"
  kubectl -n "$K8S_NS" delete pod -l app.kubernetes.io/name=valkey --wait=false >/dev/null

  while [ "$elapsed" -lt 90 ]; do
    new_uid="$(kubectl -n "$K8S_NS" get pod -l app.kubernetes.io/name=valkey -o jsonpath='{.items[0].metadata.uid}' 2>/dev/null || true)"
    if [ -n "$new_uid" ] && [ "$new_uid" != "$old_uid" ] \
      && [ "$(kubectl -n "$K8S_NS" get pod -l app.kubernetes.io/name=valkey -o jsonpath='{.items[0].status.phase}' 2>/dev/null)" = Running ]; then
      break
    fi
    sleep 3
    elapsed=$((elapsed + 3))
  done
  [ -n "$new_uid" ] && [ "$new_uid" != "$old_uid" ] \
    || { echo "  FAIL: no new valkey pod reached Running within 90s"; return 1; }
  echo "  new valkey pod Running (uid $new_uid) after ${elapsed}s"

  kubectl -n "$K8S_NS" wait --for=condition=Available deployment/valkey --timeout=60s \
    || { echo "  FAIL: valkey Deployment did not return to Available after the kill"; return 1; }
  local ep
  ep="$(kubectl -n "$K8S_NS" get endpoints valkey -o jsonpath='{.subsets[0].addresses[0].ip}' 2>/dev/null)"
  [ -n "$ep" ] || { echo "  FAIL: valkey Service has no ready endpoint after recovery"; return 1; }
  echo "  valkey Service endpoint ready again ($ep) -- pod-kill recovery proven"

  k8s_chaos_crash_loop_backoff || return 1
  k8s_chaos_cnpg_failover || return 1

  # T16.2.4: these three need a REAL running backend (no scripted image build+push pipeline
  # exists yet, same boundary as k8s-restart-check/k8s-eval below) -- backend/frontend pod-kill
  # continuity additionally needs >=2 LIVE backend replicas at this block's own MEASURED
  # `requests.memory: 2Gi`, which this block confirmed live does NOT fit in the local k3d
  # cluster's 8GB total memory budget (`0/3 nodes are available: Insufficient memory` scaling
  # backend to replicas=2) -- a structural local-resource ceiling, not just a missing script.
  # Manually verified once with hand-built local images pushed to the k3d registry (never
  # scripted, per this block's instructions) instead: pod-kill recovery, the rolling-update
  # manifest fields and the node-drain/PDB interaction all behaved correctly -- see
  # the 16-C2 block review and the ADR for that evidence. Never a fake PASS here.
  echo "  SKIP (needs 16-D/16-F): backend/frontend pod-kill traffic-continuity -- no scripted image build+push pipeline, and >=2 live backend replicas do not fit the local 8GB k3d memory budget at this block's measured sizing (confirmed live)"
  echo "  SKIP (needs 16-D/16-F): rolling update under k6 with zero failed requests -- same boundary (no scripted image pipeline)"
  echo "  SKIP (needs 16-D/16-E/jobs-image): backup -> restore + replay_deletions -- needs the jobs image and Phase 15's GDPR erasure/replay_deletions integration against a restored cluster, beyond this block's time budget"
}

# T16.2.4: deploys a pod that always exits 1 (reusing the CNPG image already pulled onto every
# node by the CNPG_HEALTHY check above -- no new image to pull) and waits for it to actually
# reach CrashLoopBackOff with a growing restart count, never just "not Running".
k8s_chaos_crash_loop_backoff() {
  echo "  crash-loop-backoff drill: a pod that always exits 1"
  local cnpg_image
  cnpg_image="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.spec.imageName}' 2>/dev/null)"
  [ -n "$cnpg_image" ] || { echo "  FAIL: could not read the CNPG image to reuse for the crash-loop drill"; return 1; }
  kubectl -n "$K8S_NS" delete pod chaos-crash-loop --ignore-not-found --wait=true >/dev/null 2>&1
  kubectl -n "$K8S_NS" run chaos-crash-loop --image="$cnpg_image" --restart=Always \
    --command -- sh -c "exit 1" >/dev/null

  # Polled every 2s (not 5s): the "CrashLoopBackOff" waiting reason is only present DURING the
  # backoff wait between two restart attempts, which a slower poll can straddle and miss even
  # with a correctly climbing restartCount (observed live: restarts=4 already, reason read
  # empty at every 5s sample) -- restartCount climbing is the real, reliable signal; the reason
  # string is corroborating evidence, checked with a tighter poll so it is actually caught.
  local elapsed=0 status="" restarts=0
  while [ "$elapsed" -lt 90 ]; do
    status="$(kubectl -n "$K8S_NS" get pod chaos-crash-loop -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)"
    restarts="$(kubectl -n "$K8S_NS" get pod chaos-crash-loop -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null || echo 0)"
    { [ "$status" = CrashLoopBackOff ] || [ "${restarts:-0}" -ge 3 ]; } && [ "${restarts:-0}" -ge 2 ] && break
    sleep 2
    elapsed=$((elapsed + 2))
  done
  kubectl -n "$K8S_NS" delete pod chaos-crash-loop --ignore-not-found --wait=false >/dev/null 2>&1
  if [ "${restarts:-0}" -ge 2 ]; then
    echo "  crash-loop-backoff drill PASS (last observed waiting-reason=$status, restarts=$restarts, ${elapsed}s)"
  else
    echo "  FAIL: crash-loop-backoff drill never reached >=2 restarts within 90s (status=$status restarts=$restarts)"
    return 1
  fi
}

# F112 (2026-12-17, k8s-tooling-fix): back-to-back --k8s runs (or a --k8s run right after this
# very drill already ran once) can start this drill while CNPG is still rebuilding from the
# PREVIOUS run's own failover -- reproduced live: deploy-local's own CNPG_HEALTHY check already
# timed out (FAIL-CLOSED, tolerated by step_k8s-chaos's own exit-code handling), and the drill
# then deleted a primary that was not actually stable, so "no new primary was promoted within
# 240s" fired -- a true but MISLEADING message, since the real problem was that there was no
# healthy cluster to drill in the first place. Bounded (<=5 min, same order of magnitude as the
# drill's own 240s promotion wait): waits for CNPG to report BOTH `phase == "Cluster in healthy
# state"` AND `readyInstances == instances` (>0) before ever touching the primary; refuses with
# a clear, specific message instead of proceeding into a misleading drill failure.
k8s_wait_cnpg_healthy_before_drill() {
  # Overridable only for the test re-entrant entry point below (--k8s-wait-cnpg-healthy) --
  # a real run always uses the 300s/5s default.
  local timeout_s="${K8S_CHAOS_HEALTHY_WAIT_TIMEOUT:-300}" step="${K8S_CHAOS_HEALTHY_WAIT_POLL:-5}"
  local waited=0 phase="" ready=0 total=0
  while true; do
    phase="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    ready="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.status.readyInstances}' 2>/dev/null || true)"
    total="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.status.instances}' 2>/dev/null || true)"
    if [ "$phase" = "Cluster in healthy state" ] && [ -n "$ready" ] && [ "$ready" = "$total" ] && [ "$ready" -gt 0 ] 2>/dev/null; then
      echo "  CNPG cluster healthy before the drill (phase='$phase', readyInstances=$ready/$total, waited ${waited}s)"
      return 0
    fi
    [ "$waited" -ge "$timeout_s" ] && break
    sleep "$step"
    waited=$((waited + step))
  done
  echo "  FAIL: CNPG cluster secrag-pg was not healthy before the failover drill after ${waited}s (phase='$phase' readyInstances=${ready:-?}/${total:-?}) -- refusing to delete the primary; this is a still-rebuilding/unhealthy cluster (e.g. from a previous run), not a drill failure"
  return 1
}

# T16.2.4: writes a marker row through the CURRENT primary (local trust-authenticated `psql`
# inside the pod, CNPG's own convention -- never the app's own credentials), deletes that
# primary pod, waits for CNPG to promote the replica and for the cluster to report healthy
# again, then reads the marker row back through the NEW primary -- proving both the failover
# itself and that no data was lost.
k8s_chaos_cnpg_failover() {
  echo "  CNPG failover drill: marker row -> delete the primary -> expect promotion, no data lost"
  k8s_wait_cnpg_healthy_before_drill || return 1
  local old_primary marker
  old_primary="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.status.currentPrimary}' 2>/dev/null)"
  [ -n "$old_primary" ] || { echo "  FAIL: could not read CNPG's current primary"; return 1; }
  marker="k8s-chaos-$(date +%s)"
  kubectl -n "$K8S_NS" exec "$old_primary" -c postgres -- psql -U postgres -d rag -c \
    "DROP TABLE IF EXISTS _chaos_marker; CREATE TABLE _chaos_marker(id serial primary key, note text); INSERT INTO _chaos_marker(note) VALUES ('$marker');" >/dev/null \
    || { echo "  FAIL: could not write the CNPG failover marker row"; return 1; }

  echo "  deleting the primary ($old_primary)"
  kubectl -n "$K8S_NS" delete pod "$old_primary" --wait=false >/dev/null

  local elapsed=0 new_primary=""
  while [ "$elapsed" -lt 240 ]; do
    new_primary="$(kubectl -n "$K8S_NS" get cluster secrag-pg -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
    [ -n "$new_primary" ] && [ "$new_primary" != "$old_primary" ] && break
    sleep 5
    elapsed=$((elapsed + 5))
  done
  [ -n "$new_primary" ] && [ "$new_primary" != "$old_primary" ] \
    || { echo "  FAIL: no new primary was promoted within 240s"; return 1; }
  echo "  new primary: $new_primary (after ${elapsed}s)"

  kubectl -n "$K8S_NS" wait --for=jsonpath='{.status.phase}'="Cluster in healthy state" cluster/secrag-pg --timeout=120s >/dev/null \
    || { echo "  FAIL: CNPG cluster never returned to \"Cluster in healthy state\" after the failover"; return 1; }

  local got
  got="$(kubectl -n "$K8S_NS" exec "$new_primary" -c postgres -- psql -U postgres -d rag -t -A -c \
    "SELECT note FROM _chaos_marker WHERE note = '$marker';" 2>/dev/null)"
  kubectl -n "$K8S_NS" exec "$new_primary" -c postgres -- psql -U postgres -d rag -c "DROP TABLE IF EXISTS _chaos_marker;" >/dev/null 2>&1
  [ "$got" = "$marker" ] \
    || { echo "  FAIL: marker row '$marker' not found on the new primary after failover -- data loss"; return 1; }
  echo "  CNPG failover PASS: $old_primary -> $new_primary, marker row survived, no data lost"
}

# T16.3's KEDA ScaledObjects (TF37) do not exist until block 16-D.
step_k8s-autoscale() { deferred_to "16-D" "KEDA ScaledObjects not installed yet (TF37, T16.3.1)"; }

# T16.4's Kyverno ClusterPolicies (P16-D1) do not exist until block 16-E.
step_k8s-policies() { deferred_to "16-E" "Kyverno ClusterPolicies not installed yet (P16-D1, T16.4.4)"; }

# No scripted backend/frontend/jobs image build+push step exists yet (self-reported boundary,
# 16-B-fix) -- the images stay :placeholder (ErrImagePull), so there is no real backend to
# exercise restart_check's register/verify/login/message flow against in-cluster.
step_k8s-restart-check() { deferred_to "16-D/16-F" "no scripted backend/frontend/jobs image build+push step exists yet (16-B-fix self-reported boundary) -- restart_check needs a real running backend"; }

# Same boundary as k8s-restart-check, plus eval also needs Ollama reachable from the cluster.
step_k8s-eval() { deferred_to "16-D/16-F" "no scripted backend image build+push step exists yet -- eval needs a real running backend + Ollama reachable from the cluster"; }

# T16.7.5 (16a-backup): proves the Object Lock mechanism against the REAL in-cluster SeaweedFS
# (not a throwaway container, unlike the `backup-drill` step's own objlock check) -- port-forward
# to the live seaweedfs Service, run scripts/backup/local/s3_objlock.py directly with the
# cluster's own seaweedfs-credentials Secret (read into env, never echoed), against a disposable
# TEST bucket (never `secrag-backups`, the real Barman Cloud target -- this step must never
# interfere with another block's use of that bucket on the shared cluster). Does NOT apply
# ../../deploy/k8s/base/backup/*.yaml as real Job/CronJob objects: same self-reported boundary
# as k8s-restart-check/k8s-eval above (the `jobs` image is still :placeholder) -- that part is
# deferred_to 16a-k8s-prep, same as those two steps; this step instead proves the SCRIPT and the
# CLUSTER's SeaweedFS work together correctly, which is the part that does not need a real image.
# Runs in a SUBSHELL on purpose, same reason as backup_drill_objlock's own comment: a
# function-level `trap … RETURN` is shell-wide, not scoped to the function, and would kill the
# port-forward then fire AGAIN (reading $pf_pid out of scope) on some later, unrelated
# function's return. A subshell's `trap … EXIT` cannot leak into the caller.
step_k8s-backup-objlock() {
  command -v kubectl >/dev/null || { missing_tool "kubectl (scripts/k8s/install-tools.sh kubectl)"; return; }
  k8s_cluster_reachable || { echo "  FAIL: no k3d cluster reachable -- run scripts/k8s/cluster-up.sh first"; return 1; }
  kubectl -n "$K8S_NS" wait --for=condition=Available deployment/seaweedfs --timeout=60s \
    || { echo "  FAIL: seaweedfs Deployment never became Available"; return 1; }

  local access_key secret_key admin_access_key admin_secret_key
  access_key="$(kubectl -n "$K8S_NS" get secret seaweedfs-credentials -o jsonpath='{.data.ACCESS_KEY_ID}' | base64 -d)"
  secret_key="$(kubectl -n "$K8S_NS" get secret seaweedfs-credentials -o jsonpath='{.data.SECRET_ACCESS_KEY}' | base64 -d)"
  [ -n "$access_key" ] && [ -n "$secret_key" ] \
    || { echo "  FAIL: seaweedfs-credentials Secret has no ACCESS_KEY_ID/SECRET_ACCESS_KEY"; return 1; }
  # 16a-s3-auth fix round 2: CreateBucket needs the ADMIN identity (SeaweedFS refuses it to the
  # write identity -- confirmed live, 403 AccessDenied on CreateBucket), exactly like
  # objlock-init-job.yaml/init_bucket.sh already do for the real bucket. Using the write
  # identity here (fix round 1's gap) made this step 403 the instant auth was really enforced.
  admin_access_key="$(kubectl -n "$K8S_NS" get secret seaweedfs-admin-credentials -o jsonpath='{.data.ACCESS_KEY_ID}' | base64 -d)"
  admin_secret_key="$(kubectl -n "$K8S_NS" get secret seaweedfs-admin-credentials -o jsonpath='{.data.SECRET_ACCESS_KEY}' | base64 -d)"
  [ -n "$admin_access_key" ] && [ -n "$admin_secret_key" ] \
    || { echo "  FAIL: seaweedfs-admin-credentials Secret has no ACCESS_KEY_ID/SECRET_ACCESS_KEY -- run scripts/k8s/seal-seaweedfs-identities.sh"; return 1; }

  (
    local port=18339 pf_pid rc=0 bucket="secrag-gate-k8s-objlock-test" elapsed=0
    kubectl -n "$K8S_NS" port-forward svc/seaweedfs "$port:8333" >/dev/null 2>&1 &
    pf_pid=$!
    # shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
    cleanup() { kill "$pf_pid" >/dev/null 2>&1 || true; wait "$pf_pid" 2>/dev/null || true; }
    trap cleanup EXIT
    while [ "$elapsed" -lt 15 ] && ! kill -0 "$pf_pid" 2>/dev/null; do sleep 1; elapsed=$((elapsed + 1)); done
    sleep 2   # port-forward needs a moment after the process starts before it accepts connections

    ACCESS_KEY_ID="$admin_access_key" SECRET_ACCESS_KEY="$admin_secret_key" \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" init-bucket \
      --endpoint "http://127.0.0.1:$port" --bucket "$bucket" --retention-days 1 \
      --write-identity-name backup-writer \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: init-bucket (admin identity) against the in-cluster seaweedfs (rc $rc)"; exit 1; }

    ACCESS_KEY_ID="$access_key" SECRET_ACCESS_KEY="$secret_key" \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" drill \
      --endpoint "http://127.0.0.1:$port" --bucket "$bucket" --expected-retention-days 1 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: drill against the in-cluster seaweedfs (rc $rc)"; exit 1; }

    # DA-16a-backup-2: same credential-scope attacks as backup_drill_objlock, now against the
    # REAL in-cluster seaweedfs-credentials Secret -- same disposable test bucket (never
    # secrag-backups). Proves SeaweedFS's cluster deployment enforces the same refusals as the
    # throwaway-container check, not just the pinned image in isolation.
    ACCESS_KEY_ID="$access_key" SECRET_ACCESS_KEY="$secret_key" \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-credential-scope \
      --endpoint "http://127.0.0.1:$port" --bucket "$bucket" --retention-days 1 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-credential-scope against the in-cluster seaweedfs (rc $rc)"; exit 1; }

    # 16a-s3-auth (DEC-147): the REAL in-cluster SeaweedFS must refuse an anonymous request, an
    # unknown access key and a known-key-wrong-secret request -- confirmed live 2026-12-16 via
    # kubectl port-forward that this already holds (deploy/k8s/base/services/seaweedfs.yaml's
    # sealed identities Secret was already correctly mounted); this is the regression guard so a
    # future change to that Secret/manifest cannot silently reopen it.
    ACCESS_KEY_ID="$access_key" SECRET_ACCESS_KEY="$secret_key" \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-auth-enforced \
      --endpoint "http://127.0.0.1:$port" --bucket "$bucket" \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-auth-enforced against the in-cluster seaweedfs (rc $rc)"; exit 1; }
    echo "  in-cluster SeaweedFS Object Lock parity proven (test bucket $bucket, never the real secrag-backups)"
  )
}

version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }

# Toolchain floor: Node >= 22.13 (22.x) and npm >= 11 (scripts/prereqs/install.sh node).
step_frontend() {
  [ -d frontend/node_modules ] || { missing_tool "frontend/node_modules (npm ci)"; return; }
  frontend_lock_fresh || return
  local node_v npm_v
  node_v="$(node --version 2>/dev/null | tr -d v)"
  npm_v="$(npm --version 2>/dev/null)"
  if [ "${node_v%%.*}" != 22 ] || ! version_ge "$node_v" 22.13.0 || ! version_ge "${npm_v:-0}" 11.0.0; then
    echo "  FAIL: node ${node_v:-missing} / npm ${npm_v:-missing}; need node 22.x >= 22.13 and npm >= 11"
    return 1
  fi
  echo "  toolchain: node $node_v, npm $npm_v"
  (cd frontend && npm run lint && npm run typecheck && npm test) || return 1
  # DA-15-H-containers-2: a NEXT_PUBLIC_* value is inlined as a bare literal by the build, so
  # a secret-shaped one is refused BEFORE `next build` (exit 3 = missing tool under --fast:
  # still build, the post-build scan below reports the same SKIP).
  local env_rc=0
  bash "$REPO_ROOT/scripts/gate/bundle_secret_scan.sh" --env frontend || env_rc=$?
  [ "$env_rc" = 0 ] || [ "$env_rc" = 3 ] || return "$env_rc"
  (cd frontend && npm run build) || return 1
  # T15.11.3 (15-H-containers): step_gitleaks only ever sees TRACKED/staged files -- the
  # BUILT bundle below is git-ignored and never reaches that scan. A secret baked into it at
  # build time (most importantly a NEXT_PUBLIC_ value inlined into the client bundle,
  # frontend/.next/static, and shipped to every browser) would otherwise never fail the gate.
  bash "$REPO_ROOT/scripts/gate/bundle_secret_scan.sh" frontend/.next
}

step_dependency-audit() {
  need_venv || return 1
  "$VENV/bin/python" -c 'import pip_audit' 2>/dev/null \
    || { missing_tool "pip-audit (pip install -r backend/requirements-dev.txt)"; return; }
  [ -d frontend/node_modules ] || { missing_tool "frontend/node_modules (npm ci)"; return; }
  frontend_lock_fresh || return
  "$PY" -m rag_app.devtools.dependency_audit --root "$REPO_ROOT"
}

# The AGPL/copyleft trip-wire regenerate+compare needs a real caller, not just its own
# fixture tests -- otherwise docs/THIRD_PARTY_LICENSES.md only documents the state at
# whatever moment someone last ran the generator by hand and silently drifts from there.
# `--check` regenerates in memory (no write) and fails on drift against the committed file,
# or on a newly flagged copyleft/proprietary/unknown package not yet named in README.md's
# "Licences and attribution" section. Cheap (reads two lock files + README; no network, no
# Docker), so it runs with the gate's own synced venv in the fast tier.
step_third-party-licences() {
  need_venv && "$PY" -m rag_app.devtools.third_party_licenses --root "$REPO_ROOT" --check
}

# compose.prod.yml's restart policy, checked by pure YAML parsing (no
# Docker daemon needed) -- every long-running service must recover from a crash/OOM/host
# reboot (restart: unless-stopped), every one-shot job must not (db-roles/migrate stay "no").
# Cheap and Docker-less, so it runs in the fast tier and in CI's cheap-checks job; the live
# boot/drain/rollback proof is the separate `docker-prod` step below (marker `docker`,
# --full/--only only).
step_docker-prod-static() {
  need_venv && "$PY" -m pytest "$REPO_ROOT/scripts/docker/tests/test_restart_policy.py" -q
}

step_db-tests() {
  need_venv || return 1
  # "and not security": backend/tests/security/ is also marked `db` but runs as its OWN
  # step below (T12.1.0) -- never both, so nothing runs twice.
  (cd backend && SECRAG_REQUIRE_DB_TESTS=1 "$VENV/bin/pytest" -m "db and not security" -p no:cacheprovider -rs)
}

# T12.1.0: backend/tests/security/ — sessions, cookie auth (12a), later CSRF/route-walker
# (12.1/12.2), roles/MFA (12b). Needs the gate DB like db-tests; kept as its own step so a red
# security test is never buried among the much larger db-tests run.
step_security-suite() {
  need_venv || return 1
  (cd backend && SECRAG_REQUIRE_DB_TESTS=1 "$VENV/bin/pytest" -m security -p no:cacheprovider -rs)
}

# T13.3.6: every THREAT_MODEL-catalogue-keyed defence probe (rag_app.defence_lab) must match
# its expected outcome -- 100%, no partial credit. Same TEST_DATABASE_URL/DATABASE_URL the
# gate stack already exports for security-suite/db-tests above (rag_app.defence_lab's own
# module docstring has the full "fixed local target" reasoning); the erasure-at-scale probe
# (DEBT-005) is deliberately its OWN separate step (erasure-scale, below) -- it needs a
# throwaway Postgres SUPERUSER connection this step does not have.
step_defence-suite() {
  need_venv || return 1
  (cd "$REPO_ROOT" && "$PY" -m rag_app.devtools.defence_lab_cli run 2>&1 | sed 's/^/  /'; exit "${PIPESTATUS[0]}")
}

# Fresh database → roles.sql twice (catalog identical) → the roles log in with the gate
# passwords → upgrade head → pg_dump as secrag_backup (default privileges, W16) →
# downgrade -1 → upgrade head. Roles are cluster-wide: stack_up already created them.
ROLES_SNAPSHOT_SQL="
SELECT 'role', rolname, rolcanlogin::text, rolsuper::text, rolinherit::text, rolcreaterole::text,
       rolcreatedb::text, rolreplication::text, rolbypassrls::text, rolconnlimit::text
  FROM pg_roles WHERE rolname LIKE 'secrag\\_%' AND rolname <> current_user
UNION ALL SELECT 'db', datname, coalesce(datacl::text, ''), '', '', '', '', '', '', ''
  FROM pg_database WHERE datname = current_database()
UNION ALL SELECT 'schema', nspname, coalesce(nspacl::text, ''), '', '', '', '', '', '', ''
  FROM pg_namespace WHERE nspname = 'public'
UNION ALL SELECT 'default', defaclobjtype::text, coalesce(defaclacl::text, ''), '', '', '', '', '', '', ''
  FROM pg_default_acl
UNION ALL SELECT 'rel', relname, coalesce(relacl::text, ''), '', '', '', '', '', '', ''
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'S', 'v', 'm', 'p')
ORDER BY 1, 2, 3"

# rt_alembic <database> <alembic args…>: Alembic against one database of the gate server.
rt_alembic() {
  local db="$1"
  shift
  (cd backend && DATABASE_URL="postgresql+psycopg://$GATE_DB_USER:$GATE_DB_PASSWORD@127.0.0.1:$GATE_DB_PORT/$db" \
    "$VENV/bin/alembic" "$@" 2>&1 | sed 's/^/  /'; exit "${PIPESTATUS[0]}")
}

step_migrations-roundtrip() {
  need_venv || return 1
  if ! command -v psql >/dev/null || ! command -v pg_dump >/dev/null; then
    missing_tool "psql/pg_dump 16 (scripts/prereqs/install.sh pg)"
    return
  fi
  [ -f "$ROLES_ENV" ] || { echo "  FAIL: $ROLES_ENV missing (created by the gate stack)"; return 1; }
  set -a
  # shellcheck source=/dev/null
  . "$ROLES_ENV"
  set +a
  local db rc=0 before after role var
  db="secrag_rt_$(openssl rand -hex 4)"
  local base="postgresql://$GATE_DB_USER@127.0.0.1:$GATE_DB_PORT"
  export PGPASSWORD="$GATE_DB_PASSWORD"
  psql "$base/postgres" -X -q -v ON_ERROR_STOP=1 -c "CREATE DATABASE $db" || return 1
  # shellcheck disable=SC2064
  trap "PGPASSWORD='$GATE_DB_PASSWORD' psql '$base/postgres' -X -q -c 'DROP DATABASE IF EXISTS $db WITH (FORCE)' >/dev/null 2>&1" EXIT
  local url="$base/$db"
  echo "  fresh database $db"
  bash "$REPO_ROOT/scripts/db/apply_roles.sh" "$url" | sed 's/^/  /' || return 1
  rt_alembic "$db" upgrade head || { echo "  FAIL: alembic upgrade head on a fresh database"; return 1; }
  rt_alembic "$db" current
  # Before any second roles.sql run: only the default privileges can make the tables the
  # migrations just created readable (W16).
  if PGPASSWORD="$SECRAG_BACKUP_PASSWORD" pg_dump \
       "postgresql://secrag_backup@127.0.0.1:$GATE_DB_PORT/$db" -Fc >/dev/null; then
    echo "  pg_dump as secrag_backup: OK (tables created after roles.sql are readable)"
  else
    echo "  FAIL: pg_dump as secrag_backup (default privileges missing?)"
    rc=1
  fi
  # Second run on the migrated database: roles, grants, default privileges and every
  # table/sequence ACL must be identical.
  before="$(psql "$url" -X -tA -F'|' -c "$ROLES_SNAPSHOT_SQL")" || return 1
  bash "$REPO_ROOT/scripts/db/apply_roles.sh" "$url" >/dev/null || return 1
  after="$(psql "$url" -X -tA -F'|' -c "$ROLES_SNAPSHOT_SQL")" || return 1
  if [ "$before" = "$after" ]; then
    echo "  roles.sql twice: catalog unchanged ($(wc -l <<<"$after") entries: roles, grants, default privileges, ACLs)"
  else
    echo "  FAIL: running roles.sql again changed the catalog:"
    diff <(echo "$before") <(echo "$after") | sed 's/^/    /'
    rc=1
  fi
  for role in purger backup; do
    var="SECRAG_${role^^}_PASSWORD"
    if PGPASSWORD="${!var}" psql "postgresql://secrag_$role@127.0.0.1:$GATE_DB_PORT/$db" \
         -X -tA -c 'SELECT current_user' >/dev/null; then
      echo "  secrag_$role logs in with the gate password"
    else
      echo "  FAIL: secrag_$role cannot log in with the gate password"
      rc=1
    fi
  done
  { rt_alembic "$db" downgrade -1 && rt_alembic "$db" upgrade head; } \
    || { echo "  FAIL: downgrade -1 / upgrade head round trip"; return 1; }
  echo "  downgrade -1 → upgrade head: OK"
  return "$rc"
}

# T11.2.10: backup (file mode, as secrag_backup) → erase a test user → restore with the
# OFFLINE copy of a throwaway age key → the user stays erased; files > retention removed;
# controls (no tombstone export → the user comes back; wrong key; non-empty target).
# Throwaway secrag_drill_* databases on the gate server only (scripts/db/backup_drill.sh).
# install_drill_azure_extension: a stand-in for Azure's `azure` extension in the gate DB
# container (thrown away with it): only a session with secrag.drill_azure_source=on (the
# drill's source database) can create it; anywhere else CREATE EXTENSION fails like
# "extension azure is not available" on a non-Azure server — so a dump of the source
# carries the same TOC entries as a real Azure dump.
install_drill_azure_extension() {
  # shellcheck disable=SC2016  # $(pg_config …) expands inside the container
  local into='cat >"$(pg_config --sharedir)/extension/$1"'
  compose exec -T db sh -c "$into" _ azure.control <<'EOF' || return 1
comment = 'secrag backup-drill stand-in for the Azure-only extension'
default_version = '1.0'
relocatable = false
schema = pg_catalog
superuser = true
EOF
  compose exec -T db sh -c "$into" _ azure--1.0.sql <<'EOF'
DO $$
BEGIN
  IF current_setting('secrag.drill_azure_source', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'extension "azure" is not available (backup-drill stand-in: only the drill source may create it)';
  END IF;
END
$$;
EOF
}

step_backup-drill() {
  need_venv || return 1
  local tool
  for tool in age age-keygen pg_dump pg_restore psql jq; do
    command -v "$tool" >/dev/null || { missing_tool "$tool (scripts/prereqs/install.sh)"; return; }
  done
  [ -f "$ROLES_ENV" ] || { echo "  FAIL: $ROLES_ENV missing (created by the gate stack)"; return 1; }
  set -a
  # shellcheck source=/dev/null
  . "$ROLES_ENV"
  set +a
  install_drill_azure_extension || { echo "  FAIL: cannot install the stand-in azure extension in the gate DB"; return 1; }
  DRILL_ADMIN_URL="postgresql://$GATE_DB_USER:$GATE_DB_PASSWORD@127.0.0.1:$GATE_DB_PORT/postgres" \
    SECRAG_PYTHON="$PY" bash "$REPO_ROOT/scripts/db/backup_drill.sh" 2>&1 | sed 's/^/  /'
  [ "${PIPESTATUS[0]}" = 0 ] || return 1

  echo "  object lock (WORM) proof (T16.7.5, 16a-backup): a throwaway SeaweedFS container, never the compose stack"
  backup_drill_objlock
}

# T16.7.5 (16a-backup): the "undeletable" half of the backup-drill step, kept separate from the
# DB-restore half above on purpose -- a throwaway SeaweedFS container (pinned digest, same one
# deploy/k8s/base/services/seaweedfs.yaml runs), never the gate's own compose stack (RAM: brought
# up only for this check, torn down at the end of the function via a RETURN trap). Proves the
# SAME claim the ADR records (docs/BACKUP_RESTORE.md "Verification evidence"): a bucket created
# with Object Lock + a default retention refuses a real delete of a locked object and survives a
# real overwrite with the original bytes intact -- scripts/backup/local/s3_objlock.py drill.
# Runs in a SUBSHELL on purpose: `trap … RETURN` is a shell-wide setting, not scoped to the
# function that sets it -- it stays armed and fires again on the NEXT function return anywhere
# in the rest of the gate run, by then reading $name/$dir out of scope ("cleaned: unbound
# variable" under `set -u`, reproduced in the wild: every real check below had already printed
# PASS, then `step_backup-drill`'s own unrelated return re-triggered the trap and failed the
# whole step). A subshell's `trap … EXIT` is scoped to that subshell's own process and cannot
# leak into the caller's later returns.
backup_drill_objlock() {
  command -v docker >/dev/null || { missing_tool "docker"; return; }

  # DA-16a-backup-2-r2: pure-stdlib unit tests (no network, no Docker) proving
  # _verify_credential_scope's default-retention heal runs on every exit path (an early
  # `fail()`, an unexpected S3Error, or a clean pass) and never masks an earlier failure reason
  # with the heal's own outcome -- see test_s3_objlock.py's own docstring.
  local unit_rc
  "$PY" "$REPO_ROOT/scripts/backup/local/test_s3_objlock.py" -v 2>&1 | sed 's/^/  /'
  unit_rc="${PIPESTATUS[0]}"
  [ "$unit_rc" = 0 ] || { echo "  FAIL: test_s3_objlock.py (rc $unit_rc)"; return 1; }

  (
    local port="${GATE_OBJLOCK_PORT:-18339}" name="secrag-gate-objlock" dir cfg rc=0
    dir="$(mktemp -d "${TMPDIR:-/tmp}/secrag-gate-objlock.XXXXXX")"
    cfg="$(mktemp "${TMPDIR:-/tmp}/secrag-gate-objlock-cfg.XXXXXX.json")"
    docker rm -f "$name" >/dev/null 2>&1 || true
    # shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
    cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$dir" "$cfg"; }
    trap cleanup EXIT

    # 16a-s3-auth (DEC-147 root-cause fix): this throwaway container used to start the S3
    # gateway with NO `-s3.config` at all, which SeaweedFS runs wide open -- it could never have
    # exercised the auth this step now checks (verify-auth-enforced below). Same test identity
    # ("gate"/"gate") this step already used as the env vars passed to the client scripts.
    #
    # 16a-s3-auth fix round 1 (DA-16a-s3-auth-3): TWO identities now, matching the real
    # deployment's split -- "gate" (Read/Write/List/Tagging, no Admin) is the WRITE identity
    # every push/drill-style call below already authenticates as; "gate-admin" (Admin) is a
    # SEPARATE identity used only by the init-bucket calls, never by drill/verify-credential-
    # scope/verify-auth-enforced. `chmod 600` on the generated file (DA-16a-s3-auth-4) -- this is
    # a bind mount (`-v "$cfg:...:ro"`, not written inside the container like
    # compose.backup.yml's own identities file), so it keeps the HOST user's uid/gid; it stays
    # readable by this image's `seaweed` user (uid 1000) as long as the host user running
    # gate.sh is also uid 1000 (true for this project's single-user WSL dev setup, confirmed
    # live). compose.backup.yml's own `chmod 600` needed an explicit `chown seaweed:seaweed`
    # instead, because that file is created INSIDE the container by root before `/entrypoint.sh`
    # drops privileges -- see that file's own comment for the live permission-denied repro.
    printf '%s' '{"identities":[{"name":"gate-admin","credentials":[{"accessKey":"gate-admin","secretKey":"gate-admin"}],"actions":["Admin"]},{"name":"gate","credentials":[{"accessKey":"gate","secretKey":"gate"}],"actions":["Read","Write","List","Tagging","GetBucketObjectLockConfiguration","GetObjectRetention"]}]}' > "$cfg"
    chmod 600 "$cfg"

    if ! docker run -d --rm --name "$name" -p "127.0.0.1:$port:8333" -v "$dir:/data" -v "$cfg:/etc/seaweedfs/s3_config.json:ro" \
      chrislusf/seaweedfs@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9 \
      server -dir=/data -s3 -s3.config=/etc/seaweedfs/s3_config.json -s3.port=8333 -volume.max=0 -master.volumeSizeLimitMB=256 >/dev/null; then
      echo "  FAIL: could not start the throwaway SeaweedFS container"
      exit 1
    fi
    elapsed=0
    while [ "$elapsed" -lt 20 ]; do
      docker logs "$name" 2>&1 | grep -q "Start Seaweed S3 API Server" && break
      sleep 1
      elapsed=$((elapsed + 1))
    done
    [ "$elapsed" -lt 20 ] || { echo "  FAIL: the throwaway SeaweedFS did not start within 20s"; exit 1; }

    ACCESS_KEY_ID=gate-admin SECRET_ACCESS_KEY=gate-admin \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" init-bucket \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-drill --retention-days 1 \
      --write-identity-name gate \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: init-bucket (rc $rc)"; exit 1; }

    ACCESS_KEY_ID=gate SECRET_ACCESS_KEY=gate \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" drill \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-drill \
      --expected-retention-days 1 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: drill (rc $rc)"; exit 1; }

    # DA-16a-backup-2: the checks above only prove a PLAIN delete is refused. This proves the
    # SAME credential cannot also delete an already-locked version via the config-mutating
    # paths S3 offers (lower/remove the bucket's default retention, suspend versioning, bulk
    # delete, delete the bucket) -- see docs/BACKUP_RESTORE.md "Verification evidence --
    # credential scope". A fresh bucket is used so the config-weakening calls this makes never
    # touch the bucket the plain drill above just proved.
    ACCESS_KEY_ID=gate-admin SECRET_ACCESS_KEY=gate-admin \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" init-bucket \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-credscope --retention-days 7 \
      --write-identity-name gate \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: init-bucket (credscope) (rc $rc)"; exit 1; }

    ACCESS_KEY_ID=gate SECRET_ACCESS_KEY=gate \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-credential-scope \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-credscope --retention-days 7 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-credential-scope (rc $rc)"; exit 1; }

    # 16a-s3-auth (DEC-147): this throwaway container now has a real identity file (see the
    # `-s3.config` fix above) -- prove it actually refuses an anonymous request, an unknown
    # access key and a known-key-wrong-secret request, and still accepts the real "gate"/"gate"
    # credential.
    ACCESS_KEY_ID=gate SECRET_ACCESS_KEY=gate \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-auth-enforced \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-credscope \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-auth-enforced (rc $rc)"; exit 1; }

    # 16a-s3-auth fix round 1 (DA-16a-s3-auth-3, orchestrator decision item 2): the WRITE
    # identity ("gate") must be refused PutBucketObjectLockConfiguration/PutBucketVersioning/
    # DeleteBucket/PutBucketPolicy/DeleteBucketPolicy; the ADMIN identity ("gate-admin"), never
    # named in the Deny policy, must NOT be, or init-bucket itself could never heal/re-apply its
    # own policy. Reuses the credscope bucket from the check above -- no new bucket (volume
    # budget: this throwaway container's single data node runs out of writable volumes after a
    # handful of buckets, confirmed live; 3 buckets total in this function is within budget).
    ACCESS_KEY_ID=gate SECRET_ACCESS_KEY=gate ADMIN_ACCESS_KEY_ID=gate-admin ADMIN_SECRET_ACCESS_KEY=gate-admin \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-bucket-config-denied \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-credscope \
      --write-identity-name gate --retention-days 7 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-bucket-config-denied (rc $rc)"; exit 1; }

    # 16a-s3-auth fix round 1 (DA-16a-s3-auth-2, orchestrator decision item 1): the bucket
    # policy no longer denies s3:DeleteObject at all -- Object Lock's OWN enforcement must
    # refuse the write identity's DeleteObject while a lock is in force, and allow it once the
    # lock has expired (the exact routine-pruning path CNPG/Barman's retention policy relies
    # on). A third, fresh bucket -- verify-expired-lock-deletable creates it itself (Object Lock
    # enabled, deliberately NO default retention rule, see its own docstring).
    ACCESS_KEY_ID=gate SECRET_ACCESS_KEY=gate ADMIN_ACCESS_KEY_ID=gate-admin ADMIN_SECRET_ACCESS_KEY=gate-admin \
      "$PY" "$REPO_ROOT/scripts/backup/local/s3_objlock.py" verify-expired-lock-deletable \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-gate-objlock-expiry --wait-seconds 3 \
      2>&1 | sed 's/^/  /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "  FAIL: verify-expired-lock-deletable (rc $rc)"; exit 1; }
  )
}

# T11.2b.7: a synthetic user with 100,000 messages erased under concurrent login + listing
# load (the real API in a child process, a throwaway secrag_scale_* database on the gate
# server): request < 200 ms, pool never exhausted, no lock error reaches other requests; the
# purger as secrag_purger is killed mid-way, an overlapping run is skipped, the next run
# leaves the tombstone done (rag_app.devtools.erasure_scale).
step_erasure-scale() {
  need_venv || return 1
  [ -f "$ROLES_ENV" ] || { echo "  FAIL: $ROLES_ENV missing (created by the gate stack)"; return 1; }
  command -v psql >/dev/null || { missing_tool "psql 16 (scripts/prereqs/install.sh pg)"; return; }
  set -a
  # shellcheck source=/dev/null
  . "$ROLES_ENV"
  set +a
  local extra=()
  # shellcheck disable=SC2206 # ERASURE_SCALE_EXTRA_ARGS is our own space-separated flag
  # list (same idiom as LATENCY_EXTRA_ARGS/EVAL_EXTRA_ARGS below) -- `--timing-trend`
  # sets it to fewer workers/users/messages so the short pre-main check stays
  # around ~5 min; a plain `--timing`/`--full` run leaves it unset and gets the real,
  # full-scale defaults unchanged.
  [ -n "${ERASURE_SCALE_EXTRA_ARGS:-}" ] && extra=($ERASURE_SCALE_EXTRA_ARGS)
  (cd "$REPO_ROOT/backend" \
    && SCALE_ADMIN_URL="postgresql://$GATE_DB_USER:$GATE_DB_PASSWORD@127.0.0.1:$GATE_DB_PORT/postgres" \
       env -u DATA_MASTER_KEY -u JWT_SECRET "$PY" -m rag_app.devtools.erasure_scale run "${extra[@]}" 2>&1 \
    | sed 's/^/  /'; exit "${PIPESTATUS[0]}")
}

# T11.2.8: data survives down/up (no -v) even across compose project names (fixed external
# volume, T11.2.1); the backend image never migrates (T11.2.5); a changed master key refuses
# to start (T11.2.4, DA-D-2); the dedicated account is erased at the end. Throwaway projects
# `secrag-gate-rc*` and a throwaway external volume, API on 127.0.0.1:18000 (no DB port) —
# never the development volume, and it can run with the development stack up.
step_restart-check() {
  docker info >/dev/null 2>&1 \
    || { echo "  FAIL: docker is not reachable from WSL — start Docker Desktop"; return 1; }
  env -u JWT_SECRET -u CSRF_SECRET -u CLIENT_IP_HMAC_KEYS -u DATA_MASTER_KEY -u ENV bash "$REPO_ROOT/scripts/restart_check.sh" \
    --project secrag-gate-rc --restart-project secrag-gate-rc2 --restart-master-key 2>&1 \
    | sed 's/^/  /'
  return "${PIPESTATUS[0]}"
}

# The live half of the compose.prod.yml proof -- blue/green drain+rollback
# against a deterministic fixture (test_blue_green.sh, never the real images) and a full
# boot of the REAL compose.prod.yml behind TLS with non-root containers (verify_prod_boot.sh,
# builds the backend/frontend images). Each script owns its own throwaway compose
# project/ports/secrets and tears itself down (EXIT trap) even on failure -- never the dev
# stack, never the gate's own secrag-gate-rc* project above. --full/--only only (marker
# `docker`, same idiom as restart-check), never --fast, never CI: the image build + full
# compose boot is kept local-only, same as restart-check today.
step_docker-prod() {
  docker info >/dev/null 2>&1 \
    || { echo "  FAIL: docker is not reachable from WSL — start Docker Desktop"; return 1; }
  bash "$REPO_ROOT/scripts/docker/tests/test_blue_green.sh" \
    && bash "$REPO_ROOT/scripts/docker/verify_prod_boot.sh"
}

# T15.17.2 (exam-v2-gate, DEC-090 D2): verifies eval/exam_env.toml's FIXED fields against the
# live Ollama -- a changed model digest, or a manifest edited away from its one sane setting,
# FAILS here before a single exam question is asked. "Absorbs" DEC-089 A's OLLAMA_NUM_PARALLEL
# hard fail in the sense that this is now the FIRST place a bad environment shows up in a
# --full run's step order (STEP_TABLE above lists it right before `eval`); step_eval/
# step_latency below keep their own require_ollama_num_parallel call too, as a
# belt-and-suspenders safety net for anyone who runs `--only eval`/`--only latency` alone,
# without `exam-env` -- never removed, so neither step's pre-existing tested behaviour changes.
step_exam-env() {
  require_ollama_num_parallel || return 1
  need_venv || return 1
  (cd backend && "$PY" -m rag_app.eval.exam_env --require-stack)
}

step_eval() {
  require_ollama_num_parallel || return 1
  need_venv || return 1
  local extra=()
  # shellcheck disable=SC2206 # our own space-separated flag list (one-off runs only, e.g.
  # EVAL_EXTRA_ARGS="--update-baseline" after T11.5.3 adopts a new reranker config)
  [ -n "${EVAL_EXTRA_ARGS:-}" ] && extra=($EVAL_EXTRA_ARGS)
  # The reranker must come from the local cache at its pinned revision (row 37d): offline.
  (cd backend && HF_HUB_OFFLINE=1 "$PY" -m rag_app.eval.gate --require-stack "${extra[@]}")
}

# T15.4.7 (block 15-D): LOCAL ONLY (qwen via Ollama) -- rag_app.eval.adversarial itself
# refuses with exit 1 if LLM_PROVIDER=azure_openai, never falling back silently. Only the
# FAST SUBSET runs here (gate --full); the full own adversarial set is a from-the-lab run
# (`python -m rag_app.eval.adversarial`, no --subset). No DB/seed needed (synthetic,
# per-case corpus) -- grouped under the `seed` stack category only because this step runs
# alongside `eval`/`latency` against the same already-up gate stack, for Ollama.
step_adversarial-eval() {
  need_venv || return 1
  (cd backend && "$PY" -m rag_app.eval.adversarial --subset --require-stack)
}

# T11.3.5/T11.4.4/T11.6b.1: records p50/p95 latency per stage over the golden set and compares
# it against the ADOPTED baseline (eval/latency_adopted_baseline.json, git-tracked, written
# only via --update-adopted-baseline) -- a real pass/fail step. Writes the git-ignored
# eval/latency_results.json every run (eval/latency_baseline.json, the FROZEN "before", is
# untouched unless --update-baseline is passed explicitly via LATENCY_EXTRA_ARGS). Same
# offline-reranker requirement as `eval`.
# OMP_NUM_THREADS/MKL_NUM_THREADS=2 (T11.6b.1): pins every invocation of this module to 2
# threads, matching Azure's 2-vCPU container and the number the absolute rerank floor (<=1.5s,
# DA-11bE-2) is judged on -- must be set in the environment before the interpreter starts
# (native libs read these at load time); rag_app.eval.latency.main() ALSO calls
# torch.set_num_threads(2) defensively. This makes the step's own numbers host-independent
# (dev box, CI runner, Azure all measure the SAME thing), not just the matrix screening.
# LATENCY_EXTRA_ARGS (opt-in, unset by default — a routine run is unaffected): extra flags for
# ad-hoc one-off measurements against the isolated gate stack (T11.4.4's --reranker-mode
# warm-single "before, warm" reference, --warm-vs-cold, --concurrency N, or T11.6b.1's
# --update-adopted-baseline), never used by a routine `--fast`/`--full`/CI run.
step_latency() {
  require_ollama_num_parallel || return 1
  need_venv || return 1
  local extra=()
  # shellcheck disable=SC2206 # our own space-separated flag list (ad-hoc one-off runs only)
  [ -n "${LATENCY_EXTRA_ARGS:-}" ] && extra=($LATENCY_EXTRA_ARGS)
  (cd backend && HF_HUB_OFFLINE=1 OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 \
    "$PY" -m rag_app.eval.latency --require-stack "${extra[@]}")
}

# T12.1.10/T12.2.5/T12.2.6: a NATIVE backend (uvicorn, against the gate DB/Ollama main()
# already exported) and the built frontend (`next start`, not the Docker `standalone` output
# -- these steps run the app directly, never the image) as plain background processes on
# throwaway loopback ports. Three gate steps share this ONE pair of helpers --
# `step_e2e`/`step_security-headers`/`step_zap-baseline` -- never running concurrently (each
# step is its own `bash "$SELF" --run-step <name>` subprocess, run_step/main's `for name in
# steps` loop is sequential), so the shared globals below never collide across them. ENV=dev
# (no SMTP, no cap on verification) so register → login needs no email step.
E2E_BACKEND_PORT="${E2E_BACKEND_PORT:-18100}"
E2E_FRONTEND_PORT="${E2E_FRONTEND_PORT:-18101}"
E2E_BACKEND_PID=""
E2E_FRONTEND_PID=""
E2E_CLIENT_IP_KEY=""   # set by e2e_start_backend; e2e_start_frontend must reuse the SAME value
# T13.2.10: one known admin test account + one known plain-user erasure TARGET, both seeded
# straight into the database (never a route -- role is never writable through any route,
# T12.3.3) by step_e2e only (not the other two steps, which have no use for them). Emails
# are plain fixture constants (not secrets, not real PII); the (shared) password lives in
# E2E_ENV below, same throwaway-secret pattern as every other E2E_* value there.
# DA-13-C-1: the erasure target is SEEDED, never registered through the UI -- one more
# `/auth/register` call would spend more of rag_app.risk.SignupTracker's one-hour, per-IP
# signup-velocity budget that auth/admin/mfa.spec.ts's own throwaway registrations already
# leave little headroom in (found for real: a 6th registration in one run tripped it).
E2E_ADMIN_EMAIL="e2e-admin@example.test"
# DEBT-051/DEC-041 (13-F1): admin-dashboard.spec.ts's SECOND test reuses the admin account
# but `enrolAndStepUpMfa` always (re-)enrols from scratch -- since `/account/mfa/enroll` on
# an already-ENABLED record now needs proof of the current factor (this block's whole
# point), a second from-scratch enrolment through the UI, which never supplies one, would
# 403. Giving that test its OWN seeded admin, never touched by the first test, is simpler
# than threading a TOTP secret across two otherwise-independent Playwright tests -- the
# full step-up-only (no re-enrol) UI path is 13-F2's own e2e addition.
E2E_ADMIN2_EMAIL="e2e-admin2@example.test"
E2E_ERASE_TARGET_EMAIL="e2e-erase-target@example.test"
# T13.7.5/DEBT-051: seeded directly (never `registerAndReachChat`, same DA-13-C-1 reasoning
# as ERASE_TARGET_EMAIL above) so the "a plain user never sees Admin panel" e2e check never
# adds to the real `/auth/register` signup-velocity budget (`rag_app.risk`, 5 signups/hour/IP
# -- this step's own backend process is the velocity tracker's single in-memory instance for
# every test below, so one extra registration here used to intermittently 403-block the
# UNRELATED Mailpit verify test's registration, found running this block for real).
E2E_PLAIN_USER_EMAIL="e2e-plain-user@example.test"
# T13.9.2 (DEBT-056): wakeup.spec.ts's own plain user, seeded directly for the SAME
# signup-velocity reason as E2E_PLAIN_USER_EMAIL above -- its 4 scenarios need a real,
# already-logged-in-capable chat account, not a fresh `/auth/register` each time, and never
# share E2E_PLAIN_USER_EMAIL itself so a parallel admin-dashboard.spec.ts run (which
# enrols/step-ups MFA on that exact account) can never interleave with wakeup.spec.ts's own
# chat/login traffic on the one account.
E2E_WAKEUP_EMAIL="e2e-wakeup@example.test"
# Dedicated, never-shared accounts for wakeup-slow.spec.ts/wakeup-pipeline.spec.ts -- these
# two files and wakeup.spec.ts above all drive a REAL login (now a real login+MFA claim)
# against their own account; `playwright.config.ts`'s multi-worker run schedules different
# spec FILES concurrently, so sharing ONE account across all three meant their login-MFA
# calls raced for the same account's single-use TOTP step and intermittently rejected each
# other as "code already used" (found running the e2e suite for real: wakeup-slow.spec.ts
# and wakeup-pipeline.spec.ts failing with that exact detail, never the same two specs
# twice, confirming a race rather than a deterministic bug). A dedicated account per file
# removes the shared single-use step entirely -- the per-account anti-replay check never
# sees two concurrent claimants once each file claims against nobody else's account.
E2E_WAKEUP_SLOW_EMAIL="e2e-wakeup-slow@example.test"
E2E_WAKEUP_PIPELINE_EMAIL="e2e-wakeup-pipeline@example.test"
# T14.4.1-fix (block 14-D2-fix): plan-panel.spec.ts's own plain user, seeded directly for the
# SAME signup-velocity reason as E2E_PLAIN_USER_EMAIL/E2E_WAKEUP_EMAIL above. 14-D2 itself
# wired this spec through `registerAndReachChat` (a real `/auth/register` call) -- the 5th
# real UI registration sharing this step's one backend process (admin.spec.ts, mfa.spec.ts,
# auth.spec.ts's two inline registrations already used 4), which tipped `rag_app.risk.
# SignupTracker`'s already-documented 5-signups/hour/IP budget (see E2E_PLAIN_USER_EMAIL's
# own comment -- "a 6th registration in one run tripped it") and deterministically 403-ed
# whichever registration happened to land 6th in THIS run's own worker scheduling: auth.spec
# .ts's unrelated Mailpit-verify test (`auth.spec.ts:92:5`, reproduced 4/4 times, root-caused
# running `gate.sh --only e2e` and reading `test-results/.../error-context.md`: "signup
# blocked by risk check"). Never shares E2E_WAKEUP_EMAIL itself so a parallel wakeup*.spec.ts
# run's own chat/login traffic can never interleave with this one account's.
E2E_PLAN_PANEL_EMAIL="e2e-plan-panel@example.test"
# T15.2.9/T15.2.10 (block 15-B-fix2): sessions.spec.ts's own plain user, seeded directly for
# the SAME signup-velocity reason as E2E_PLAIN_USER_EMAIL/E2E_WAKEUP_EMAIL/
# E2E_PLAN_PANEL_EMAIL above. 15-B's own first version called `registerAndReachChat` three
# times (once per test in that spec) -- caught by `lib/e2eSignupBudget.test.ts`
# (DA-14-D2-2) before the spec ever ran for real. Safe to reuse across sessions.spec.ts's
# own 3 tests (each gets its own Playwright browser context/session): that spec's idle-
# timeout path calls `logout()` (current session only), never `logoutEverywhere()` -- see
# sessions.spec.ts's own comment. Never shares another spec's dedicated account so its
# idle-timeout/Admin-button traffic can never interleave with theirs.
E2E_SESSIONS_EMAIL="e2e-sessions@example.test"
# T15.9.5/T15.9.6 (block 15-G3): access-modes.spec.ts's own admin -- separate from
# E2E_ADMIN_EMAIL/E2E_ADMIN2_EMAIL above for the SAME reason ADMIN2_EMAIL is separate from
# ADMIN_EMAIL (DEBT-051/DEC-041): this spec enrols MFA for real in its own first test and
# steps up (never re-enrols) in its later ones, never sharing an account another spec's own
# real MFA enrolment already touched.
E2E_ACCESS_MODES_ADMIN_EMAIL="e2e-access-modes-admin@example.test"
# T15.10.6 (DEC-076, block 15-dormant): dormant.spec.ts's own admin -- separate from
# E2E_ADMIN_EMAIL/E2E_ADMIN2_EMAIL/E2E_ACCESS_MODES_ADMIN_EMAIL above for the SAME
# DEBT-051/DEC-041 reason: this spec enrols MFA for real to reach the Triage section's
# "Dormant" badge, never sharing an account another spec's own real MFA enrolment touched.
E2E_DORMANT_ADMIN_EMAIL="e2e-dormant-admin@example.test"
# T15.14.2 (block 15-switches-fe): switches.spec.ts's own admin -- separate from
# E2E_ADMIN_EMAIL/E2E_ADMIN2_EMAIL/E2E_ACCESS_MODES_ADMIN_EMAIL/E2E_DORMANT_ADMIN_EMAIL above
# for the SAME DEBT-051/DEC-041 reason: this spec enrols MFA for real to reach the Switches
# section, never sharing an account another spec's own real MFA enrolment touched.
E2E_SWITCHES_ADMIN_EMAIL="e2e-switches-admin@example.test"
# T15.19.2 fix round 1 (block inactive-accounts): inactive-accounts.spec.ts's own admin --
# separate from every other E2E_*_ADMIN_EMAIL above for the SAME DEBT-051/DEC-041 reason:
# this spec enrols MFA for real to reach the new "Inactive accounts" tab, never sharing an
# account another spec's own real MFA enrolment touched. WARN/DEACTIVATED_EMAIL are plain,
# non-admin fixtures seeded with a backdated `last_login_at` (and, for the deactivated one,
# a real suspend switch) by `e2e_seed_inactive_accounts` below, never through
# `registerAndReachChat` -- same DA-13-C-1 signup-velocity-budget reasoning as every other
# directly-seeded fixture in this file.
E2E_INACTIVE_ADMIN_EMAIL="e2e-inactive-admin@example.test"
E2E_INACTIVE_WARN_EMAIL="e2e-inactive-warn@example.test"
E2E_INACTIVE_DEACTIVATED_EMAIL="e2e-inactive-deactivated@example.test"
# T15.15.2 (block 15-reqpanel-fe): requests-panel.spec.ts's own admin -- separate from every
# other E2E_*_ADMIN_EMAIL above for the SAME DEBT-051/DEC-041 reason: this spec enrols MFA
# for real to reach the new "Requests" tab, never sharing an account another spec's own real
# MFA enrolment touched. E2E_REQPANEL_USER_EMAIL is a plain, non-admin fixture this spec logs
# real (a few wrong, then one correct) login attempts against directly via `page.request.
# post("/auth/login")` to generate its own request_log rows -- never through
# `registerAndReachChat` (same DA-13-C-1 signup-velocity-budget reasoning as every other
# directly-seeded fixture in this file).
E2E_REQPANEL_ADMIN_EMAIL="e2e-reqpanel-admin@example.test"
E2E_REQPANEL_USER_EMAIL="e2e-reqpanel-user@example.test"
# T15.24.1 fix round 1: admin-dashboard.spec.ts's "Admin panel link never shown to a
# non-admin, even after a real step-up" test used to reuse E2E_PLAIN_USER_EMAIL for its own
# from-scratch enrolment -- that account is now seeded `--with-mfa` (bare-login-only
# dormant.spec.ts/stream-v2.spec.ts need it already enrolled), which would make a SECOND
# from-scratch enrolment on it impossible (an already-enabled record shows the re-enrol UI,
# never "Start enrolment"). A dedicated, never-pre-seeded account keeps that test's own real
# first-time enrolment proof intact.
E2E_NONADMIN_ENROLL_EMAIL="e2e-nonadmin-enroll@example.test"
# T15.24.1 fix round 1: sessions.spec.ts's "Admin button shown to a real admin" test used to
# reuse E2E_ADMIN_EMAIL for a bare login expecting /chat -- that account must stay
# un-enrolled (admin-dashboard.spec.ts enrols it for real, for ITS OWN test, with its own
# random secret) and workers>1 (playwright.config.ts) means the two spec FILES can run
# concurrently, so sharing one account between a "stays un-enrolled" spec and a
# "needs-already-enrolled" spec is not just ugly, it is a real race. A dedicated,
# `--with-mfa` account removes the race.
E2E_SESSIONS_ADMIN_EMAIL="e2e-sessions-admin@example.test"
# DEC-036 (DA-13-C-6): step_security-headers's own admin for its /admin walk -- separate from
# step_e2e's so the two steps' real MFA enrolments never collide in one gate DB lifetime.
E2E_SECHDR_ADMIN_EMAIL="e2e-sechdr-admin@example.test"
# Local secrets shared by every native backend these three steps start (git-ignored, 0600;
# same pattern as ROLES_ENV). MUST be identical across e2e/security-headers/zap-baseline
# within one gate DB lifetime: the master-key fingerprint (T11.2.4) is stored on the gate
# DB's FIRST ever backend start, and every later start against that SAME database refuses if
# its own DATA_MASTER_KEY does not match -- found running `--only
# e2e,security-headers,zap-baseline` for real (2026-10-17): three independently-random keys,
# one shared DB, two steps refused to start. Regenerated only when missing -- reused freely
# across separate gate.sh runs too (the gate DB itself is always recreated fresh, so an old
# key here is never a stale-data risk, only ever a throwaway local secret).
E2E_ENV="$GATE_STATE/e2e.env"
ensure_e2e_env() {
  # "Regenerated only when missing" used to mean "file exists -> skip", even when the file
  # predates a variable this function now also writes (a line added after the others). A
  # cached file from before that addition sourced cleanly but left the new variable unset,
  # and `set -u` later failed the whole step with "unbound variable" on first use. The
  # missing-key check below makes "missing" include "missing any key this function
  # writes", not just "file absent", so a stale cache self-heals on the next call instead
  # of silently staying one generation behind the script.
  if [ -f "$E2E_ENV" ]; then
    local _e2e_key _e2e_stale=0
    for _e2e_key in E2E_CSRF_SECRET E2E_LOCKOUT_SECRET E2E_CLIENT_IP_KEY E2E_MASTER_KEY \
      E2E_ADMIN_PASSWORD E2E_TOTP_SECRET; do
      grep -q "^${_e2e_key}=" "$E2E_ENV" || _e2e_stale=1
    done
    [ "$_e2e_stale" -eq 0 ] && return 0
  fi
  mkdir -p "$GATE_STATE" || return 1
  chmod 700 "$GATE_STATE" || return 1
  (
    umask 077
    {
      echo "# Local secrets shared by the e2e/security-headers/zap-baseline native backends."
      echo "# Git-ignored; regenerated only when missing (see the comment above in gate.sh)."
      echo "E2E_CSRF_SECRET=$(openssl rand -hex 24)"
      echo "E2E_LOCKOUT_SECRET=$(openssl rand -hex 24)"
      echo "E2E_CLIENT_IP_KEY=$(openssl rand -hex 16)"
      echo "E2E_MASTER_KEY=$("$PY" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
      echo "E2E_ADMIN_PASSWORD=$(openssl rand -hex 24)"
      # T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): every seeded e2e/security-headers
      # account now needs an enabled UserMfa row before login works at all. ONE shared,
      # test-only TOTP secret (pyotp's own RFC 4648 base32 generator, a backend dependency
      # -- never a hand-typed literal) for every seeded account in this gate run; never
      # valid in production (this file is git-ignored, 0600, scoped to one throwaway e2e
      # stack, regenerated fresh whenever missing -- same lifecycle as E2E_ADMIN_PASSWORD
      # above, which every seeded account already shares the same way).
      echo "E2E_TOTP_SECRET=$("$PY" -c 'import pyotp; print(pyotp.random_base32())')"
    } >"$E2E_ENV.tmp" && mv -f "$E2E_ENV.tmp" "$E2E_ENV"
  )
}
# e2e_kill_port <port>: belt-and-suspenders (found the hard way: `npx next start` does not
# reliably exec-replace itself, so killing only $E2E_FRONTEND_PID once left an orphaned
# `next-server` still listening) -- whatever actually ended up bound to the port dies too,
# not just the PID this step itself backgrounded.
e2e_kill_port() {
  local pid
  pid="$(ss -ltnp 2>/dev/null | awk -v p=":$1" '$4 ~ p"$" {print $NF}' | sed -n 's/.*pid=\([0-9]*\).*/\1/p')"
  [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
}
e2e_cleanup() {
  [ -n "$E2E_FRONTEND_PID" ] && kill "$E2E_FRONTEND_PID" 2>/dev/null
  [ -n "$E2E_BACKEND_PID" ] && kill "$E2E_BACKEND_PID" 2>/dev/null
  [ -n "$E2E_FRONTEND_PID" ] && wait "$E2E_FRONTEND_PID" 2>/dev/null
  [ -n "$E2E_BACKEND_PID" ] && wait "$E2E_BACKEND_PID" 2>/dev/null
  e2e_kill_port "$E2E_BACKEND_PORT"
  e2e_kill_port "$E2E_FRONTEND_PORT"
}
# e2e_wait_healthy <url> <pid> <seconds> <log file>: polls <url>; fails fast if <pid> exited.
e2e_wait_healthy() {
  local url="$1" pid="$2" tries="$3" log="$4" _
  for _ in $(seq 1 "$tries"); do
    curl -fsS -m 2 "$url" >/dev/null 2>&1 && return 0
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  echo "  FAIL: not healthy after ${tries}s ($url); last log lines:"
  tail -n 20 "$log" | sed 's/^/  /'
  return 1
}
# e2e_ensure_mailpit: brings up the gate's own Mailpit (compose.gate.yml) -- idempotent,
# shared by e2e/security-headers/zap-baseline (all reuse e2e_start_backend). Not healthchecked
# (same as the dev stack's Mailpit): `up -d` returning means the container is running, not
# necessarily ready to accept SMTP connections yet -- send_verification_email's own
# best-effort retry-free send already tolerates a transient refused connection (T12.1.11).
e2e_ensure_mailpit() {
  compose up -d mailpit 2>&1 | sed 's/^/  /'
}
# e2e_start_backend <log dir>: sets E2E_BACKEND_PID + E2E_CLIENT_IP_KEY.
e2e_start_backend() {
  local log_dir="$1"
  ensure_e2e_env || return 1
  set -a
  # shellcheck source=/dev/null
  . "$E2E_ENV"
  set +a
  e2e_ensure_mailpit || return 1
  # T15.14.2 fix round 3 (F95 idle-e2e investigation, 2026-12-14): a run whose own bash
  # process is killed ungracefully (SIGKILL, a tool timeout) never fires e2e_cleanup's EXIT
  # trap, so its uvicorn stays bound to this fixed port with the PREVIOUS run's own
  # GATE_DB_PASSWORD/DATABASE_URL baked into its environment. The NEXT run's own `uvicorn
  # ... &` below then fails to bind (port already in use) and exits immediately, but
  # e2e_wait_healthy only polled `/health` -- a pure liveness probe that NEVER touches the
  # DB (app.py's own docstring) -- so it saw the STALE process answer 200 and declared the
  # (nonexistent) new backend healthy. Every test then silently hit the stale process, whose
  # DB connection auths against a gate DB that no longer exists (torn down -v by THIS run's
  # own stack_up) -- every DB-touching request (login included) 500s, which is exactly the
  # broad "/chat" -> "/login" cascade the orchestrator reproduced once idle (27 failed) and
  # once clean (43/43 passed) on the identical SHA: the stale occupant, not this block's
  # code, was the difference. Kill whatever is already on this port BEFORE binding (belt),
  # and poll `/health/ready` below instead of `/health` (suspenders: `/health/ready` runs a
  # real `SELECT 1` against OUR OWN fresh DB, so a stale occupant answering 200 on a dead
  # connection can never again be mistaken for this run's own backend).
  e2e_kill_port "$E2E_BACKEND_PORT"
  echo "  native backend on 127.0.0.1:$E2E_BACKEND_PORT (log: $log_dir/backend.log)"
  # T12.4.4/T12.4.5: SMTP points at the gate's own Mailpit (not "" any more) and
  # PUBLIC_APP_URL points at the e2e frontend -- register's verification email actually
  # sends and its link actually points at a page this run serves, so the dedicated Mailpit
  # e2e test (auth.spec.ts) can fetch and follow it.
  # T15.3.7/15-C2: the native backend itself connects as secrag_app (least privilege), not
  # the gate DB owner $DATABASE_URL every OTHER native step (migrations, raw-SQL seeding)
  # uses.
  # T15.14.2 fix round 5: this ONE process fields every concurrent Playwright worker in
  # `step_e2e`/`step_security-headers`/`step_zap-baseline` (13 spec files today) -- unlike
  # Azure, which never puts this many real concurrent browsers against a single backend
  # process. SQLAlchemy's own QueuePool default (size 5 + overflow 10 = 15 connections) ran
  # out under real concurrent admin/login/MFA traffic
  # (`sqlalchemy.exc.TimeoutError: QueuePool limit of size 5 overflow 10 reached`), and every
  # later request needing a connection then queued behind a 30s pool_timeout and failed --
  # the broad "/chat -> /login" cascade across unrelated specs. DB_POOL_SIZE/DB_MAX_OVERFLOW
  # (`rag_app.config.JobSettings`, both unset/None everywhere else, incl. Azure --
  # `backend/tests/test_db.py` proves the production default is unchanged) give this one
  # process real headroom; Postgres' own default max_connections (100, not overridden by
  # compose.gate.yml) comfortably covers 20+25=45 from this single process.
  # DEC-170 (e2e-fake-llm): chat runs on the deterministic test-only fake provider
  # (rag_app.llm_fake; embeddings/retrieval stay real via OLLAMA_HOST) unless the caller sets
  # E2E_LLM_PROVIDER -- step_e2e's @real-llm pass restarts this backend with "ollama".
  (cd "$REPO_ROOT/backend" && exec env \
      DATABASE_URL="$APP_DATABASE_URL" ENV=dev CSRF_SECRET="$E2E_CSRF_SECRET" \
      LOCKOUT_HMAC_SECRET="$E2E_LOCKOUT_SECRET" \
      DATA_MASTER_KEY="$E2E_MASTER_KEY" CLIENT_IP_HMAC_KEYS="$E2E_CLIENT_IP_KEY" \
      FRONTEND_ORIGIN="http://localhost:$E2E_FRONTEND_PORT" OLLAMA_HOST="$OLLAMA_HOST" \
      LLM_PROVIDER="${E2E_LLM_PROVIDER:-fake}" \
      DAILY_ANSWER_CAP=1000 SMTP_HOST=127.0.0.1 SMTP_PORT="$GATE_MAILPIT_SMTP_PORT" \
      PUBLIC_APP_URL="http://localhost:$E2E_FRONTEND_PORT" \
      ADMIN_LIVE_MODE=sse \
      AUTH_ALLOW_OPEN_SIGNUP=true \
      DB_POOL_SIZE=20 DB_MAX_OVERFLOW=25 \
      "$VENV/bin/uvicorn" rag_app.api.app:create_app --factory \
        --host 127.0.0.1 --port "$E2E_BACKEND_PORT" \
  ) >"$log_dir/backend.log" 2>&1 &
  E2E_BACKEND_PID=$!
  e2e_wait_healthy "http://127.0.0.1:$E2E_BACKEND_PORT/health/ready" "$E2E_BACKEND_PID" 60 "$log_dir/backend.log"
}
# e2e_start_frontend <log dir>: needs E2E_CLIENT_IP_KEY already set by e2e_start_backend.
e2e_start_frontend() {
  local log_dir="$1"
  # Same stale-occupant risk as e2e_start_backend above (a killed run's own `next start`
  # left bound to this fixed port) -- kill whatever is already here before binding.
  e2e_kill_port "$E2E_FRONTEND_PORT"
  echo "  frontend build + next start on 127.0.0.1:$E2E_FRONTEND_PORT (log: $log_dir/frontend.log)"
  # The direct binary, not `npx next ...`: npx does not reliably exec-replace itself with
  # the resolved binary, which left an orphaned `next-server` running after $E2E_FRONTEND_PID
  # (npx's own PID) was killed -- found running this step for real (e2e_kill_port above is
  # the belt; this is the suspenders).
  (cd "$REPO_ROOT/frontend" \
     && BACKEND_URL="http://127.0.0.1:$E2E_BACKEND_PORT" CLIENT_IP_HMAC_KEYS="$E2E_CLIENT_IP_KEY" \
        CLIENT_IP_TRUSTED_HOPS=0 ./node_modules/.bin/next build \
     && exec env BACKEND_URL="http://127.0.0.1:$E2E_BACKEND_PORT" CLIENT_IP_HMAC_KEYS="$E2E_CLIENT_IP_KEY" \
        CLIENT_IP_TRUSTED_HOPS=0 ./node_modules/.bin/next start -p "$E2E_FRONTEND_PORT" -H 127.0.0.1 \
  ) >"$log_dir/frontend.log" 2>&1 &
  E2E_FRONTEND_PID=$!
  e2e_wait_healthy "http://127.0.0.1:$E2E_FRONTEND_PORT/api/health" "$E2E_FRONTEND_PID" 90 "$log_dir/frontend.log"
}
# e2e_start_stack <log dir>: both of the above, with the shared cleanup trap armed first.
e2e_start_stack() {
  mkdir -p "$1"
  trap e2e_cleanup EXIT
  e2e_start_backend "$1" || return 1
  e2e_start_frontend "$1" || return 1
}
# e2e_seed_admin: T13.2.10, step_e2e only (security-headers seeds its own admin, DEC-036;
# zap-baseline has no use for either account). Needs DATABASE_URL (exported by the gate's own DB setup, same
# value e2e_start_backend's native backend already uses) and E2E_ADMIN_PASSWORD (sourced
# from E2E_ENV by e2e_start_backend's own `. "$E2E_ENV"`, still exported in THIS shell once
# that function returns -- bash functions share the caller's environment unless run in a
# `( ... )` subshell, which ensure_e2e_env's write block is, but e2e_start_backend's `set -a`
# source is not). Seeds BOTH the admin and the plain-user erasure target (DA-13-C-1) --
# the same password for both, fine for a throwaway pair scoped to one gate run.
# T13.9.2 (DEBT-056): DATA_MASTER_KEY="$E2E_MASTER_KEY" -- a pre-existing gap, found running
# wakeup.spec.ts for real: without it, `create_verified_user`'s own `wrap_key` (which reads
# DATA_MASTER_KEY from the environment AT CALL TIME, rag_app.crypto) wraps the new user's
# data key with whatever DATA_MASTER_KEY this script's OWN shell happens to have (usually
# none), not the native backend's `$E2E_MASTER_KEY` (e2e_start_backend) -- so the FIRST
# real decrypt (e.g. this seeded account's first chat message) always 409s as "cannot be
# decrypted right now". Every account seeded here had simply never sent a chat message
# before (enrol/MFA/admin-panel/erasure-target checks don't decrypt anything) -- nothing
# wakeup.spec.ts's OWN BFF/wake-up code could have caused.
# T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1): login() now forces EVERY account through
# an MFA step before a session is usable -- a seeded account with no UserMfa row at all is
# correctly forced to the SAME enrolment screen a real first login would see, and most
# accounts below are LEFT THAT WAY ON PURPOSE: their own spec enrols MFA for real through
# the UI (DEBT-051/DEC-041's precedent), and a pre-seeded record would make `enrolAndStepUp
# Mfa`'s "Start enrolment" flow unreachable (an ALREADY-enabled record shows the re-enrol/
# step-up UI instead). `--with-mfa` is opt-in, passed only for accounts whose OWN spec does
# nothing but a bare login (no enrolment/step-up call anywhere for that email) -- those
# would otherwise never get past the forced-enrolment gate at all with no human to click
# through it. Every `--with-mfa` account shares the ONE `E2E_TOTP_SECRET` generated above
# (frontend/e2e/helpers.ts's `loginAndReachChat` computes the same code from it).
e2e_seed_admin() {
  (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_ADMIN2_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_ERASE_TARGET_EMAIL" --role user) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_PLAIN_USER_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_WAKEUP_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_WAKEUP_SLOW_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_WAKEUP_PIPELINE_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_PLAN_PANEL_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_SESSIONS_EMAIL" --role user --with-mfa) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_ACCESS_MODES_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_DORMANT_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_SWITCHES_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_INACTIVE_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_inactive_accounts \
      --warn-email "$E2E_INACTIVE_WARN_EMAIL" --deactivated-email "$E2E_INACTIVE_DEACTIVATED_EMAIL") \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_REQPANEL_ADMIN_EMAIL" --role admin) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_REQPANEL_USER_EMAIL" --role user) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_NONADMIN_ENROLL_EMAIL" --role user) \
    && (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    DATA_MASTER_KEY="$E2E_MASTER_KEY" E2E_ADMIN_TOTP_SECRET="$E2E_TOTP_SECRET" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_SESSIONS_ADMIN_EMAIL" --role admin --with-mfa)
}

step_e2e() {
  need_venv || return 1
  [ -d "$REPO_ROOT/frontend/node_modules/@playwright" ] \
    || { missing_tool "@playwright/test (npm ci, in frontend/)"; return; }
  frontend_lock_fresh || return
  command -v npx >/dev/null || { missing_tool "npx (node toolchain)"; return; }
  if ! "$VENV/bin/python" -c 'import uvicorn' 2>/dev/null; then
    missing_tool "uvicorn (pip install -r backend/requirements.txt)"
    return
  fi

  e2e_start_stack "$GATE_STATE/e2e" || return 1
  e2e_seed_admin || return 1

  # "localhost", not "127.0.0.1": Next.js's own middleware (next start, self-hosted)
  # constructs its redirect Location from `new URL(path, request.url)` using "localhost" as
  # the canonical host regardless of the Host header the browser actually sent (reproduced:
  # a 127.0.0.1-based run got redirected mid-test to a DIFFERENT origin, http://localhost:…,
  # and the next request's Origin header then failed FRONTEND_ORIGIN's exact-match check).
  # Visiting "localhost" from the start keeps the browser's origin consistent with every
  # middleware redirect; FRONTEND_ORIGIN above is set to match.
  # auth.spec.ts: the chat-flow walk (T12.1.10/DEBT-035). admin.spec.ts: T12.3.6 case (5)/(6)
  # (client-state tampering buys an ordinary user nothing on /admin) + T13.2.10 (the real
  # admin dashboard, MFA via e2e/totp.ts + e2e_seed_admin above). mfa.spec.ts: T12.3.5/
  # DEC-024 (the QR code actually renders from the real backend-issued provisioning URI).
  # wakeup.spec.ts (T13.9.2/DEBT-056): the wake-up UX against a `page.route()`-injected
  # slow/503 "backend" (chat + login), incl. the negative control -- no extra env needed.
  # wakeup-slow.spec.ts (T13.11.6/DEBT-060, 13-J2): the OTHER cold-start shape -- a request
  # HELD (never refused) by `page.route()`, proving the purely-visual pending timer shows
  # the same banner after ~3s with no Retry button, then the backend's real (delayed, never
  # browser-faked) answer arrives exactly once -- since DEC-170 that answer's text comes from
  # the fake chat provider (rag_app.llm_fake); plus its own negative control.
  # wakeup-pipeline.spec.ts (T13.12.6/T13.12.7, 13-J3b, DEBT-062): the real pipeline steps
  # INSIDE that same banner (chat only) -- same HOLD technique, asserting the step list's
  # initial "Backend starting" state and its fully-done state once the backend's answer
  # (fake chat provider since DEC-170) streams; plus its own negative control.
  # The @real-llm spec is NOT in this list: it runs in the second, real-model pass below.
  # not-found.spec.ts (T13.10.3/DEBT-057): the custom 404 page -- real HTTP 404 status, single
  # "Back to login" link, no path echo, /api/... negative control, phone width, no extra env.
  # plan-panel.spec.ts (T14.4.1-3, block 14-D2): the chat UI's visible-plan panel, through a
  # real chat turn. Added to this explicit list because this step never runs the whole
  # `e2e/` directory -- a spec not named here simply never executes in `gate.sh --full`/CI
  # (found running this block's own first `--full` attempt: the spec was committed and in
  # `touches`, but never appeared in the 29-test run until added here). **Fixed (14-D2-fix):**
  # originally registered through the UI (`registerAndReachChat`) -- see E2E_PLAN_PANEL_EMAIL's
  # own comment above for why that tipped the signup-velocity budget and 403-ed an unrelated
  # test; now logs in with its own seeded account instead, same pattern as E2E_WAKEUP_EMAIL.
  # sessions.spec.ts (T15.2.9/T15.2.10, block 15-B, **fixed 15-B-fix2**): added to this
  # explicit list for the SAME "a spec not named here simply never executes" reason as
  # plan-panel.spec.ts above -- 15-B committed this spec but never wired it in, so it never
  # actually ran in `gate.sh --full`/CI before now. Originally called `registerAndReachChat`
  # three times -- caught by `lib/e2eSignupBudget.test.ts` (DA-14-D2-2) before it ever ran;
  # now logs in with its own seeded E2E_SESSIONS_EMAIL account instead.
  # access-modes.spec.ts (T15.9.5/T15.9.6, block 15-G3): added to this explicit list for the
  # SAME reason -- the admin "Accounts" UI (create/revoke invite, create user, the
  # invite->register->login UI path, the no-invite neutral message), through its own seeded
  # E2E_ACCESS_MODES_ADMIN_EMAIL admin (never shared with another spec's own real MFA
  # enrolment, same DEBT-051/DEC-041 reasoning as E2E_ADMIN2_EMAIL).
  # MAILPIT_API_URL (T12.4.4): auth.spec.ts's register -> Mailpit -> verify test reads the
  # verification email through the gate's own Mailpit (e2e_ensure_mailpit, above); also used
  # by access-modes.spec.ts's own admin-created-account set-password-link e-mail.
  # dormant.spec.ts (T15.10.6, block 15-dormant): added to this explicit list for the SAME
  # "a spec not named here simply never executes" reason -- /me/features (plain user) and
  # the admin Triage "Dormant" badge, through its own seeded E2E_DORMANT_ADMIN_EMAIL admin.
  # switches.spec.ts (T15.14.2, block 15-switches-fe): added to this explicit list for the
  # SAME reason -- the admin "Switches" UI (set/clear an emergency switch, the enforced
  # badge, rollout for a launched feature id, the switch-only audit trail view), through its
  # own seeded E2E_SWITCHES_ADMIN_EMAIL admin (never shared with another spec's own real MFA
  # enrolment, same DEBT-051/DEC-041 reasoning as E2E_ADMIN2_EMAIL).
  # stream-v2.spec.ts (T15.13.2, block 15-stream-fe): added to this explicit list for the
  # SAME reason -- (1) the dormant `/stream/v2/*` posture against the real BFF/backend (no
  # extra env, reuses E2E_PLAIN_USER_EMAIL's own session), (2) the streaming-v2 preview
  # harness (`/chat/stream-v2`, never linked from the real nav) with the backend MOCKED at
  # the browser's network layer (`page.route`) -- there is currently no `previewAll` toggle
  # for a REAL running e2e backend/BFF to serve a dormant route's preview-all shape (see that
  # block's own ADR section, "Self-reported boundaries").
  # inactive-accounts.spec.ts (T15.19.2 fix round 1, block inactive-accounts): added to this
  # explicit list for the SAME reason -- the admin "Inactive accounts" tab (DA finding 1: it
  # was unreachable from the real nav before this fix round), through its own seeded
  # E2E_INACTIVE_ADMIN_EMAIL admin + the warned/deactivated fixtures `e2e_seed_inactive_
  # accounts` seeds above.
  # requests-panel.spec.ts (T15.15.2, block 15-reqpanel-fe): added to this explicit list for
  # the SAME reason -- the admin "Requests" tab (metadata-only live request log, filters,
  # the three actions), through its own seeded E2E_REQPANEL_ADMIN_EMAIL admin + the
  # E2E_REQPANEL_USER_EMAIL plain user the spec itself drives a few real login attempts
  # against (never shared with another spec's own real MFA enrolment/login traffic, same
  # DEBT-051/DEC-041 reasoning as every other admin fixture above).
  # model-picker.spec.ts: added to this explicit list for the SAME reason -- the dormant
  # model-catalogue routes against the real BFF/backend, and the chat composer's model
  # picker with the backend MOCKED at the browser's network layer (no extra env needed,
  # reuses E2E_PLAIN_USER_EMAIL's own session, same reasoning as stream-v2.spec.ts's own
  # comment above for why a mocked preview is used here instead of a real dormant-route
  # round trip).
  (cd "$REPO_ROOT/frontend" && E2E_BASE_URL="http://localhost:$E2E_FRONTEND_PORT" \
    MAILPIT_API_URL="http://127.0.0.1:$GATE_MAILPIT_API_PORT" \
    E2E_ADMIN_EMAIL="$E2E_ADMIN_EMAIL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    E2E_ADMIN2_EMAIL="$E2E_ADMIN2_EMAIL" \
    E2E_ERASE_TARGET_EMAIL="$E2E_ERASE_TARGET_EMAIL" \
    E2E_PLAIN_USER_EMAIL="$E2E_PLAIN_USER_EMAIL" \
    E2E_WAKEUP_EMAIL="$E2E_WAKEUP_EMAIL" \
    E2E_WAKEUP_SLOW_EMAIL="$E2E_WAKEUP_SLOW_EMAIL" \
    E2E_WAKEUP_PIPELINE_EMAIL="$E2E_WAKEUP_PIPELINE_EMAIL" \
    E2E_PLAN_PANEL_EMAIL="$E2E_PLAN_PANEL_EMAIL" \
    E2E_SESSIONS_EMAIL="$E2E_SESSIONS_EMAIL" \
    E2E_ACCESS_MODES_ADMIN_EMAIL="$E2E_ACCESS_MODES_ADMIN_EMAIL" \
    E2E_DORMANT_ADMIN_EMAIL="$E2E_DORMANT_ADMIN_EMAIL" \
    E2E_SWITCHES_ADMIN_EMAIL="$E2E_SWITCHES_ADMIN_EMAIL" \
    E2E_INACTIVE_ADMIN_EMAIL="$E2E_INACTIVE_ADMIN_EMAIL" \
    E2E_INACTIVE_WARN_EMAIL="$E2E_INACTIVE_WARN_EMAIL" \
    E2E_INACTIVE_DEACTIVATED_EMAIL="$E2E_INACTIVE_DEACTIVATED_EMAIL" \
    E2E_REQPANEL_ADMIN_EMAIL="$E2E_REQPANEL_ADMIN_EMAIL" \
    E2E_REQPANEL_USER_EMAIL="$E2E_REQPANEL_USER_EMAIL" \
    E2E_NONADMIN_ENROLL_EMAIL="$E2E_NONADMIN_ENROLL_EMAIL" \
    E2E_SESSIONS_ADMIN_EMAIL="$E2E_SESSIONS_ADMIN_EMAIL" \
    E2E_TOTP_SECRET="$E2E_TOTP_SECRET" \
    npx playwright test e2e/auth.spec.ts e2e/admin.spec.ts e2e/admin-dashboard.spec.ts \
      e2e/mfa.spec.ts e2e/wakeup.spec.ts e2e/wakeup-slow.spec.ts e2e/wakeup-pipeline.spec.ts \
      e2e/not-found.spec.ts e2e/plan-panel.spec.ts e2e/sessions.spec.ts \
      e2e/access-modes.spec.ts e2e/dormant.spec.ts e2e/switches.spec.ts \
      e2e/stream-v2.spec.ts e2e/inactive-accounts.spec.ts e2e/requests-panel.spec.ts \
      e2e/model-picker.spec.ts)
  local rc=$?

  # DEC-170 (e2e-fake-llm): every spec above ran on the fake chat provider. The ONE
  # @real-llm spec (frontend/e2e/real-llm.spec.ts, Playwright project "real-llm", 1 worker)
  # runs now, alone, after restarting ONLY the backend on the real provider (same port and
  # keys, so the running frontend/BFF is reused). Runs even when the pass above failed, so
  # both results are always reported.
  echo "  @real-llm pass: restarting the backend with LLM_PROVIDER=ollama"
  kill "$E2E_BACKEND_PID" 2>/dev/null
  wait "$E2E_BACKEND_PID" 2>/dev/null
  mkdir -p "$GATE_STATE/e2e/real-llm"
  E2E_LLM_PROVIDER=ollama e2e_start_backend "$GATE_STATE/e2e/real-llm" || return 1
  (cd "$REPO_ROOT/frontend" && E2E_BASE_URL="http://localhost:$E2E_FRONTEND_PORT" \
    E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" E2E_PLAN_PANEL_EMAIL="$E2E_PLAN_PANEL_EMAIL" \
    npx playwright test --project real-llm --workers 1) || rc=1
  return "$rc"
}

# T12.4.9: register -> Mailpit API -> open the link -> verified, and the same shape for
# password reset -- a NATIVE backend only (no frontend/Playwright needed: both flows are
# exercised at the HTTP/JSON level, like `restart-check`, never through a browser), against
# the gate's own Mailpit (`e2e_ensure_mailpit`, called by `e2e_start_backend`). Cheaper than
# `e2e` (tagged `db`, not `seed` -- no RAG/Ollama call in either flow) despite sharing the
# same backend-bringup helper.
step_email-e2e() {
  need_venv || return 1
  if ! "$VENV/bin/python" -c 'import uvicorn' 2>/dev/null; then
    missing_tool "uvicorn (pip install -r backend/requirements.txt)"
    return
  fi
  mkdir -p "$GATE_STATE/email-e2e"
  trap e2e_cleanup EXIT
  e2e_start_backend "$GATE_STATE/email-e2e" || return 1
  (cd "$REPO_ROOT/backend" && "$VENV/bin/python" -m rag_app.devtools.email_e2e_check \
    --backend-url "http://127.0.0.1:$E2E_BACKEND_PORT" \
    --mailpit-url "http://127.0.0.1:$GATE_MAILPIT_API_PORT")
}

# T12.2.3/T12.2.5 (E3/E9): the Playwright page walk (frontend/e2e/security-headers.spec.ts)
# against the SAME native backend+frontend pair as `e2e`. --full only, never CI.
step_security-headers() {
  need_venv || return 1
  [ -d "$REPO_ROOT/frontend/node_modules/@playwright" ] \
    || { missing_tool "@playwright/test (npm ci, in frontend/)"; return; }
  frontend_lock_fresh || return
  command -v npx >/dev/null || { missing_tool "npx (node toolchain)"; return; }
  if ! "$VENV/bin/python" -c 'import uvicorn' 2>/dev/null; then
    missing_tool "uvicorn (pip install -r backend/requirements.txt)"
    return
  fi

  e2e_start_stack "$GATE_STATE/security-headers" || return 1
  # DEC-036: seed this step's own admin (same mechanism as e2e_seed_admin) for the /admin
  # walk -- left genuinely un-enrolled (no --with-mfa) on purpose: the spec itself enrols
  # MFA for real through the UI (DEBT-051/DEC-041's precedent), same as every other admin
  # account below this one in e2e_seed_admin's own definition.
  (cd "$REPO_ROOT/backend" && DATABASE_URL="$DATABASE_URL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    "$VENV/bin/python" -m rag_app.devtools.e2e_seed_admin --email "$E2E_SECHDR_ADMIN_EMAIL" --role admin) \
    || return 1
  (cd "$REPO_ROOT/frontend" && E2E_BASE_URL="http://localhost:$E2E_FRONTEND_PORT" \
    E2E_SECHDR_ADMIN_EMAIL="$E2E_SECHDR_ADMIN_EMAIL" E2E_ADMIN_PASSWORD="$E2E_ADMIN_PASSWORD" \
    npx playwright test e2e/security-headers.spec.ts)
}

# T12.2.6 (E8): OWASP ZAP passive baseline scan against the SAME native backend+frontend pair
# as `e2e`/`security-headers`. The official image, pinned by digest (resolved read-only via
# `docker buildx imagetools inspect`, never a mutable tag). The ZAP container reaches the
# host's own loopback port via `host.docker.internal` -- Docker Desktop's WSL2 backend
# resolves this automatically to the host (confirmed with a throwaway `curlimages/curl`
# container, 2026-10-17); `--network host` does NOT work the same way there (also confirmed:
# a container on `--network host` could not reach a host loopback port at all). Both the
# target host and any extra `docker run` flags a different environment might need (e.g. a
# native Linux Docker install's `--add-host=host.docker.internal:host-gateway`) are
# configurable, never hard-coded to this one machine's setup.
ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:5ccfff9a411743ab2615136a2edd7416bec9ce41572fa94e935df38c14adb2b6"
ZAP_TARGET_HOST="${ZAP_TARGET_HOST:-host.docker.internal}"
ZAP_RULES_FILE="$REPO_ROOT/scripts/zap/zap-rules.tsv"
step_zap-baseline() {
  need_venv || return 1
  [ -d "$REPO_ROOT/frontend/node_modules" ] || { missing_tool "frontend/node_modules (npm ci)"; return; }
  frontend_lock_fresh || return
  command -v docker >/dev/null || { missing_tool "docker"; return; }
  [ -f "$ZAP_RULES_FILE" ] || { echo "  FAIL: $ZAP_RULES_FILE missing"; return 1; }
  if ! "$VENV/bin/python" -c 'import uvicorn' 2>/dev/null; then
    missing_tool "uvicorn (pip install -r backend/requirements.txt)"
    return
  fi

  local zap_log="$GATE_STATE/zap-baseline"
  e2e_start_stack "$zap_log" || return 1

  local report="$zap_log/report.json" docker_extra=()
  rm -f "$report"
  # shellcheck disable=SC2206 # our own space-separated flag list (one-off host setups only)
  [ -n "${ZAP_DOCKER_EXTRA_ARGS:-}" ] && docker_extra=($ZAP_DOCKER_EXTRA_ARGS)
  echo "  ZAP baseline against http://$ZAP_TARGET_HOST:$E2E_FRONTEND_PORT/ (image $ZAP_IMAGE)"
  docker run --rm "${docker_extra[@]}" -v "$zap_log:/zap/wrk/:rw" "$ZAP_IMAGE" \
    zap-baseline.py -t "http://$ZAP_TARGET_HOST:$E2E_FRONTEND_PORT/" -J report.json -I \
    2>&1 | sed 's/^/  /'
  # zap-baseline.py's OWN exit code is informational only here (its `-c`/threshold mechanism
  # is not used): the real pass/fail judgment is this project's, against the real `risk`
  # field of every alert in the JSON report (rag_app.devtools.zap_report) -- any High-risk
  # alert fails unless its plugin id is listed, with a reason, in $ZAP_RULES_FILE.
  "$PY" -m rag_app.devtools.zap_report --report "$report" --rules "$ZAP_RULES_FILE"
}

# --- backend venv matching the pins (DA-B-4) --------------------------------------------

req_hash() { # req_hash <tree>: build recipe + the hash-locked closure build_venv installs
  {
    echo "recipe=$VENV_RECIPE"
    cat "$1/backend/requirements-dev.lock.txt" 2>/dev/null
  } | sha256sum | cut -c1-16
}

venv_in_sync() { # venv_in_sync <venv dir>: installed == REPO_ROOT's pins
  [ -x "$1/bin/python" ] \
    && "$1/bin/python" -m rag_app.devtools.venv_sync --root "$REPO_ROOT" >/dev/null 2>&1
}

# build_venv <dir>: runs in its own process under timeout (--build-venv).
build_venv() {
  local dir="$1" py_version="3.12"
  command -v uv >/dev/null || { echo "FAIL: uv not found (needed to build the gate venv)"; return 1; }
  mkdir -p "$VENV_CACHE" || return 1
  exec 9>"$VENV_CACHE/.lock"
  flock 9
  [ -f "$dir/.secrag-complete" ] && return 0   # a concurrent run built it
  rm -rf "$dir"
  if [ -x "$MAIN_VENV/bin/python" ]; then
    # Same interpreter as the main venv; torch is pinned in requirements-torch.txt (DA-B2-3).
    py_version="$("$MAIN_VENV/bin/python" -c 'import platform; print(platform.python_version())')"
  fi
  uv venv --quiet --seed --python "$py_version" "$dir" || return 1
  # DEBT-008: one hash-locked install (torch + runtime + dev, every transitive package) —
  # --require-hashes refuses to install anything not listed with a matching hash in the lock.
  uv pip install --quiet --python "$dir/bin/python" --require-hashes \
    --extra-index-url "$PYTORCH_INDEX" --index-strategy unsafe-best-match \
    -r "$REPO_ROOT/backend/requirements-dev.lock.txt" \
    || return 1
  "$dir/bin/python" -m rag_app.devtools.venv_sync --root "$REPO_ROOT" || return 1
  touch "$dir/.secrag-complete"
}

prune_venv_cache() { # keep the VENV_CACHE_KEEP most recently used cached venvs
  local old
  find "$VENV_CACHE" -mindepth 2 -maxdepth 2 -name .secrag-complete -printf '%T@ %h\n' 2>/dev/null \
    | sort -rn | tail -n +"$((VENV_CACHE_KEEP + 1))" | cut -d' ' -f2- \
    | while IFS= read -r old; do
        case "$old" in "$VENV_CACHE"/*) rm -rf "$old" ;; esac
      done
}

VENV_ERROR=""
resolve_venv() {
  local t0=$SECONDS want have dir
  if [ -n "${GATE_VENV:-}" ]; then
    echo "venv: GATE_VENV=$VENV (explicit; the venv step checks it against the pins)"
    return 0
  fi
  want="$(req_hash "$REPO_ROOT")"
  have="$(req_hash "$MAIN_ROOT")"
  if [ "$want" = "$have" ] && venv_in_sync "$MAIN_VENV"; then
    VENV="$MAIN_VENV"
    echo "venv: main venv (requirements hash $want matches, installed == pins)"
  elif [ "$REPO_ROOT" = "$MAIN_ROOT" ]; then
    # Never rebuilt behind the developer's back. Every step fails (VENV_ERROR), not only the
    # venv step: `--only pytest` must not pass against drifted packages (DA-B2-2).
    VENV="$MAIN_VENV"
    VENV_ERROR="the main venv ($MAIN_VENV) does not match this tree's pins — fix with: $MAIN_VENV/bin/pip install --require-hashes --extra-index-url $PYTORCH_INDEX -r backend/requirements-dev.lock.txt"
    echo "venv: main venv is out of sync with the pins"
  else
    dir="$VENV_CACHE/$want"
    if [ ! -f "$dir/.secrag-complete" ]; then
      echo "venv: pins differ from the main venv → building cached venv $want (budget ${VENV_BUILD_BUDGET}s)"
      timeout -k 10 "$VENV_BUILD_BUDGET" bash "$SELF" --build-venv "$dir" 2>&1 | sed 's/^/  /'
      if [ "${PIPESTATUS[0]}" -ne 0 ] || [ ! -f "$dir/.secrag-complete" ]; then
        VENV_ERROR="could not build the gate venv for requirements hash $want"
      fi
    fi
    [ -n "$VENV_ERROR" ] || touch "$dir/.secrag-complete"   # last use, for pruning
    VENV="$dir"
    echo "venv: cached venv $dir ($((SECONDS - t0))s)"
    prune_venv_cache
  fi
  PY="$VENV/bin/python"
  # Steps run as `bash gate.sh --run-step`, which re-derives VENV from GATE_VENV.
  GATE_VENV="$VENV"
  export VENV PY GATE_VENV
}

# --- gate project (stack) ---------------------------------------------------------------

STACK_STARTED=0
STACK_ERROR=""   # gate DB unusable (db and seed steps fail)
SEED_ERROR=""    # seed missing / stale / not restored (seed steps fail)

gate_urls() { # gate_urls <password>
  export DATABASE_URL="postgresql+psycopg://$GATE_DB_USER:$1@127.0.0.1:$GATE_DB_PORT/$GATE_DB_NAME"
  # Harness maintenance DB on the gate server; the harness creates its own test databases.
  export TEST_DATABASE_URL="postgresql+psycopg://$GATE_DB_USER:$1@127.0.0.1:$GATE_DB_PORT/postgres"
}

resolve_ollama_host() {
  local from_env=""
  if [ -n "${GATE_OLLAMA_HOST:-}" ]; then echo "$GATE_OLLAMA_HOST"; return; fi
  if [ -n "${OLLAMA_HOST:-}" ]; then echo "$OLLAMA_HOST"; return; fi
  [ -f "$MAIN_ROOT/.env" ] && from_env="$(sed -n 's/^OLLAMA_HOST=//p' "$MAIN_ROOT/.env" | tail -1)"
  echo "${from_env:-http://127.0.0.1:11434}"
}

ollama_reachable() { curl -4 -fsS -m 5 -o /dev/null "${OLLAMA_HOST%/}/api/tags" 2>/dev/null; }

# DEC-066 change 6 (F24-into-14): the deterministic eval (DEC-064, seed 42) is only
# byte-reproducible when the native `ollama serve` runs with OLLAMA_NUM_PARALLEL=1 --
# concurrent requests otherwise race inside Ollama's own runner. tools/ops/resume.sh
# already exports it before starting the server; this is a safety net for anyone who
# started `ollama serve` another way. For check_ollama_num_parallel (the global warning,
# below) a remote/other Ollama with no local process to inspect stays a legitimate,
# un-checkable setup, informational only. require_ollama_num_parallel (the hard fail, further
# below) no longer makes that same assumption -- see its own comment (DA finding 3).
#  "<pid> <value>" of the native ollama server's OLLAMA_NUM_PARALLEL env var, or empty if no
#  native server is found / its environ is unreadable -- the one pid-lookup + /proc read both
#  check_ollama_num_parallel (global warning) and require_ollama_num_parallel (DEC-089 A hard
#  fail, eval/latency steps only) build on, so the detection itself never drifts between them.
_native_ollama_num_parallel() {
  local pid val
  # Test-only override (same convention as GATE_LOCK_TEST_SLEEP): lets a test point at its
  # own throwaway process deterministically instead of racing the real pgrep against
  # whatever "ollama serve" may already be running on the host. The real code path never
  # sets this.
  if [ -n "${GATE_OLLAMA_PID_FOR_TEST:-}" ]; then
    pid="$GATE_OLLAMA_PID_FOR_TEST"
  else
    pid="$(pgrep -f '[o]llama serve' 2>/dev/null | head -1)" || true
  fi
  [ -n "$pid" ] || return 0   # no native server here -- nothing to check
  [ -r "/proc/$pid/environ" ] || return 0
  val="$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | sed -n 's/^OLLAMA_NUM_PARALLEL=//p' | tail -1)"
  echo "$pid $val"
}

check_ollama_num_parallel() {
  local pid val
  read -r pid val < <(_native_ollama_num_parallel) || true
  [ -n "$pid" ] || return 0   # no native server here -- nothing to warn about
  if [ "$val" != "1" ]; then
    echo "WARNING: the native 'ollama serve' (pid $pid) was started without" >&2
    echo "  OLLAMA_NUM_PARALLEL=1 (current value: '${val:-unset}') -- the dialogue eval" >&2
    echo "  (DEC-064 seed 42) is NOT guaranteed reproducible under concurrent requests." >&2
    echo "  Restart it with: OLLAMA_NUM_PARALLEL=1 ~/.local/bin/ollama serve" >&2
  fi
}

# DA finding 3 (exam-quarantine-fix, 2026-12-05): require_ollama_num_parallel's own "no
# native pid -- nothing to check" early return used to assume the ONLY alternative was a
# genuinely-remote, un-checkable Ollama. That is false whenever OLLAMA_HOST/GATE_OLLAMA_HOST
# actually points at a LOCAL CONTAINERISED Ollama (the compose `ollama` service, or any other
# docker container publishing the same port): nothing is served by a native process there, so
# the old code silently PASSED a server whose real OLLAMA_NUM_PARALLEL was never verified --
# exactly the false-pass the DEC-089 A hard fail exists to prevent. This inspects the
# container's own env via `docker inspect` instead of a `/proc/<pid>/environ` read. Echoes
# "<container id> <value>" (value may be empty -- the container exists but never set the var)
# when a container is found serving the resolved port, or nothing at all when none is.
_container_ollama_num_parallel() {
  local port container val
  # Test-only override (same convention as GATE_OLLAMA_PID_FOR_TEST above): ${VAR+x} tests
  # whether the variable is SET AT ALL (an explicit empty string is a valid override meaning
  # "no container found"), so a test can deterministically drive every branch below without
  # ever shelling out to a real `docker`. The real code path never sets this.
  if [ -n "${GATE_CONTAINER_OLLAMA_FOR_TEST+x}" ]; then
    [ -n "$GATE_CONTAINER_OLLAMA_FOR_TEST" ] && echo "$GATE_CONTAINER_OLLAMA_FOR_TEST"
    return 0
  fi
  # DEBT-081(b) (exam-v2-gate): a SECOND, finer-grained test-only override that exercises the
  # REAL env-parsing pipeline below (duplicate-line "last wins" via `tail -1`, a value with
  # incidental whitespace) without shelling out to docker at all -- GATE_CONTAINER_OLLAMA_FOR_TEST
  # above bypasses that parsing entirely (it hands back the already-resolved "<cid> <val>"
  # pair), so it cannot cover either edge case on its own (DA finding 6, exam-quarantine-fix,
  # reasoned but never executed -- no docker available in that session). A fixed test
  # container id is fine here: this override is only ever read in a test.
  if [ -n "${GATE_CONTAINER_ENV_FOR_TEST+x}" ]; then
    val="$(printf '%s\n' "$GATE_CONTAINER_ENV_FOR_TEST" \
      | sed -n 's/^OLLAMA_NUM_PARALLEL=//p' | tail -1)"
    echo "gate-container-env-for-test $val"
    return 0
  fi
  port="$(printf '%s' "${OLLAMA_HOST:-}" | sed -n 's#.*:\([0-9]\{1,5\}\)/*$#\1#p')"
  [ -n "$port" ] || port=11434
  command -v docker >/dev/null 2>&1 || return 0
  docker info >/dev/null 2>&1 || return 0
  container="$(docker ps --format '{{.ID}} {{.Ports}}' 2>/dev/null \
    | grep -- ":$port->" | awk '{print $1}' | head -1)"
  [ -n "$container" ] || return 0
  val="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" 2>/dev/null \
    | sed -n 's/^OLLAMA_NUM_PARALLEL=//p' | tail -1)"
  echo "$container $val"
}

# DEC-089 A (2026-12-04, exam-quarantine): same detection as check_ollama_num_parallel above,
# but a HARD FAIL -- called only from step_eval/step_latency (not globally: OLLAMA_NUM_PARALLEL
# only matters for the two steps that actually run the deterministic, seeded dialogue eval).
# DA finding 3 (2026-12-05): a missing native pid is NEVER a silent pass any more -- it is
# either a local containerised Ollama (inspected via docker, see
# _container_ollama_num_parallel above) or a setting that genuinely cannot be determined, in
# which case this now fails closed with a clear message instead of assuming "remote, fine".
require_ollama_num_parallel() {
  local pid val
  read -r pid val < <(_native_ollama_num_parallel) || true
  if [ -n "$pid" ]; then
    # Native path -- unchanged from before this fix.
    if [ "$val" != "1" ]; then
      echo "  FAIL: the native 'ollama serve' (pid $pid) was started without" >&2
      echo "    OLLAMA_NUM_PARALLEL=1 (current value: '${val:-unset}')." >&2
      echo "    DEC-089 A: this is a hard fail for eval/latency -- the deterministic eval" >&2
      echo "    (DEC-064 seed 42) is not reproducible under concurrent requests otherwise." >&2
      echo "    Fix: restart Ollama via tools/ops/resume.sh (never a bare 'ollama serve')." >&2
      return 1
    fi
    return 0
  fi
  local cid cval
  read -r cid cval < <(_container_ollama_num_parallel) || true
  if [ -n "$cid" ]; then
    if [ "$cval" = "1" ]; then
      return 0
    fi
    echo "  FAIL: the containerised Ollama (docker container $cid serving" >&2
    echo "    ${OLLAMA_HOST:-<unset>}) was started without OLLAMA_NUM_PARALLEL=1" >&2
    echo "    (current value: '${cval:-unset}')." >&2
    echo "    DEC-089 A: this is a hard fail for eval/latency -- the deterministic eval" >&2
    echo "    (DEC-064 seed 42) is not reproducible under concurrent requests otherwise." >&2
    echo "    Fix: set OLLAMA_NUM_PARALLEL=1 in docker-compose.yml's ollama service" >&2
    echo "    environment and restart the container." >&2
    return 1
  fi
  echo "  FAIL: no native 'ollama serve' process and no containerised Ollama found serving" >&2
  echo "    ${OLLAMA_HOST:-<unset>} -- OLLAMA_NUM_PARALLEL cannot be verified." >&2
  echo "    DA finding 3 (exam-quarantine-fix): never a silent pass. Start Ollama via" >&2
  echo "    tools/ops/resume.sh; if this really is a different, remote Ollama, verify" >&2
  echo "    OLLAMA_NUM_PARALLEL=1 on it yourself before re-running." >&2
  return 1
}

# "<model> <digest>" of the embedding model Ollama serves now (DA-B-9); empty on error.
embed_model_digest() {
  (cd "$REPO_ROOT/backend" && "$PY" -m rag_app.devtools.ollama_digest --host "$OLLAMA_HOST" 2>/dev/null)
}

db_alembic_head() {
  compose exec -T db psql -U "$GATE_DB_USER" -d "$GATE_DB_NAME" -tAc 'SELECT version_num FROM alembic_version'
}

# migrations_chain12 (T13.20.8/Par-C-app, F56 follow-up): first 12 hex chars of a sha256
# over every backend/migrations/versions/*.py file's RELATIVE name + content, sorted by
# name. Independent of the worktree's absolute path (two worktrees with an identical chain
# must hash the same), but changes if any file in the chain is added, removed, renamed OR
# just edited in place without changing its revision id -- the alembic head string alone
# (F31's key) cannot see that last case. "no-versions" is a stable placeholder for a tree
# that has no versions directory at all (a throwaway test repo; never a real app tree).
migrations_chain12() {
  local dir="$REPO_ROOT/backend/migrations/versions"
  if [ ! -d "$dir" ]; then
    echo "no-versions"
    return
  fi
  (cd "$dir" && find . -maxdepth 1 -type f -name '*.py' -printf '%f\n' | sort | xargs -r sha256sum) \
    | sha256sum | cut -c1-12
}

# seed_dir_for_head <head> <chain12>: this alembic head + migration-chain's own seed
# directory (F31, chain-keyed since T13.20.8). Never shared with any other head or chain,
# so two branches/worktrees on different heads, or the same head with a differently-edited
# chain, never collide or load each other's seed (F56).
seed_dir_for_head() { echo "$SEEDS_DIR/${1}-${2}"; }

# resolve_seed_files <head>: sets SEED_FILE/SEED_META_FILE to whichever of (a) the
# per-head-and-chain directory (seed_dir_for_head, chain12 computed from THIS tree's own
# backend/migrations/versions) or (b) the legacy top-level SEED/SEED_META (only when its
# own recorded alembic_head still matches, i.e. a tree that predates F31/chain-keying whose
# head happens to equal the legacy seed's -- the legacy fallback was never chain-aware and
# stays that way) has a real seed for this head. Clears both and returns 1 (SEED_ERROR
# already set, naming --make-seed) when neither does.
SEED_FILE=""
SEED_META_FILE=""
resolve_seed_files() {
  local head="$1" chain dir legacy_head
  chain="$(migrations_chain12)"
  dir="$(seed_dir_for_head "$head" "$chain")"
  if [ -f "$dir/seed.dump" ] && [ -f "$dir/seed.meta" ]; then
    SEED_FILE="$dir/seed.dump"
    SEED_META_FILE="$dir/seed.meta"
    return 0
  fi
  if [ -f "$SEED" ] && [ -f "$SEED_META" ]; then
    legacy_head="$(sed -n 's/^alembic_head=//p' "$SEED_META" 2>/dev/null)"
    if [ "$legacy_head" = "$head" ]; then
      SEED_FILE="$SEED"
      SEED_META_FILE="$SEED_META"
      return 0
    fi
  fi
  SEED_FILE=""
  SEED_META_FILE=""
  if [ -f "$SEED_META" ]; then
    SEED_ERROR="no gate seed for alembic head $head (chain $chain; checked $dir/seed.dump; the legacy seed at $SEED is for head ${legacy_head:-?}) — run: scripts/gate.sh --make-seed"
  else
    SEED_ERROR="no gate seed for alembic head $head (chain $chain; checked $dir/seed.dump) — run: scripts/gate.sh --make-seed (needs Ollama)"
  fi
  return 1
}

# resolve_seed_files_cli <head>: test-only re-entrant entry point (like --run-step /
# --build-venv below) so backend/tests/test_gate_script.py can exercise resolve_seed_files'
# head-selection / legacy-fallback / mismatch-message logic directly, with plain files on
# disk -- no Docker, no DB, no lock, no log file.
resolve_seed_files_cli() {
  if resolve_seed_files "$1"; then
    echo "SEED_FILE=$SEED_FILE"
    echo "SEED_META_FILE=$SEED_META_FILE"
    return 0
  fi
  echo "SEED_ERROR=$SEED_ERROR"
  return 1
}

# Local passwords of the database roles (git-ignored gate state, never printed). Created once;
# the gate cluster is thrown away after every run, so they only need to be stable per clone.
ensure_roles_env() {
  [ -f "$ROLES_ENV" ] && return 0
  mkdir -p "$GATE_STATE" || return 1
  chmod 700 "$GATE_STATE" || return 1
  (
    umask 077
    {
      echo "# Local passwords for db/roles.sql roles (scripts/db/apply_roles.sh). Git-ignored."
      echo "SECRAG_PURGER_PASSWORD=$(openssl rand -hex 24)"
      echo "SECRAG_BACKUP_PASSWORD=$(openssl rand -hex 24)"
      # T15.3.7/15-C2: the native e2e/security-headers/zap-baseline/email-e2e backends
      # (e2e_start_backend) connect as secrag_app, not the gate DB owner (least privilege).
      echo "SECRAG_APP_PASSWORD=$(openssl rand -hex 24)"
    } >"$ROLES_ENV.tmp" && mv -f "$ROLES_ENV.tmp" "$ROLES_ENV"
  )
}

stack_down() {
  [ "$STACK_STARTED" = 1 ] || return 0
  echo ""
  echo "== gate project: down -v ($COMPOSE_PROJECT only) =="
  GATE_DB_PASSWORD="${GATE_DB_PASSWORD:-unused}" compose down -v --remove-orphans 2>&1 | sed 's/^/  /'
  STACK_STARTED=0
}

# stack_up <seed: 1/0>: start the gate DB, migrate, restore the seed.
# Sets STACK_ERROR (DB unusable) or SEED_ERROR (DB fine, seed not restored).
stack_up() {
  local want_seed="$1" config
  if ! docker info >/dev/null 2>&1; then
    STACK_ERROR="docker is not reachable from WSL — start Docker Desktop (the gate project needs it)"
    return 1
  fi
  GATE_DB_PASSWORD="$(openssl rand -hex 16)"
  export GATE_DB_PASSWORD
  config="$(compose config --format json)" || { STACK_ERROR="compose.gate.yml does not resolve"; return 1; }
  if ! "$PY" -m rag_app.devtools.gate_compose <<<"$config"; then
    STACK_ERROR="compose.gate.yml is not isolated from the development stack (see above)"
    return 1
  fi
  if ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$GATE_DB_PORT\$"; then
    # A leftover gate project from a killed run is ours to remove; anything else is not.
    if [ -n "$(compose ps -aq 2>/dev/null)" ]; then
      compose down -v --remove-orphans >/dev/null 2>&1
    else
      STACK_ERROR="port $GATE_DB_PORT is in use by something else"
      return 1
    fi
  fi
  STACK_STARTED=1
  compose down -v --remove-orphans >/dev/null 2>&1   # stale volume from a killed run
  compose up -d --wait db 2>&1 | sed 's/^/  /'
  if [ "${PIPESTATUS[0]}" -ne 0 ]; then STACK_ERROR="gate DB did not become healthy"; return 1; fi
  gate_urls "$GATE_DB_PASSWORD"
  echo "  gate DB up on 127.0.0.1:$GATE_DB_PORT (project $COMPOSE_PROJECT, volume secrag_gate_pgdata)"
  # Roles before migrate, as in compose, CI and Azure (T11.0.13).
  ensure_roles_env || { STACK_ERROR="could not create $ROLES_ENV"; return 1; }
  if ! command -v psql >/dev/null; then
    STACK_ERROR="psql not found (scripts/prereqs/install.sh pg) — needed to apply db/roles.sql"
    return 1
  fi
  # shellcheck disable=SC1090
  if ! (set -a; . "$ROLES_ENV"; set +a
        PGPASSWORD="$GATE_DB_PASSWORD" bash "$REPO_ROOT/scripts/db/apply_roles.sh" \
          "postgresql://$GATE_DB_USER@127.0.0.1:$GATE_DB_PORT/$GATE_DB_NAME" 2>&1 | sed 's/^/  /'
        exit "${PIPESTATUS[0]}"); then
    STACK_ERROR="db/roles.sql failed on the gate DB"
    return 1
  fi
  # T15.3.7/15-C2: secrag_app now has a real LOGIN password (apply_roles.sh above, from
  # ROLES_ENV's own SECRAG_APP_PASSWORD) -- the real APP_DATABASE_URL replaces the
  # password-less placeholder main() exported for `set -u` safety before stack_up ran.
  # SECRAG_APP_PASSWORD itself is also exported (not just embedded in APP_DATABASE_URL):
  # `run_step`'s own `bash "$SELF" --run-step <name>` children inherit it, and
  # backend/tests/conftest.py's `db_url` fixture reads it directly to grant the SAME
  # stable password on each db-tests/security-suite pytest session's own fresh harness
  # database (never a fresh random one per session -- see that fixture's own docstring for
  # why a nested pytest subprocess, test_db_isolation.py's own, made that unsafe).
  local app_password
  app_password="$(sed -n 's/^SECRAG_APP_PASSWORD=//p' "$ROLES_ENV")"
  export SECRAG_APP_PASSWORD="$app_password"
  export APP_DATABASE_URL="postgresql+psycopg://secrag_app:$app_password@127.0.0.1:$GATE_DB_PORT/$GATE_DB_NAME"
  if ! (cd backend && "$VENV/bin/alembic" upgrade head 2>&1 | sed 's/^/  /'; exit "${PIPESTATUS[0]}"); then
    STACK_ERROR="alembic upgrade head failed on the gate DB"
    return 1
  fi
  [ "$want_seed" = 1 ] || return 0
  # F31: this tree's OWN current alembic head picks the seed directory -- never the
  # single shared top-level file another branch/worktree may have just rebuilt.
  local current_head
  current_head="$(db_alembic_head)"
  resolve_seed_files "$current_head" || return 2   # SEED_ERROR already set
  # Staleness (DA-B-9): corpus and embedding model build must match the seed too (the
  # alembic head match is already guaranteed by resolve_seed_files's directory choice).
  local seeded_hash current_hash seeded_model current_model
  seeded_hash="$(sed -n 's/^corpus_sha256=//p' "$SEED_META_FILE" 2>/dev/null)"
  if [ -f "$CHUNKS" ]; then
    current_hash="$(sha256sum "$CHUNKS" | cut -d' ' -f1)"
    if [ "$seeded_hash" != "$current_hash" ]; then
      SEED_ERROR="the corpus changed since the seed was made — run: scripts/gate.sh --make-seed"
      return 2
    fi
  fi
  seeded_model="$(sed -n 's/^embed_model=//p' "$SEED_META_FILE" 2>/dev/null)"
  if [ -z "$seeded_model" ]; then
    SEED_ERROR="the seed does not record its embedding model digest (older seed) — run: scripts/gate.sh --make-seed"
    return 2
  fi
  if ollama_reachable; then   # unreachable: eval fails on its own with a clear message
    current_model="$(embed_model_digest)"
    if [ "$seeded_model" != "$current_model" ]; then
      SEED_ERROR="the embedding model changed since the seed was made (seed: $seeded_model; Ollama now: ${current_model:-not served}) — run: scripts/gate.sh --make-seed"
      return 2
    fi
  fi
  if ! compose exec -T db pg_restore -U "$GATE_DB_USER" -d "$GATE_DB_NAME" \
         --data-only --disable-triggers --no-owner <"$SEED_FILE"; then
    SEED_ERROR="seed restore failed"
    return 2
  fi
  echo "  seed restored: $(sed -n 's/^chunks=//p' "$SEED_META_FILE") chunks ($(sed -n 's/^created=//p' "$SEED_META_FILE"); $seeded_model; alembic $current_head)"
}

make_seed() {
  export GATE_MODE=full
  local t0=$SECONDS
  [ -f "$CHUNKS" ] || { echo "no corpus at $CHUNKS — build it first (README §4)"; return 1; }
  export OLLAMA_HOST
  if ! ollama_reachable; then
    echo "Ollama not reachable at $OLLAMA_HOST — start it (native: ollama serve) or set GATE_OLLAMA_HOST"
    return 1
  fi
  local model
  model="$(embed_model_digest)"
  [ -n "$model" ] || { echo "  FAIL: the embedding model is not served by $OLLAMA_HOST (ollama pull it)"; return 1; }
  trap 'stack_down' EXIT
  trap 'exit 130' INT TERM
  echo "== make-seed: gate project up =="
  stack_up 0 || { echo "  FAIL: $STACK_ERROR"; return 1; }
  echo "== make-seed: index $CHUNKS (embeddings via $OLLAMA_HOST, $model) =="
  (cd backend && "$PY" -m rag_app.indexing --chunks "$CHUNKS") || { echo "  FAIL: indexing"; return 1; }
  [ "$(embed_model_digest)" = "$model" ] \
    || { echo "  FAIL: the embedding model changed while indexing — run --make-seed again"; return 1; }
  # F31: writes ONLY this tree's own current head+chain directory -- never the shared
  # top-level legacy seed.dump/seed.meta another worktree/branch may be relying on.
  local chunks head chain seed_dir
  head="$(db_alembic_head)"
  chain="$(migrations_chain12)"
  seed_dir="$(seed_dir_for_head "$head" "$chain")"
  mkdir -p "$seed_dir"
  chmod 700 "$GATE_STATE" "$SEEDS_DIR" "$seed_dir" 2>/dev/null
  compose exec -T db pg_dump -U "$GATE_DB_USER" -d "$GATE_DB_NAME" -Fc --data-only \
    -t documents -t chunks >"$seed_dir/seed.dump.tmp" \
    || { echo "  FAIL: pg_dump"; rm -f "$seed_dir/seed.dump.tmp"; return 1; }
  chunks="$(compose exec -T db psql -U "$GATE_DB_USER" -d "$GATE_DB_NAME" -tAc 'SELECT count(*) FROM chunks')"
  mv -f "$seed_dir/seed.dump.tmp" "$seed_dir/seed.dump"
  {
    echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "corpus_sha256=$(sha256sum "$CHUNKS" | cut -d' ' -f1)"
    echo "embed_model=$model"
    echo "alembic_head=$head"
    echo "chain12=$chain"
    echo "chunks=$chunks"
  } >"$seed_dir/seed.meta"
  echo "seed written: $seed_dir/seed.dump ($chunks chunks, $model, alembic $head, chain $chain) in $((SECONDS - t0))s"
}

# --- global gate lock (T13.14.4, Paralelo-B problem #2) --------------------------------

# >>> gate_fifo_lock (DEC-169) -- this block is byte-identical in scripts/gate.sh and
# scripts/dev/with-lock.sh (backend/tests/test_gate_lock_fifo.py enforces it; a sourced
# helper would break every test that copies gate.sh alone into a throwaway repo).
# gate_fifo_lock <prefix>: takes the global gate lock in FIFO order and leaves it held on
# GATE_LOCK_FD (an fd of THIS process: released on exit or kill -9, no trap needed).
# A bare `flock -w` wakes every waiter at release and lets an arbitrary one win, so a short
# --fast could starve for hours behind chained --full runs. Each run instead takes a ticket
# $GATE_LOCK_FILE.q/<12-digit number>.<pid>.<starttime> (number from a counter updated under
# its own flock) and only the oldest LIVE ticket may try the real flock. A ticket whose pid
# is dead or a zombie (state Z/X: killed but not yet reaped by its parent), or whose /proc
# starttime differs (pid reused), is deleted by whichever waiter sees it, so a crashed or kill -9'd waiter never blocks the queue; a crashed holder
# releases the flock itself. GATE_LOCK_TIMEOUT keeps its meaning for a single stuck holder
# but counts from the LAST QUEUE PROGRESS (the holder line changed, i.e. the lock changed
# hands), not from enqueue time, so a run that is still moving forward in a long queue never
# times out -- and a waiter ahead that timed out or died is NOT progress, so every waiter
# behind one stuck holder fails after ~GATE_LOCK_TIMEOUT, not after k x the timeout.
# GATE_LOCK_TIMEOUT must be a positive integer; anything else fails at once.
# Old-style bare-flock runs (worktrees branched before DEC-169) still exclude correctly;
# they just do not queue fairly until they pick this up.
gate_fifo_lock() {
  local prefix="$1" q="$GATE_LOCK_FILE.q" cfd n me head t base pid holder="" key="<none>" new_key
  local ahead last_progress
  _gfl_start() { # prints the starttime of pid $1, empty when it is not running
    local s f
    if [ -r "/proc/$1/stat" ]; then
      s="$(cat "/proc/$1/stat" 2>/dev/null)" || return 0
      read -r -a f <<<"${s##*) }"
      case "${f[0]:-}" in Z | X) return 0 ;; esac # zombie/dead: it will never take the lock
      printf '%s' "${f[19]:-}"
    elif kill -0 "$1" 2>/dev/null; then
      printf '0'
    fi
  }
  if ! [[ "$GATE_LOCK_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
    echo "FAIL: GATE_LOCK_TIMEOUT must be a positive integer number of seconds (got '$GATE_LOCK_TIMEOUT')" >&2
    return 1
  fi
  mkdir -p "$q" 2>/dev/null
  exec {GATE_LOCK_FD}>"$GATE_LOCK_FILE" \
    || { echo "FAIL: cannot open gate lock file $GATE_LOCK_FILE" >&2; return 1; }
  exec {cfd}>"$q/.counter.lock" \
    || { echo "FAIL: cannot open gate lock queue $q" >&2; return 1; }
  if ! flock -w 30 "$cfd"; then # no flock support on this filesystem, or a wedged counter
    exec {cfd}>&-
    echo "FAIL: cannot lock the gate lock queue counter $q/.counter.lock (flock unsupported on this filesystem?)" >&2
    return 1
  fi
  n="$(cat "$q/.counter" 2>/dev/null)"
  [[ "$n" =~ ^[0-9]+$ ]] || n="$(date +%s)" # unreadable counter: queue behind everyone
  printf '%s\n' "$((10#$n + 1))" >"$q/.counter"
  me="$q/$(printf '%012d' "$((10#$n))").$$.$(_gfl_start $$)"
  : >"$me"
  exec {cfd}>&-
  last_progress=$SECONDS
  while :; do
    head="" ahead=0
    for t in "$q"/[0-9]*; do # glob order == numeric order (zero-padded)
      [ -e "$t" ] || continue
      base="${t##*/}" pid="${base#*.}" pid="${pid%%.*}"
      if [ "$t" != "$me" ] && [ "$(_gfl_start "$pid")" != "${base##*.}" ]; then
        rm -f "$t" # dead or reused pid: skip it for good
        continue
      fi
      [ "$t" = "$me" ] && break
      [ -n "$head" ] || head="$t"
      ahead=$((ahead + 1))
    done
    [ -e "$me" ] || : >"$me" # wiped by hand: re-enter at the same place
    if [ -z "$head" ] && flock -w 1 "$GATE_LOCK_FD"; then
      rm -f "$me"
      return 0
    fi
    [ -n "$head" ] && sleep 1
    new_key="$(cat "$GATE_LOCK_HOLDER_FILE" 2>/dev/null)"
    if [ "$new_key" != "$key" ]; then
      [ "$key" != "<none>" ] && last_progress=$SECONDS
      key="$new_key" holder="$new_key"
      echo "$prefix: waiting for the gate lock held by ${holder:-another run} ($ahead ahead in the queue; timeout ${GATE_LOCK_TIMEOUT}s without queue progress; set GATE_LOCK_TIMEOUT to change)" >&2
    fi
    if [ $((SECONDS - last_progress)) -ge "$GATE_LOCK_TIMEOUT" ]; then
      rm -f "$me"
      echo "FAIL: timed out after ${GATE_LOCK_TIMEOUT}s waiting for the gate lock held by ${holder:-another run} (no queue progress)" >&2
      return 1
    fi
  done
}
# <<< gate_fifo_lock

# acquire_gate_lock <mode>: queues FIFO on GATE_LOCK_FILE via gate_fifo_lock (above; it
# prints a clear wait message that names the current holder) and FAILs cleanly after
# GATE_LOCK_TIMEOUT seconds without queue progress.
# Holder info (block/label, branch, pid, mode, start time) is written to
# GATE_LOCK_HOLDER_FILE right after the lock is taken, so the next waiter can report who
# holds it. The lock is held on GATE_LOCK_FD, an fd opened in THIS process (via `exec
# {var}>file`): `flock` the external command, run as a child, locks that same open file
# description, but the lock survives the child's exit because this process's own copy of
# the fd stays open -- the classic bash `exec N>file; flock N` idiom. It is released the
# moment every fd referencing it closes, i.e. on normal exit or `kill -9` of this process;
# no cleanup trap is needed. Caveat: an fd opened this way is inherited (not close-on-exec)
# by every child this process forks (e.g. a `run_step`'s own `bash "$SELF" --run-step`), so
# a `kill -9` of ONLY the top gate.sh pid while such a child is still alive leaves the lock
# held until that child also exits -- killing the whole tree/process group (`pkill -9 -f
# "gate.sh"`, or a negative-pid `kill`) releases it immediately regardless, which is the
# normal way an agent stops a hung gate run.
acquire_gate_lock() {
  local mode="${1:-fast}"
  gate_fifo_lock gate || return 1
  printf 'block=%s branch=%s pid=%s mode=%s start=%s\n' \
    "${GATE_LOCK_LABEL:-$(basename "$REPO_ROOT")}" \
    "$(git -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)" \
    "$$" "$mode" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >"$GATE_LOCK_HOLDER_FILE" 2>/dev/null
  [ "$GATE_LOCK_TEST_SLEEP" -gt 0 ] 2>/dev/null && sleep "$GATE_LOCK_TEST_SLEEP"
  return 0
}

# --- secrag/gate-full commit status (D-2026-09-27-7 b) ---------------------------------

# publish_gate_status <mode> <fail> <seconds>: every gate run ends here; only a --full PASS
# on a clean, unmoved tree posts `secrag/gate-full` = success for exactly the checked SHA
# (CD refuses a SHA without it). The decision and the detached publisher for the pre-push
# case live in scripts/cd/gate_publish.sh (tested, DA-C-4). Never changes the gate result.
publish_gate_status() {
  local mode="$1" fail="$2" total="$3" result=FAIL
  [ "$fail" -eq 0 ] && result=PASS
  # T13.14.4: release the global gate lock BEFORE forking gate_publish.sh. Every
  # lock-protected resource (the gate compose project/ports, native Ollama) is already done
  # with by this point; gate_publish.sh can itself `setsid nohup … &` a detached publisher
  # that waits up to 15 min for the SHA to reach GitHub, and an fd opened via `exec {var}>`
  # is inherited (not close-on-exec) by every process forked after it -- closing it here is
  # what stops that detached, long-lived watcher from silently holding the lock for the rest
  # of its wait and blocking every other gate.sh/with-lock.sh run for nothing (found by the
  # T13.14.6 trial: a concurrent pre-push queued behind a `--full` run that had already
  # exited, because its detached publisher was still alive and had inherited the fd).
  if [ -n "${GATE_LOCK_FD:-}" ]; then
    exec {GATE_LOCK_FD}>&- 2>/dev/null || true
    unset GATE_LOCK_FD
  fi
  bash "$REPO_ROOT/scripts/cd/gate_publish.sh" --mode "$mode" --result "$result" \
    --start-sha "$GATE_START_SHA" --start-dirty "$GATE_START_DIRTY" --total "$total" \
    --state-dir "$GIT_COMMON/secrag-gate" || true
}

# --- the --timing lane (load guard + result state) -------------------------------------

# read_load_avg: the 1-minute load average (field 1 of /proc/loadavg), or empty if
# unreadable (non-Linux, no /proc) -- callers treat empty as "unknown, don't block" rather
# than a false refusal.
read_load_avg() {
  local file="${GATE_LOADAVG_FILE:-/proc/loadavg}"
  [ -r "$file" ] || return 0
  awk '{print $1}' "$file" 2>/dev/null
}

# over_timing_load_threshold: true (exit 0) iff the current 1-min load average is strictly
# above GATE_TIMING_MAX_LOAD. Float comparison via awk (bash has none); an unreadable/empty
# load average is never "over" (fail open on the check itself -- the manual-background-
# launch guard earlier in this file already fails open the same way when /proc is
# unavailable).
over_timing_load_threshold() {
  local load
  load="$(read_load_avg)"
  [ -n "$load" ] || return 1
  awk -v l="$load" -v m="$GATE_TIMING_MAX_LOAD" 'BEGIN { exit !(l > m) }'
}

# write_timing_state <sha> <result>: PASS/FAIL/INCONCLUSIVE for the exact sha the --timing
# run started at (GATE_START_SHA) -- read back by --timing-status and --timing-check. Writes
# a temp file in the SAME directory (guaranteed same filesystem) then renames it over the
# real path: a concurrent reader (--timing-status/--timing-check, which never take the gate
# lock) always sees either the old complete file or the new complete one, never a half-
# written one -- `mv`/`rename(2)` within one filesystem is atomic, a plain `>` redirect is not.
write_timing_state() {
  local sha="$1" result="$2" dir tmp
  dir="$(dirname "$GATE_TIMING_STATE")"
  (umask 077 && mkdir -p "$dir") 2>/dev/null
  tmp="$(mktemp "$dir/.timing-lane.XXXXXX" 2>/dev/null)" || return 0
  chmod 600 "$tmp" 2>/dev/null || true
  {
    printf 'sha=%s\n' "$sha"
    printf 'result=%s\n' "$result"
    printf 'at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >"$tmp" 2>/dev/null
  mv -f "$tmp" "$GATE_TIMING_STATE" 2>/dev/null || rm -f "$tmp" 2>/dev/null
}

timing_state_field() { awk -F= -v k="$1" '$1==k {print $2}' "$GATE_TIMING_STATE" 2>/dev/null; }

# --timing-status: human-readable dump of the state file (or a clear "absent" message).
print_timing_status() {
  if [ -r "$GATE_TIMING_STATE" ]; then
    cat "$GATE_TIMING_STATE"
  else
    echo "no --timing lane result recorded ($GATE_TIMING_STATE)"
  fi
}

# --timing-check <commit-ish>: the promotion helper -- usable before a push to main. FAILs (non-zero, message on stderr) unless the LAST recorded --timing result is
# PASS AND its sha is an ancestor of (or equal to) the commit being promoted. Absent state
# file, a FAIL/INCONCLUSIVE result, or a recorded PASS for a sha that is not an ancestor
# (e.g. an unrelated branch, or a newer sha than the one being promoted) all FAIL --
# "absent -> fail" is deliberate, never a silent PASS.
timing_check() {
  local target="${1:-}" sha result
  if [ -z "$target" ]; then
    echo "FAIL: --timing-check needs a commit-ish argument" >&2
    return 2
  fi
  if [ ! -r "$GATE_TIMING_STATE" ]; then
    echo "FAIL: no --timing lane result recorded ($GATE_TIMING_STATE) -- run scripts/gate.sh --timing first" >&2
    return 1
  fi
  sha="$(timing_state_field sha)"
  result="$(timing_state_field result)"
  if [ "$result" != PASS ]; then
    echo "FAIL: last --timing lane result is ${result:-<unreadable>}, not PASS ($GATE_TIMING_STATE)" >&2
    return 1
  fi
  if [ -z "$sha" ] || ! git -C "$REPO_ROOT" merge-base --is-ancestor "$sha" "$target" 2>/dev/null; then
    echo "FAIL: last --timing lane PASS ($sha) is not an ancestor of $target -- re-run scripts/gate.sh --timing" >&2
    return 1
  fi
  echo "OK: --timing lane PASS at $sha, an ancestor of $target"
  return 0
}

# --- the --timing-trend short check (live, per-push, history + regression) --------------

# timing_trend_wait_for_idle: like the --timing lane's own one-shot refusal
# (over_timing_load_threshold above), but retries up to GATE_TIMING_TREND_MAX_ATTEMPTS times
# (sleeping GATE_TIMING_TREND_RETRY_SLEEP seconds between attempts) instead of giving up on
# the first busy reading -- this check runs unattended from the pre-push hook, so a
# transient load spike (another agent's own gate run) should not need a human to re-run it
# by hand. Exhausting every attempt is INCONCLUSIVE (return 1), never a PASS -- the caller
# treats that the same as a blocked push (fail-closed).
timing_trend_wait_for_idle() {
  local attempt=1
  while over_timing_load_threshold; do
    if [ "$attempt" -ge "$GATE_TIMING_TREND_MAX_ATTEMPTS" ]; then
      echo "" >&2
      echo "INCONCLUSIVE: scripts/gate.sh --timing-trend -- 1-min load average ($(read_load_avg)) stayed above GATE_TIMING_MAX_LOAD ($GATE_TIMING_MAX_LOAD) for $GATE_TIMING_TREND_MAX_ATTEMPTS attempts. Never treated as a PASS -- retry once the machine is idle." >&2
      return 1
    fi
    echo "scripts/gate.sh --timing-trend: 1-min load average ($(read_load_avg)) is above GATE_TIMING_MAX_LOAD ($GATE_TIMING_MAX_LOAD) -- waiting ${GATE_TIMING_TREND_RETRY_SLEEP}s (attempt $attempt/$GATE_TIMING_TREND_MAX_ATTEMPTS) before retrying." >&2
    sleep "$GATE_TIMING_TREND_RETRY_SLEEP"
    attempt=$((attempt + 1))
  done
  return 0
}

# append_timing_trend_history <line>: appends one fixed-shape line to GATE_TIMING_HISTORY
# under a short flock on its OWN lock file (never the main GATE_LOCK_FILE -- this is a tiny,
# sub-second read-modify-write, not a gate run), so two concurrent `--timing-trend` runs
# never interleave a half-written line. Same tmp-file-then-rename idiom as
# write_timing_state: a concurrent READER (which never locks) always sees either the old
# complete file or the new complete one, never a torn write.
append_timing_trend_history() {
  # fd 9 is scoped to the `{ ...; } 9>"$lock"` compound command below, NOT opened with a
  # bare `exec` -- `exec {fd}>file` with no command attached would reopen that fd (and any
  # redirect written on the same exec line, e.g. a tempting `2>/dev/null`) for the REST OF
  # THE CURRENT SHELL/FUNCTION, not just this call (found live: it silently redirected every
  # later stderr write, including this function's own caller's BLOCK/WARN messages, to
  # /dev/null for the rest of the run). A `{ list; } 9>file` redirect, by contrast, is
  # closed automatically once the compound command finishes.
  local line="$1" dir lock tmp
  dir="$(dirname "$GATE_TIMING_HISTORY")"
  (umask 077 && mkdir -p "$dir") 2>/dev/null
  lock="$GATE_TIMING_HISTORY.lock"
  : >>"$lock" 2>/dev/null
  {
    if flock -w 10 9 2>/dev/null; then
      tmp="$(mktemp "$dir/.timing-trend.XXXXXX" 2>/dev/null)"
      if [ -n "$tmp" ]; then
        chmod 600 "$tmp" 2>/dev/null || true
        { [ -r "$GATE_TIMING_HISTORY" ] && cat "$GATE_TIMING_HISTORY"; printf '%s\n' "$line"; } >"$tmp" 2>/dev/null
        mv -f "$tmp" "$GATE_TIMING_HISTORY" 2>/dev/null || rm -f "$tmp" 2>/dev/null
      fi
    else
      # Could not lock (no flock, unwritable dir) -- fail open with a plain append rather
      # than losing the sample entirely; a lost race here only risks one interleaved line,
      # never a crash, and is exactly as likely-or-unlikely as two agents pushing to main at
      # once.
      printf '%s\n' "$line" >>"$GATE_TIMING_HISTORY" 2>/dev/null
    fi
  } 9>"$lock" 2>/dev/null
}

# timing_trend_good_samples <step> <n>: the elapsed values (one per line, oldest first) of
# the last <n> history entries recorded as GOOD for <step>. A malformed/corrupt line (a
# truncated write, a hand-edited file) matches neither grep pattern and is silently
# skipped, never crashes this. An absent, empty or fully-corrupt history file is
# indistinguishable from "zero good samples yet" -- exactly the baseline-building case
# (fewer than GATE_TIMING_TREND_BASELINE_N good samples -> warn, never block).
timing_trend_good_samples() {
  local step="$1" n="$2"
  [ -r "$GATE_TIMING_HISTORY" ] || return 0
  grep -E "^step=${step} sha=[^ ]+ elapsed=[0-9]+(\.[0-9]+)? at=[^ ]+ load=[^ ]* result=(GOOD|BAD)\$" \
    "$GATE_TIMING_HISTORY" 2>/dev/null \
    | grep -E ' result=GOOD$' \
    | sed -E 's/.*elapsed=([0-9]+(\.[0-9]+)?) .*/\1/' \
    | tail -n "$n"
}

# record_timing_trend_step <step> <status PASS|FAIL|SKIP> <elapsed seconds>: the per-step
# half of `--timing-trend` -- decides GOOD/BAD and, for a functionally-PASSing
# step with at least GATE_TIMING_TREND_BASELINE_N prior GOOD samples, whether this run is a
# regression: strictly more than GATE_TIMING_TREND_MAX_RATIO times the mean of the last N
# GOOD runs ("more than 20% slower" -- exactly the threshold ratio never blocks, the
# boundary case). Sets the global TREND_BLOCKED=1 and appends a human-readable line to
# TREND_MESSAGES naming the step, the measured number and the baseline on either a
# regression or a functional failure; a baseline-building step (fewer than N good samples
# yet) only warns. Always appends one line to the history, GOOD or BAD, so the file is the
# complete, literal record of every `--timing-trend` run, never just the ones that passed
# the comparison -- a BAD entry (regression or functional failure) is excluded from future
# baselines (timing_trend_good_samples only reads result=GOOD) so a blocked, slower run can
# never drag the baseline up even if it is later overridden and landed anyway.
TREND_BLOCKED=0
declare -a TREND_MESSAGES=()
record_timing_trend_step() {
  local step="$1" status="$2" elapsed="${GATE_TIMING_TREND_TEST_ELAPSED:-$3}" load at result="GOOD" msg=""
  load="$(read_load_avg)"
  at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ "$status" != PASS ]; then
    result="BAD"
    msg="BLOCK: step '$step' failed on its own merits (status $status, not a timing-trend regression) -- see its own step output above"
  else
    local -a good=()
    mapfile -t good < <(timing_trend_good_samples "$step" "$GATE_TIMING_TREND_BASELINE_N")
    local count="${#good[@]}"
    if [ "$count" -lt "$GATE_TIMING_TREND_BASELINE_N" ]; then
      msg="WARN: step '$step' is still baseline-building ($count/$GATE_TIMING_TREND_BASELINE_N good samples) -- not compared yet"
    else
      local mean
      mean="$(printf '%s\n' "${good[@]}" | awk '{s+=$1} END { if (NR>0) printf "%.2f", s/NR }')"
      if awk -v e="$elapsed" -v m="$mean" -v r="$GATE_TIMING_TREND_MAX_RATIO" 'BEGIN { exit !(m > 0 && e > m * r) }'; then
        result="BAD"
        msg="BLOCK: step '$step' took ${elapsed}s, more than ${GATE_TIMING_TREND_MAX_RATIO}x the ${mean}s mean of the last $GATE_TIMING_TREND_BASELINE_N good runs"
      fi
    fi
  fi
  append_timing_trend_history "step=$step sha=${GATE_START_SHA:-unknown} elapsed=$elapsed at=$at load=${load:-unknown} result=$result"
  if [ "$result" = BAD ]; then
    TREND_BLOCKED=1
    TREND_MESSAGES+=("$msg")
    echo "  $msg" >&2
  elif [ -n "$msg" ]; then
    TREND_MESSAGES+=("$msg")
    echo "  $msg"
  fi
}

# --- heavy-step result cache ------------------------------------------------------------
# OFF by default: a plain --full/--only/--final run never looks at the cache store at all,
# so its behaviour is exactly what it was before this existed. A caller opts in with --cache
# (a merge train passes it). --no-cache always wins over --cache, even given together, so
# the --full --no-cache check required before a push to `main` and at a phase close never
# reuses anything, however it was invoked.
CACHE_MODE=0       # set by --cache
NO_CACHE_FLAG=0    # set by --no-cache
# cache_flags_on: the CLI flags alone, no tree-cleanliness check -- used by the train-mode
# pytest/ci-parity dedupe (dropping a plain re-run of the SAME suite is safe on a dirty tree
# too; it is not "reusing an old result" the way the heavy-step cache below is).
cache_flags_on() { [ "$CACHE_MODE" -eq 1 ] && [ "$NO_CACHE_FLAG" -eq 0 ]; }
# cache_enabled: flags on AND the tree is clean (GATE_START_DIRTY=0, computed once in
# main() from `git status --porcelain` -- any tracked or untracked change anywhere, a
# superset of "under some step's fingerprint" and deliberately so: a cache key only ever
# hashes TRACKED blob shas, so an untracked file under a fingerprint path, or any uncommitted
# edit at all, would never show up in the key at all otherwise and a stale PASS could be
# reused right over it). Missing/unset GATE_START_DIRTY defaults to "dirty" (never a silent
# allow before it is set). Used by cache_try/cache_save -- the actual PASS reuse.
cache_enabled() { cache_flags_on && [ "${GATE_START_DIRTY:-1}" -eq 0 ]; }

# --- tool-version probes for the cache key ------------------------------------------------
# A declared fingerprint (scripts/gate_cache.py) only ever hashes TRACKED files, so it is
# blind to an external, live-resolved pin changing under the same file content: an Ollama
# model rebuilt under the same name/tag, or a different python/node/docker/kubectl on this
# machine. Each probe prints a value on success or nothing when it cannot be determined right
# now; step_tool_versions below refuses to cache (returns empty) a step whose own relevant
# probe(s) came back empty -- the same "ante la duda se ejecuta" rule the fingerprint itself
# follows, applied to a live tool pin instead of a tracked file.
tool_version_python() { "$PY" --version 2>/dev/null; }
tool_version_node() { command -v node >/dev/null 2>&1 && node --version 2>/dev/null; }
tool_version_docker() {
  local d c
  d="$(docker --version 2>/dev/null)" || return 1
  c="$(docker compose version 2>/dev/null)"
  printf '%s | %s' "$d" "$c"
}
tool_version_k8s_tools() {
  local k c
  k="$(kubectl version --client 2>/dev/null)" || return 1
  c="$(command -v k3d >/dev/null 2>&1 && k3d version 2>/dev/null)"
  printf '%s | %s' "$k" "$c"
}
# resolved_llm_model/resolved_embed_model: the configured model NAMES (not their digests --
# ollama_model_digest_probe below resolves the digest for whichever name this returns), read
# from the app's own settings exactly like every other step that needs them.
resolved_llm_model() {
  (cd "$REPO_ROOT/backend" && "$PY" -c \
    'from rag_app.config import get_settings; print(get_settings().llm_model)' 2>/dev/null)
}
resolved_embed_model() {
  (cd "$REPO_ROOT/backend" && "$PY" -c \
    'from rag_app.config import get_settings; print(get_settings().embed_model)' 2>/dev/null)
}
# ollama_model_digest_probe <model>: "<model> <digest>" (rag_app.devtools.ollama_digest's own
# output shape) via the live server at $OLLAMA_HOST, or empty if unreachable/not served/no
# model name was resolved at all.
ollama_model_digest_probe() {
  local model="$1"
  [ -n "$model" ] || return 1
  (cd "$REPO_ROOT/backend" && "$PY" -m rag_app.devtools.ollama_digest --host "$OLLAMA_HOST" --model "$model" 2>/dev/null)
}

# step_tool_versions <name>: the composed tool-versions string for `name`'s own cache key, or
# empty (exit 1) if any probe that step actually needs could not resolve -- cache_try treats
# an empty result as "do not cache this run" for that step.
step_tool_versions() {
  local name="$1" py node_v docker_v k8s_v chat embed
  py="$(tool_version_python)" || return 1
  [ -n "$py" ] || return 1
  case "$name" in
    eval)
      chat="$(ollama_model_digest_probe "$(resolved_llm_model)")" || return 1
      embed="$(ollama_model_digest_probe "$(resolved_embed_model)")" || return 1
      printf 'py=%s chat=%s embed=%s' "$py" "$chat" "$embed" ;;
    restart-check)
      docker_v="$(tool_version_docker)" || return 1
      chat="$(ollama_model_digest_probe "$(resolved_llm_model)")" || return 1
      embed="$(ollama_model_digest_probe "$(resolved_embed_model)")" || return 1
      printf 'py=%s docker=%s chat=%s embed=%s' "$py" "$docker_v" "$chat" "$embed" ;;
    zap-baseline | security-headers)
      node_v="$(tool_version_node)" || return 1
      [ -n "$node_v" ] || return 1
      printf 'py=%s node=%s' "$py" "$node_v" ;;
    backup-drill | docker-prod)
      docker_v="$(tool_version_docker)" || return 1
      printf 'py=%s docker=%s' "$py" "$docker_v" ;;
    k8s-chaos | k8s-backup-objlock | k8s-autoscale | k8s-policies | k8s-restart-check | k8s-eval)
      k8s_v="$(tool_version_k8s_tools)" || return 1
      printf 'py=%s k8s=%s' "$py" "$k8s_v" ;;
    *) printf 'py=%s' "$py" ;;
  esac
}

# cache_try <name>: iff caching is on (flags + a clean tree) AND `name` is in CACHE_STEPS AND
# its tool-version probes all resolved AND scripts/gate_cache.py reports a stored PASS for
# the current tree's fingerprint of that step, prints the reused PASS line, appends it to
# RESULTS and returns 0 -- the caller skips running the step for real. Any doubt at all
# (caching off, a dirty tree, an undeclared/empty key, an unresolved tool version, a
# gate_cache.py error) returns 1 (run it for real); sets the global CACHE_KEY so a later
# cache_save call can still record a real result for the same key.
CACHE_KEY=""
cache_try() {
  local name="$1" hit reused tv
  CACHE_KEY=""
  cache_enabled && is_cache_step "$name" || return 1
  tv="$(step_tool_versions "$name")" || return 1
  CACHE_KEY="$("$GATE_CACHE_PY" "$REPO_ROOT/scripts/gate_cache.py" key "$name" --repo "$REPO_ROOT" \
    --base-sha "$GATE_START_SHA" --tool-versions "$tv" 2>/dev/null)"
  [ -n "$CACHE_KEY" ] && [ "$CACHE_KEY" != UNDECLARED ] || { CACHE_KEY=""; return 1; }
  hit="$("$GATE_CACHE_PY" "$REPO_ROOT/scripts/gate_cache.py" lookup "$name" "$CACHE_KEY" 2>/dev/null)" \
    || return 1
  reused="${hit#HIT }"; reused="${reused%% *}"
  echo "  PASS (reused from $reused)"
  RESULTS+=("$(printf '%-20s %-5s reused from %s' "$name" PASS "$reused")")
  return 0
}

# cache_save <name> <status> <elapsed>: records a real PASS/FAIL once run_step has one, for a
# step cache_try actually computed a key for (CACHE_KEY non-empty); a no-op otherwise --
# caching off, a dirty tree, the step not cacheable, an unresolved tool version, an undeclared
# key, or a SKIP (scripts/gate_cache.py only ever stores PASS/FAIL).
cache_save() {
  local name="$1" status="$2" elapsed="$3"
  [ -n "$CACHE_KEY" ] || return 0
  { [ "$status" = PASS ] || [ "$status" = FAIL ]; } || return 0
  "$GATE_CACHE_PY" "$REPO_ROOT/scripts/gate_cache.py" record "$name" "$CACHE_KEY" "$status" \
    --sha "$GATE_START_SHA" --duration "$elapsed" >/dev/null 2>&1 || true
}

# --- runner -----------------------------------------------------------------------------

declare -a RESULTS=()
fail=0

run_step() {
  local name="$1" budget t0 rc status
  if is_k8s_step "$name"; then
    budget="$(k8s_step_budget "$name")"
    echo ""
    echo "== $name (budget ${budget}s) =="
    if cache_try "$name"; then LAST_STEP_STATUS=PASS; LAST_STEP_ELAPSED=0; return; fi
    t0=$SECONDS
    timeout -k 10 "$budget" bash "$SELF" --run-step "$name"
    rc=$?
    local elapsed=$((SECONDS - t0))
    case "$rc" in
      0) status=PASS ;;
      3) status=SKIP ;;
      124 | 137) status=FAIL; echo "  FAIL: exceeded the ${budget}s budget" ;;
      *) status=FAIL ;;
    esac
    [ "$status" = FAIL ] && fail=1
    echo "  $status (${elapsed}s)"
    RESULTS+=("$(printf '%-20s %-5s %5ss / %ss' "$name" "$status" "$elapsed" "$budget")")
    cache_save "$name" "$status" "$elapsed"
    LAST_STEP_STATUS="$status"; LAST_STEP_ELAPSED="$elapsed"
    return
  fi
  budget="$(step_field "$name" 3)"
  echo ""
  echo "== $name (budget ${budget}s) =="
  if cache_try "$name"; then LAST_STEP_STATUS=PASS; LAST_STEP_ELAPSED=0; return; fi
  t0=$SECONDS
  local need
  need="$(step_field "$name" 2)"
  if { [ "$need" = db ] || [ "$need" = seed ]; } && [ -n "$STACK_ERROR" ]; then
    echo "  FAIL: stack not available — $STACK_ERROR"
    rc=1
  elif [ "$need" = seed ] && [ -n "$SEED_ERROR" ]; then
    echo "  FAIL: gate seed not available — $SEED_ERROR"
    rc=1
  else
    timeout -k 10 "$budget" bash "$SELF" --run-step "$name"
    rc=$?
  fi
  local elapsed=$((SECONDS - t0))
  case "$rc" in
    0) status=PASS ;;
    3) status=SKIP ;;
    124 | 137) status=FAIL; echo "  FAIL: exceeded the ${budget}s budget" ;;
    *) status=FAIL ;;
  esac
  [ "$status" = FAIL ] && fail=1
  echo "  $status (${elapsed}s)"
  RESULTS+=("$(printf '%-20s %-5s %5ss / %ss' "$name" "$status" "$elapsed" "$budget")")
  cache_save "$name" "$status" "$elapsed"
  # Read by record_timing_trend_step (--timing-trend only) right after this call --
  # a plain global rather than a second return channel, same idiom CACHE_KEY already uses
  # above; harmless for every other mode, which never reads it.
  LAST_STEP_STATUS="$status"; LAST_STEP_ELAPSED="$elapsed"
}

usage() { sed -n '2,39p' "$SELF" | sed 's/^# \{0,1\}//'; }

main() {
  local mode=fast only="" arg exclude_timing=0 timing_check_target=""
  while [ $# -gt 0 ]; do
    arg="$1"
    case "$arg" in
      --run-step) shift; "step_$1"; return ;;
      --build-venv) shift; build_venv "$1"; return ;;
      --fast) mode=fast ;;
      --full) mode=full ;;
      --final) mode=final ;;
      --only) shift; mode=only; only="$only,${1:-}" ;;
      --only=*) mode=only; only="$only,${arg#--only=}" ;;
      --make-seed) mode=seed ;;
      --k8s) mode=k8s ;;
      --timing) mode=timing ;;
      --timing-trend) mode=timing-trend ;;
      --no-timing) exclude_timing=1 ;;
      --timing-status) mode=timing-status ;;
      --timing-check) shift; mode=timing-check; timing_check_target="${1:-}" ;;
      --cache) CACHE_MODE=1 ;;
      --no-cache) NO_CACHE_FLAG=1 ;;
      --list)
        echo "step             stack budget(s)"
        awk 'NF==3' <<<"$STEP_TABLE"
        echo ""
        echo "timing class (--timing runs only these; --full --no-timing skips them): $TIMING_STEPS"
        echo ""
        echo "--k8s step        budget(s)  (needs an already-running k3d cluster)"
        awk 'NF==2' <<<"$K8S_STEP_TABLE"
        echo ""
        echo "heavy-step cache (off by default; --cache reuses an unchanged step's last PASS, --no-cache always disables it; --full/--final --cache also drop the duplicate pytest step): $CACHE_STEPS"
        return 0 ;;
      -h | --help) usage; return 0 ;;
      *) echo "unknown argument: $arg" >&2; usage >&2; return 2 ;;
    esac
    shift
  done

  if [ "$mode" = timing-status ]; then
    print_timing_status
    return 0
  fi
  if [ "$mode" = timing-check ]; then
    timing_check "$timing_check_target"
    return $?
  fi

  # Native steps only ever see gate endpoints: the gate DB port (nothing listens there
  # until the gate project is up) and the gate's Ollama. Never the dev DB on 5432.
  export DATABASE_URL="postgresql+psycopg://$GATE_DB_USER@127.0.0.1:$GATE_DB_PORT/$GATE_DB_NAME"
  # T15.3.7/15-C2: the real, LOGIN-capable secrag_app URL is only known once stack_up has
  # applied db/roles.sql (ensure_roles_env's own SECRAG_APP_PASSWORD); this placeholder
  # (no password, same unreachable-until-stack-up shape as DATABASE_URL above) only matters
  # for `set -u` safety before that -- e2e_start_backend always runs after stack_up.
  export APP_DATABASE_URL="postgresql+psycopg://secrag_app@127.0.0.1:$GATE_DB_PORT/$GATE_DB_NAME"
  unset TEST_DATABASE_URL
  OLLAMA_HOST="$(resolve_ollama_host)"
  export OLLAMA_HOST

  local steps=() name
  case "$mode" in
    only)
      IFS=, read -ra steps <<<"${only#,}"
      for name in "${steps[@]}"; do
        is_step "$name" || { echo "unknown step: $name (see --list)" >&2; return 2; }
      done ;;
    *) mapfile -t steps < <(resolve_steps_for_mode "$mode" "$exclude_timing" "$(cache_flags_on && echo 1 || echo 0)") ;;
  esac
  case "$mode" in
    full | only | k8s | final | timing | timing-trend) export GATE_MODE="$mode" ;;
    *) export GATE_MODE=fast ;;
  esac
  [ "$exclude_timing" -eq 1 ] && [ "$mode" != full ] && [ "$mode" != final ] \
    && echo "note: --no-timing has no effect outside --full/--final" >&2
  # T15.10.6 (DEC-076): read by step_dormant -- --final is the only mode where "still
  # dormant" is a hard failure rather than a warning.
  if [ "$mode" = final ]; then export GATE_FINAL=1; else export GATE_FINAL=0; fi

  # --timing refuses to even start on a busy machine -- a false FAIL on a correct commit
  # costs the same long re-run as a real one, which is exactly what this mode exists to
  # avoid. Checked before anything else (venv resolve, stack up) so the refusal is fast.
  if [ "$mode" = timing ] && over_timing_load_threshold; then
    echo "FAIL: scripts/gate.sh --timing refuses to start -- 1-min load average ($(read_load_avg)) is above the GATE_TIMING_MAX_LOAD threshold ($GATE_TIMING_MAX_LOAD). Wait for the machine to go idle, or raise GATE_TIMING_MAX_LOAD if this is a deliberately busier box." >&2
    return 1
  fi
  # --timing-trend: same idea, but retries instead of a single refusal -- it runs
  # unattended right before a push to `main`, so a transient load spike should not need a
  # human to re-run it by hand. Exhausting every attempt is INCONCLUSIVE (exit 4), never a
  # PASS -- see timing_trend_wait_for_idle()'s own comment.
  if [ "$mode" = timing-trend ] && ! timing_trend_wait_for_idle; then
    return 4
  fi
  # --timing-trend runs the same two timing-class steps with FEWER repetitions than a real
  # `--timing`/`--full` run -- only the defaults below, never overriding a value the caller
  # (a test, or a deliberate one-off) already set in its own environment.
  if [ "$mode" = timing-trend ]; then
    : "${ERASURE_SCALE_EXTRA_ARGS:=--workers 2 --load-users 2 --big-users 1 --warmup 0.5 --cooldown 0.5}"
    : "${LATENCY_EXTRA_ARGS:=--runs 1}"
    export ERASURE_SCALE_EXTRA_ARGS LATENCY_EXTRA_ARGS
  fi

  echo "gate: mode=$mode, tree=$REPO_ROOT${REPO_ROOT:+ @ $(git rev-parse --short HEAD 2>/dev/null)}"
  check_ollama_num_parallel
  # The commit a --full PASS may vouch for: fixed now, re-checked before publishing.
  GATE_START_SHA="$(git rev-parse HEAD 2>/dev/null)"
  GATE_START_DIRTY=1
  [ -z "$(git status --porcelain 2>/dev/null)" ] && GATE_START_DIRTY=0
  local t0=$SECONDS v0=$SECONDS
  resolve_venv
  if [ -n "$VENV_ERROR" ]; then
    echo "  FAIL: $VENV_ERROR"
    fail=1
  fi
  RESULTS+=("$(printf '%-20s %-5s %5ss' venv-resolve "$([ -z "$VENV_ERROR" ] && echo PASS || echo FAIL)" "$((SECONDS - v0))")")

  if [ "$mode" = seed ]; then
    [ -z "$VENV_ERROR" ] || return 1
    make_seed
    return
  fi

  local needs_stack=0
  for name in "${steps[@]}"; do
    case "$(step_field "$name" 2)" in
      db) [ "$needs_stack" = 0 ] && needs_stack=db ;;
      seed) needs_stack=seed ;;
    esac
  done

  trap 'stack_down' EXIT
  trap 'exit 130' INT TERM
  if [ "$needs_stack" != 0 ]; then
    echo ""
    echo "== gate project: up → migrate → seed (budget ${STACK_BUDGET}s) =="
    local s0=$SECONDS
    stack_up "$([ "$needs_stack" = seed ] && echo 1 || echo 0)"
    [ -n "$STACK_ERROR$SEED_ERROR" ] && echo "  FAIL: $STACK_ERROR$SEED_ERROR"
    if [ "$needs_stack" = seed ] && [ -z "$STACK_ERROR" ] && ! ollama_reachable; then
      echo "  note: Ollama not reachable at $OLLAMA_HOST (eval will fail) — start it or set GATE_OLLAMA_HOST"
    fi
    if [ $((SECONDS - s0)) -gt "$STACK_BUDGET" ]; then
      echo "  FAIL: stack setup exceeded ${STACK_BUDGET}s"
      STACK_ERROR="${STACK_ERROR:-stack setup over budget}"
    fi
    local stack_status=PASS
    [ -n "$STACK_ERROR$SEED_ERROR" ] && { stack_status=FAIL; fail=1; }
    RESULTS+=("$(printf '%-20s %-5s %5ss / %ss' stack "$stack_status" "$((SECONDS - s0))" "$STACK_BUDGET")")
  fi

  local inconclusive=0 timing_flag_label="--timing"
  [ "$mode" = timing-trend ] && timing_flag_label="--timing-trend"
  for name in "${steps[@]}"; do
    # For --timing/--timing-trend, a load rise BETWEEN steps aborts the rest of the run as
    # INCONCLUSIVE rather than letting a now-busy machine produce false FAILs (or a false
    # trend regression, for --timing-trend) on the remaining steps. Checked before each
    # step, never mid-step (a single step's own elapsed time is its own problem to measure).
    if { [ "$mode" = timing ] || [ "$mode" = timing-trend ]; } \
      && [ "$inconclusive" -eq 0 ] && over_timing_load_threshold; then
      echo ""
      echo "INCONCLUSIVE: 1-min load average rose above $GATE_TIMING_MAX_LOAD before step '$name' -- aborting the rest of the $timing_flag_label lane. Never treated as a PASS." >&2
      inconclusive=1
    fi
    [ "$inconclusive" -eq 1 ] && break
    run_step "$name"
    if [ "$mode" = timing-trend ]; then
      record_timing_trend_step "$name" "$LAST_STEP_STATUS" "$LAST_STEP_ELAPSED"
    fi
    if [ "$mode" = timing ] || [ "$mode" = timing-trend ]; then
      # shellcheck disable=SC2015 # test-only hook, not a real error-handling chain
      [ "$GATE_TIMING_TEST_STEP_DELAY" != 0 ] 2>/dev/null && sleep "$GATE_TIMING_TEST_STEP_DELAY"
    fi
  done
  stack_down

  local total=$((SECONDS - t0))
  echo ""
  echo "============================================"
  printf '%s\n' "${RESULTS[@]}"
  echo "--------------------------------------------"
  echo "total ${total}s (mode $mode) @ $(git rev-parse HEAD 2>/dev/null)"
  if [ "$mode" = full ] && [ "$total" -gt "$FULL_TARGET_SECONDS" ]; then
    echo "WARNING: --full took ${total}s, over the ${FULL_TARGET_SECONDS}s target (X5)"
  fi
  if { [ "$mode" = timing ] || [ "$mode" = timing-trend ]; } && [ "$inconclusive" -eq 1 ]; then
    echo "GATE: INCONCLUSIVE — load rose mid-run; re-run $timing_flag_label once the machine is idle (never treated as PASS)"
    echo "============================================"
    [ "$mode" = timing ] && write_timing_state "$GATE_START_SHA" INCONCLUSIVE
    return 4
  fi
  # --timing-trend: a step's own regression (or functional failure) BLOCKS even
  # when every OTHER step passed -- $fail alone would miss a trend-only regression on an
  # otherwise-PASSing step, since record_timing_trend_step never touches $fail itself.
  if [ "$mode" = timing-trend ] && [ "$TREND_BLOCKED" -eq 1 ]; then
    fail=1
  fi
  if [ "$fail" -eq 0 ]; then
    echo "GATE: PASS"
  else
    echo "GATE: FAIL — see failures above (docs/DEFINITION_OF_DONE.md)"
  fi
  echo "============================================"
  if [ "$mode" = k8s ] && [ "$fail" -eq 0 ]; then
    mkdir -p "$GATE_STATE" 2>/dev/null
    { printf 'sha=%s\n' "$GATE_START_SHA"; printf 'at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"; } \
      >"$K8S_PASS_MARKER" 2>/dev/null \
      && echo "k8s-pass marker recorded for $GATE_START_SHA ($K8S_PASS_MARKER) -- .githooks/pre-push reads this"
  fi
  if [ "$mode" = timing ]; then
    write_timing_state "$GATE_START_SHA" "$([ "$fail" -eq 0 ] && echo PASS || echo FAIL)"
  fi
  publish_gate_status "$mode" "$fail" "$total"
  return "$fail"
}

# --- gate log (C8c, T11c.E1) -------------------------------------------------------------

# Re-entrant self-invocations (a step, the cached-venv builder, the F31 seed-file
# resolver) and purely informational flags never open their own log file: their output
# already lands in the top-level run's log (steps) or there is no run to record
# (--list/-h/--help).
case "${1:-}" in
  --run-step | --build-venv | --list | -h | --help)
    main "$@"
    exit $?
    ;;
  --timing-status | --timing-check)
    # Read-only queries against the state file -- never a gate run, so (like --list) they
    # never take the global gate lock or open a log file.
    main "$@"
    exit $?
    ;;
  --resolve-seed-files)
    shift
    resolve_seed_files_cli "$1"
    exit $?
    ;;
  --resolve-steps)
    # Test-only re-entrant entry point, same shape as --resolve-seed-files:
    # prints the step list a real run of `--full`/`--timing`/etc. would use, with no
    # stack/venv/lock/log needed -- lets a test prove "which steps does mode X run" without
    # actually running any of them. Third argument mirrors --cache's own effect (dropping the
    # duplicate pytest step for full/final) without needing a real cache store.
    shift
    resolve_steps_for_mode "$1" "${2:-0}" "${3:-0}"
    exit 0
    ;;
  --migrations-chain12)
    # Test-only re-entrant entry point (T13.20.8), same shape as --resolve-seed-files:
    # exercises migrations_chain12() directly, no Docker/DB/lock/log needed.
    migrations_chain12
    exit 0
    ;;
  --check-replicas-preflight)
    # Test-only re-entrant entry point (gaps-ops), same shape as --resolve-seed-files:
    # exercises gate_check_replicas_preflight() directly on a plain YAML fixture file, no
    # kustomize/kubeconform/kube-linter/Docker/lock/log needed.
    shift
    gate_check_replicas_preflight "$1" "${2:-overlay}"
    exit $?
    ;;
  --render-overlay-or-fail)
    # Test-only re-entrant entry point (DA-gaps-ops-1), same shape as --check-replicas-
    # preflight: exercises gate_render_overlay_or_fail() directly against a stubbed
    # `kustomize` on PATH, no real deploy/k8s/overlays tree or kubeconform/kube-linter needed.
    shift
    gate_render_overlay_or_fail "$1" "$2" "${3:-overlay}"
    exit $?
    ;;
  --k8s-wait-cnpg-healthy)
    # Test-only re-entrant entry point (F112, k8s-tooling-fix): exercises
    # k8s_wait_cnpg_healthy_before_drill() directly against a stubbed `kubectl` on PATH, no
    # cluster/lock/log needed. K8S_CHAOS_HEALTHY_WAIT_TIMEOUT/_POLL (env) let a test shrink the
    # real 300s/5s bounds so the FAIL path does not take 5 minutes to prove.
    k8s_wait_cnpg_healthy_before_drill
    exit $?
    ;;
  --ensure-e2e-env-for-test)
    # Test-only re-entrant entry point, same shape as --migrations-chain12: exercises
    # ensure_e2e_env()'s stale-cache detection directly against a throwaway $GATE_STATE, no
    # Docker/DB/lock/log/real e2e stack needed. Prints REUSED/REGENERATED (by comparing the
    # file's content before and after -- mtime has only 1s resolution, too coarse for a run
    # that completes within the same second) then the key names it ends up with, one per
    # line — never a value.
    before_content="$(cat "$E2E_ENV" 2>/dev/null || true)"
    ensure_e2e_env || exit 1
    after_content="$(cat "$E2E_ENV" 2>/dev/null || true)"
    if [ -n "$before_content" ] && [ "$before_content" = "$after_content" ]; then
      echo "ENSURE_E2E_ENV=REUSED"
    else
      echo "ENSURE_E2E_ENV=REGENERATED"
    fi
    cut -d= -f1 "$E2E_ENV" | grep -v '^#' | sort
    exit 0
    ;;
  --append-timing-trend-history)
    # Test-only re-entrant entry point, same shape as --resolve-seed-files: exercises
    # append_timing_trend_history() directly (its own flock, tmp-file-then-rename), with no
    # stack/gate-lock/log needed -- lets a test spawn several concurrent appends cheaply to
    # prove no interleaved/lost line, without a real (~5 min) --timing-trend run.
    shift
    append_timing_trend_history "$1"
    exit 0
    ;;
esac

# Every real run (fast/full/only/seed, incl. the pre-push path) takes the global gate lock
# first (T13.14.4) -- re-entrant self-invocations and informational flags above never do.
acquire_gate_lock "${1:-fast}" || exit 1

GATE_LOG_DIR="${GATE_LOG_DIR:-$HOME/secrag-gate-logs}"
# DA-E-2: the directory and every log file are private (0700 / 0600) -- a local umask for
# just these two creations, never changing the umask `main "$@"` itself runs under. A
# pre-existing, looser-permissioned directory/file (e.g. from before this check existed) is
# tightened defensively on every run too.
(umask 077 && mkdir -p "$GATE_LOG_DIR") 2>/dev/null
chmod 700 "$GATE_LOG_DIR" 2>/dev/null || true
if [ -w "$GATE_LOG_DIR" ]; then
  GATE_LOG_FILE="$GATE_LOG_DIR/gate-$(date -u +%Y%m%dT%H%M%SZ)-$$.log"
  (umask 077 && : >"$GATE_LOG_FILE") 2>/dev/null
  chmod 600 "$GATE_LOG_FILE" 2>/dev/null || true
  main "$@" 2>&1 | tee "$GATE_LOG_FILE"
  gate_rc="${PIPESTATUS[0]}"
  echo "gate log: $GATE_LOG_FILE" >&2
  exit "$gate_rc"
fi
echo "gate log: $GATE_LOG_DIR is not writable -- continuing without a log file" >&2
main "$@"
