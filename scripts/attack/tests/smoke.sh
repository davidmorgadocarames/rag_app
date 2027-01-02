#!/usr/bin/env bash
# scripts/attack/tests/smoke.sh — light check, run directly: no Docker, no network,
# DRY_RUN=1 for every wrapper. Proves the argument-building/RoE-guard/results-dir path without
# the tool image or a live target. This is NOT the full gate contract (`pytest (wrappers)`)
# — that one additionally runs these through the backend/tests pytest
# harness once the gate's venv is warmed; this script is a lighter-weight proxy for
# it (see this block's own report for the pending list).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

fail=0
assert_contains() {
  local haystack="$1" needle="$2" what="$3"
  if [[ "$haystack" != *"$needle"* ]]; then
    echo "FAIL ($what): expected to find '$needle'" >&2
    echo "--- actual output ---" >&2
    echo "$haystack" >&2
    fail=1
  else
    echo "ok: $what"
  fi
}

export RUN_ID="smoke-$$"
export DRY_RUN=1

out="$(./zap.sh http://localhost:13000/ 2>&1)"
assert_contains "$out" "zap-full-scan.py -t http://localhost:13000/" "zap.sh dry-run builds the right command"

out="$(./nuclei.sh http://127.0.0.1:18000/ 2>&1)"
assert_contains "$out" "-u http://127.0.0.1:18000/" "nuclei.sh dry-run builds the right command"

# T22 (network reach): every tool joins secrag_attack_net, never localhost/host.docker.internal.
out="$(./nuclei.sh http://secrag-attack-backend:8000/ 2>&1)"
assert_contains "$out" "--network secrag_attack_net" "nuclei.sh joins the attack network"
out="$(./wapiti.sh http://secrag-attack-backend:8000/ 2>&1)"
assert_contains "$out" "--network secrag_attack_net" "wapiti.sh joins the attack network"
out="$(./nikto.sh http://secrag-attack-backend:8000/ 2>&1)"
assert_contains "$out" "-h http://secrag-attack-backend:8000/" "nikto.sh dry-run builds the right command"
out="$(./schemathesis.sh http://secrag-attack-backend:8000/openapi.json 2>&1)"
assert_contains "$out" "run http://secrag-attack-backend:8000/openapi.json" "schemathesis.sh dry-run builds the right command"
out="$(./garak.sh http://secrag-attack-ollama:11434 2>&1)"
assert_contains "$out" "--model_type rest" "garak.sh dry-run builds the right command"

out="$(./dalfox.sh http://secrag-attack-backend:8000/ 2>&1)"
assert_contains "$out" "url http://secrag-attack-backend:8000/" "dalfox.sh dry-run builds the right command"

out="$(./sqlmap.sh http://localhost:18000/api/x 2>&1)"
assert_contains "$out" "--level 3 --risk 1" "sqlmap.sh dry-run always hard-codes --level 3 --risk 1"

# RoE guard refuses an out-of-scope target (no DRY_RUN needed -- the guard runs before DRY_RUN
# would even matter, and must reject before any command is built).
set +e
out="$(DRY_RUN=1 ./nuclei.sh https://example.com/ 2>&1)"
rc=$?
set -e
if [[ $rc -eq 0 ]]; then
  echo "FAIL: nuclei.sh accepted an out-of-scope target (https://example.com/)" >&2
  fail=1
else
  assert_contains "$out" "not in docs/security/PENTEST_ROE.md" "RoE guard refuses an out-of-scope target"
fi

# RoE guard refuses the DEV STACK'S OWN ports on localhost/127.0.0.1 (fix round: the old
# pattern accepted ANY port there) -- a real easy-to-make mistake, not just a public hostname.
for dev_target in "http://localhost:8000/" "http://localhost:3000/" "http://localhost:5432/" "http://127.0.0.1:8000/"; do
  set +e
  out="$(DRY_RUN=1 ./nuclei.sh "$dev_target" 2>&1)"
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    echo "FAIL: nuclei.sh accepted the dev stack's own target ($dev_target)" >&2
    fail=1
  else
    assert_contains "$out" "not in docs/security/PENTEST_ROE.md" "RoE guard refuses the dev stack's own $dev_target"
  fi
done

# Kill switch: once KILL exists under the run dir, the wrapper refuses even an in-scope target.
run_dir="$HOME/secrag-attack-results/$RUN_ID"
mkdir -p "$run_dir"
touch "$run_dir/KILL"
set +e
out="$(DRY_RUN=1 ./nuclei.sh http://localhost:13000/ 2>&1)"
rc=$?
set -e
if [[ $rc -eq 0 ]]; then
  echo "FAIL: nuclei.sh ran past an engaged kill switch" >&2
  fail=1
else
  assert_contains "$out" "kill switch engaged" "kill switch stops a wrapper mid-scope"
fi
rm -rf "$run_dir"

# DRY_RUN is unset entirely (the real-world "forgotten var" case) -- must STILL
# only print, never attempt a real docker run.
out="$(env -u DRY_RUN RUN_ID="$RUN_ID" ./nuclei.sh http://127.0.0.1:18000/ 2>&1)"
assert_contains "$out" "DRY_RUN nuclei:" "unset DRY_RUN defaults safe (dry-run, not live)"

# DRY_RUN=0 (live) against an UNPINNED image (nuclei has no @sha256: yet) must
# refuse before any docker invocation -- safe to actually set DRY_RUN=0 here because the
# refusal happens first (never reaches `docker run`).
set +e
out="$(DRY_RUN=0 ./nuclei.sh http://127.0.0.1:18000/ 2>&1)"
rc=$?
set -e
if [[ $rc -eq 0 ]]; then
  echo "FAIL: nuclei.sh went live with an unpinned image" >&2
  fail=1
else
  assert_contains "$out" "is not pinned by digest" "unpinned image refuses a live run (DRY_RUN=0)"
fi

# attack_poll_kill_switch's own polling loop, tested generically (no docker): a
# background `sleep` stands in for "the tool container is still running"; touching KILL mid-run
# must make the on-kill command fire and the process die well before its own timeout.
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh
poll_run_dir="$HOME/secrag-attack-results/$RUN_ID-poll"
mkdir -p "$poll_run_dir"
sleep 30 &
sleep_pid=$!
attack_poll_kill_switch "$poll_run_dir" "$sleep_pid" kill -TERM "$sleep_pid" &
watcher_pid=$!
sleep 0.5
touch "$poll_run_dir/KILL"
wait "$watcher_pid" 2>/dev/null || true
sleep 0.5
if kill -0 "$sleep_pid" 2>/dev/null; then
  echo "FAIL: attack_poll_kill_switch did not stop the watched process after KILL appeared" >&2
  kill -9 "$sleep_pid" 2>/dev/null || true
  fail=1
else
  echo "ok: attack_poll_kill_switch stops the watched process once KILL appears mid-run"
fi
rm -rf "$poll_run_dir"

./check_btf.sh >/dev/null && echo "ok: check_btf.sh runs cleanly (informational, host-dependent result)"

if [[ "$fail" -eq 0 ]]; then
  echo "smoke.sh: all checks passed"
else
  echo "smoke.sh: FAILURES ABOVE"
  exit 1
fi
