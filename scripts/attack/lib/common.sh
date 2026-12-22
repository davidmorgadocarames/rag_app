#!/usr/bin/env bash
# scripts/attack/lib/common.sh — shared helpers for every scripts/attack/*.sh wrapper
# (T22.0.2, block 22-A). Sourced, never executed directly:
#   source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
#
# Every wrapper follows the same shape: resolve a per-run results directory, refuse to touch
# anything outside docs/security/PENTEST_ROE.md §1's target allow-list, honour the kill switch
# (RoE §4), then either print the command it would run (DRY_RUN=1) or run it for real.
set -euo pipefail

# ROE §1 allow-list: hostnames/URLs a wrapper may ever point at. Local targets only — Azure
# passive scans are a separate, user-agreed window and are never driven by these wrappers.
ATTACK_ALLOWED_TARGET_PATTERNS=(
  '^https?://(localhost|127\.0\.0\.1)(:[0-9]+)?(/.*)?$'
  '^https?://secrag-attack[-_a-z0-9]*(:[0-9]+)?(/.*)?$'
  '^https?://juice-?shop[-_a-z0-9]*(:[0-9]+)?(/.*)?$'
)

# attack_run_dir — one directory per run, outside the repo (RoE §5: raw output never committed).
#   RUN_ID defaults to a timestamp; callers may set it to group several tools under one run.
attack_run_dir() {
  local base="${SECRAG_ATTACK_RESULTS_DIR:-$HOME/secrag-attack-results}"
  local run_id="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
  local dir="$base/$run_id"
  mkdir -p "$dir"
  printf '%s\n' "$dir"
}

# attack_kill_switch_check <run_dir> — RoE §4: a KILL file (any content, only its existence
# matters) anywhere under the run directory stops the wrapper immediately.
attack_kill_switch_check() {
  local run_dir="$1"
  if [[ -e "$run_dir/KILL" ]]; then
    echo "scripts/attack: kill switch engaged ($run_dir/KILL exists) — stopping" >&2
    return 1
  fi
}

# attack_roe_guard <target_url> — RoE §1: refuses any target not matching the allow-list above.
# Never warns-and-continues: a rejected target means the wrapper does not start.
attack_roe_guard() {
  local target="${1:?attack_roe_guard: target URL required}"
  local pattern
  for pattern in "${ATTACK_ALLOWED_TARGET_PATTERNS[@]}"; do
    if [[ "$target" =~ $pattern ]]; then
      return 0
    fi
  done
  echo "scripts/attack: target '$target' is not in docs/security/PENTEST_ROE.md §1's allow-list — refusing" >&2
  return 1
}

# attack_maybe_run <description> <cmd...> — DRY_RUN=1 prints the command (one line, shell-quoted)
# instead of running it; anything else runs it for real. Every wrapper routes its final docker
# invocation through this so tests can exercise the whole argument-building path without Docker.
attack_maybe_run() {
  local description="$1"
  shift
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    printf 'DRY_RUN %s:' "$description"
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}
