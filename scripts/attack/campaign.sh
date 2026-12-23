#!/usr/bin/env bash
# scripts/attack/campaign.sh <target_url>
#
# Chains the existing per-tool wrappers into one local attack campaign: creates the lab's
# test accounts, runs the active scanners against the target, then erases the accounts again
# -- the one command a later promotion that changes auth, rendering or routes should run
# first. Glue over tools that already exist: no new scanning logic lives here, and RoE
# enforcement is not duplicated -- every step still goes through its own wrapper's
# attack_roe_guard/attack_require_pinned_image checks; this script adds one more check up
# front (so a bad target fails before any account is even created) and stops BETWEEN steps
# the moment the kill switch appears, sharing one results directory (RUN_ID) across every
# wrapper it calls. An EXIT trap erases the lab accounts on any early exit (a failed scanner,
# or the kill switch between steps) so they are never left behind just because a later step
# failed -- RoE §5's "erased by the wrapper at the end of the run" promise holds even then. The
# one exception is the kill switch itself: cleanup prints the manual erase command instead of
# running anything, since the switch means "stop everything now", including the erase call.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

target="${1:?usage: campaign.sh <target_url>}"

attack_roe_guard "$target"
export RUN_ID="${RUN_ID:-campaign-$(date -u +%Y%m%dT%H%M%SZ)}"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

accounts_created=0

cleanup_on_exit() {
  local rc=$?
  if [[ "$accounts_created" == "1" ]]; then
    if [[ -e "$run_dir/KILL" ]]; then
      echo "campaign: kill switch engaged -- lab accounts were NOT auto-erased; erase them manually with: RUN_ID=$RUN_ID $(pwd)/accounts.sh erase $target" >&2
    else
      echo "campaign: early exit (rc=$rc) -- erasing lab accounts before exiting" >&2
      if ! ./accounts.sh erase "$target"; then
        echo "campaign: cleanup erase itself failed -- erase manually with: RUN_ID=$RUN_ID $(pwd)/accounts.sh erase $target" >&2
      fi
    fi
  fi
  exit "$rc"
}
trap cleanup_on_exit EXIT

campaign_step() {
  local description="$1"
  shift
  attack_kill_switch_check "$run_dir"
  echo "campaign: $description" >&2
  "$@"
}

campaign_step "create lab accounts" ./accounts.sh create "$target"
accounts_created=1
campaign_step "ZAP active scan" ./zap.sh "$target"
campaign_step "nuclei scan" ./nuclei.sh "$target"
campaign_step "dalfox XSS scan" ./dalfox.sh "$target"
campaign_step "sqlmap scan" ./sqlmap.sh "$target"
campaign_step "erase lab accounts" ./accounts.sh erase "$target"
accounts_created=0

printf 'campaign finished: %s\n' "$run_dir"
