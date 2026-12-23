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
# wrapper it calls.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

target="${1:?usage: campaign.sh <target_url>}"

attack_roe_guard "$target"
export RUN_ID="${RUN_ID:-campaign-$(date -u +%Y%m%dT%H%M%SZ)}"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

campaign_step() {
  local description="$1"
  shift
  attack_kill_switch_check "$run_dir"
  echo "campaign: $description" >&2
  "$@"
}

campaign_step "create lab accounts" ./accounts.sh create "$target"
campaign_step "ZAP active scan" ./zap.sh "$target"
campaign_step "nuclei scan" ./nuclei.sh "$target"
campaign_step "dalfox XSS scan" ./dalfox.sh "$target"
campaign_step "sqlmap scan" ./sqlmap.sh "$target"
campaign_step "erase lab accounts" ./accounts.sh erase "$target"

printf 'campaign finished: %s\n' "$run_dir"
