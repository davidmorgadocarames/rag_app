#!/usr/bin/env bash
# scripts/attack/juiceshop_calibration.sh <juiceshop_base_url>
#
# Runs ZAP, Nuclei, Dalfox and sqlmap against the Juice Shop positive
# control and keeps a result table (RoE §1: Juice Shop is calibration-only, never a real
# finding against our app). Done when each of the 4 tools finds >= 1 known Juice Shop issue —
# this script runs them and renders the table; a human/independent reviewer reads the table
# against Juice Shop's own published vulnerability list to confirm the >= 1 match (no automated
# "is this a known Juice Shop bug" oracle exists, so the check itself stays manual by design).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

target="${1:?usage: juiceshop_calibration.sh <juiceshop_base_url>}"
# Juice Shop lives on its OWN isolated network (compose.juiceshop.yml's
# secrag_attack_juiceshop_net), never secrag_attack_net (the secrag-attack target's network) —
# every tool wrapper this script calls now joins --network "$ATTACK_NETWORK" (T22: network
# reach), so this must point at Juice Shop's network, not the default.
export ATTACK_NETWORK="${ATTACK_NETWORK:-secrag_attack_juiceshop_net}"
attack_roe_guard "$target"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

table="$run_dir/juiceshop_calibration.md"
{
  echo "# Juice Shop calibration — $run_dir"
  echo
  echo "| Tool | Output | >= 1 known issue found (fill in by hand/DA) |"
  echo "|---|---|---|"
} >"$table"

run_tool() {
  local name="$1" out
  shift
  out="$("$@" 2>&1)" || true
  printf '| %s | %s | TODO |\n' "$name" "${out##*$'\n'}" >>"$table"
}

run_tool zap ./zap.sh "$target"
run_tool nuclei ./nuclei.sh "$target"
run_tool dalfox ./dalfox.sh "$target"
run_tool sqlmap ./sqlmap.sh "$target"

echo "calibration table: $table"
