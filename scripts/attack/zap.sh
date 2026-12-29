#!/usr/bin/env bash
# scripts/attack/zap.sh <target_url> [extra zap-full-scan.py args...]
#
# OWASP ZAP full + active scan against an allow-listed target. Different mode
# from `scripts/gate.sh`'s own `step_zap-baseline` (passive only, runs on every `--full`) — this
# is the active attack-lab tool, never wired into the gate. Same pinned image as the gate's
# baseline scan (already vetted/digest-pinned there): reusing it here keeps one tool version
# for the whole project instead of a second, independently-drifting pin.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:5ccfff9a411743ab2615136a2edd7416bec9ce41572fa94e935df38c14adb2b6"

target="${1:?usage: zap.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$ZAP_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/zap"
mkdir -p "$out_dir"
container_name="secrag-attack-zap-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "zap-full-scan" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/zap/wrk/:rw" "$ZAP_IMAGE" \
  zap-full-scan.py -t "$target" -J report.json -I "$@"

printf '%s\n' "$out_dir/report.json"
