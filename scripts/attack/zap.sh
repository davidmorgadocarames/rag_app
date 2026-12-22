#!/usr/bin/env bash
# scripts/attack/zap.sh <target_url> [extra zap-full-scan.py args...]
#
# OWASP ZAP full + active scan against an allow-listed target (T22.0.2/T22.0.3). Different mode
# from `scripts/gate.sh`'s own `step_zap-baseline` (passive only, runs on every `--full`) — this
# is the active attack-lab tool, never wired into the gate. Same pinned image as the gate's
# baseline scan (already vetted/digest-pinned there): reusing it here keeps one tool version
# for the whole project instead of a second, independently-drifting pin.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source lib/common.sh

ZAP_IMAGE="ghcr.io/zaproxy/zaproxy@sha256:5ccfff9a411743ab2615136a2edd7416bec9ce41572fa94e935df38c14adb2b6"

target="${1:?usage: zap.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/zap"
mkdir -p "$out_dir"

attack_maybe_run "zap-full-scan" \
  docker run --rm -v "$out_dir:/zap/wrk/:rw" "$ZAP_IMAGE" \
  zap-full-scan.py -t "$target" -J report.json -I "$@"

printf '%s\n' "$out_dir/report.json"
