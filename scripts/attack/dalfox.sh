#!/usr/bin/env bash
# scripts/attack/dalfox.sh <target_url> [extra dalfox args...]
#
# Dalfox XSS scan against an allow-listed target (T22.0.2/T22.0.3). Used later (T22.2.1) against
# every rendering path (chat Markdown, artifact viewer, verify/reset pages, admin panel) — this
# wrapper is generic so the same invocation serves both that and the Juice Shop calibration run.
#
# Digest pin PENDING (security-lab/images.lock) — see nuclei.sh's header note; same deferral.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source lib/common.sh

DALFOX_IMAGE="${DALFOX_IMAGE:-hahwul/dalfox:latest}"

target="${1:?usage: dalfox.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/dalfox"
mkdir -p "$out_dir"

attack_maybe_run "dalfox" \
  docker run --rm -v "$out_dir:/out:rw" "$DALFOX_IMAGE" \
  url "$target" --format json -o /out/findings.json "$@"

printf '%s\n' "$out_dir/findings.json"
