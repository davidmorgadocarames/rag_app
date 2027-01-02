#!/usr/bin/env bash
# scripts/attack/dalfox.sh <target_url> [extra dalfox args...]
#
# Dalfox XSS scan against an allow-listed target. Used later against
# every rendering path (chat Markdown, artifact viewer, verify/reset pages, admin panel) — this
# wrapper is generic so the same invocation serves both that and the Juice Shop calibration run.
#
# Digest pin PENDING (security-lab/images.lock) — see nuclei.sh's header note; same deferral.
# attack_require_pinned_image refuses an actual live run (DRY_RUN=0) until it is resolved.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

DALFOX_IMAGE="${DALFOX_IMAGE:-hahwul/dalfox:latest}"

target="${1:?usage: dalfox.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$DALFOX_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/dalfox"
mkdir -p "$out_dir"
container_name="secrag-attack-dalfox-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "dalfox" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$DALFOX_IMAGE" \
  url "$target" --format json -o /out/findings.json "$@"

printf '%s\n' "$out_dir/findings.json"
