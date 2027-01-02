#!/usr/bin/env bash
# scripts/attack/wapiti.sh <target_url> [extra wapiti args...]
#
# Wapiti web vulnerability scan against an allow-listed target. GPL v2 (security-lab/LICENSES.md)
# — run read-only as an unmodified upstream image, never redistributed/modified by this repo.
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode. DRY_RUN (the default) still exercises
# the full argument path without it; attack_require_pinned_image below refuses an actual live
# run (DRY_RUN=0) until the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

WAPITI_IMAGE="${WAPITI_IMAGE:-cyberwatch/wapiti:latest}"

target="${1:?usage: wapiti.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$WAPITI_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/wapiti"
mkdir -p "$out_dir"
container_name="secrag-attack-wapiti-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "wapiti" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$WAPITI_IMAGE" \
  -u "$target" -f json -o /out/report.json "$@"

printf '%s\n' "$out_dir/report.json"
