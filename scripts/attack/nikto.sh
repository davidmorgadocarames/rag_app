#!/usr/bin/env bash
# scripts/attack/nikto.sh <target_url> [extra nikto args...]
#
# Nikto web server scan against an allow-listed target. GPL v2 (security-lab/LICENSES.md) —
# run read-only as an unmodified upstream image, never redistributed/modified by this repo.
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode. DRY_RUN (the default) still exercises
# the full argument path without it; attack_require_pinned_image below refuses an actual live
# run (DRY_RUN=0) until the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

NIKTO_IMAGE="${NIKTO_IMAGE:-frapsoft/nikto:latest}"

target="${1:?usage: nikto.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$NIKTO_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/nikto"
mkdir -p "$out_dir"
container_name="secrag-attack-nikto-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "nikto" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$NIKTO_IMAGE" \
  -h "$target" -Format json -o /out/report.json "$@"

printf '%s\n' "$out_dir/report.json"
