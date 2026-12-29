#!/usr/bin/env bash
# scripts/attack/sqlmap.sh <target_url> [extra sqlmap args...]
#
# sqlmap against an allow-listed JSON endpoint. `--level 3 --risk 1` and no
# destructive tamper script are HARD-CODED, never overridable positionally, matching
# PENTEST_ROE.md §6 ("sqlmap never uses destructive tamper
# scripts") — extra args may only ADD flags after these, never replace them.
#
# Digest pin PENDING (security-lab/images.lock) — see nuclei.sh's header note; same deferral.
# attack_require_pinned_image refuses an actual live run (DRY_RUN=0) until it is resolved.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

SQLMAP_IMAGE="${SQLMAP_IMAGE:-paoloo/sqlmap:latest}"

target="${1:?usage: sqlmap.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$SQLMAP_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/sqlmap"
mkdir -p "$out_dir"
container_name="secrag-attack-sqlmap-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "sqlmap" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$SQLMAP_IMAGE" \
  -u "$target" --batch --level 3 --risk 1 --output-dir=/out "$@"

printf '%s\n' "$out_dir"
