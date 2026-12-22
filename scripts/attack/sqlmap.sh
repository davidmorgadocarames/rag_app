#!/usr/bin/env bash
# scripts/attack/sqlmap.sh <target_url> [extra sqlmap args...]
#
# sqlmap against an allow-listed JSON endpoint (T22.0.2/T22.0.3). `--level 3 --risk 1` and no
# destructive tamper script are HARD-CODED, never overridable positionally, matching
# PHASE_TASKS.md T22.2.2 and PENTEST_ROE.md §6 ("sqlmap never uses destructive tamper
# scripts") — extra args may only ADD flags after these, never replace them.
#
# Digest pin PENDING (security-lab/images.lock) — see nuclei.sh's header note; same deferral.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source lib/common.sh

SQLMAP_IMAGE="${SQLMAP_IMAGE:-paoloo/sqlmap:latest}"

target="${1:?usage: sqlmap.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/sqlmap"
mkdir -p "$out_dir"

attack_maybe_run "sqlmap" \
  docker run --rm -v "$out_dir:/out:rw" "$SQLMAP_IMAGE" \
  -u "$target" --batch --level 3 --risk 1 --output-dir=/out "$@"

printf '%s\n' "$out_dir"
