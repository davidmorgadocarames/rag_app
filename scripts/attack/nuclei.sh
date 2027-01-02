#!/usr/bin/env bash
# scripts/attack/nuclei.sh <target_url> [extra nuclei args...]
#
# projectdiscovery/nuclei against an allow-listed target. Our own templates
# (none yet — a later fix round grows `security/nuclei/` as regression checks) are added with
# `-t /zap/wrk/templates` once that directory exists; until then this runs nuclei's default
# community templates only.
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode — see this block's own report for the
# pending list. DRY_RUN (the default) still exercises the full argument path
# without it; attack_require_pinned_image below refuses an actual live run (DRY_RUN=0) until
# the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

NUCLEI_IMAGE="${NUCLEI_IMAGE:-projectdiscovery/nuclei:latest}"

target="${1:?usage: nuclei.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$NUCLEI_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/nuclei"
mkdir -p "$out_dir"
container_name="secrag-attack-nuclei-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "nuclei" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$NUCLEI_IMAGE" \
  -u "$target" -jsonl -o /out/findings.jsonl "$@"

printf '%s\n' "$out_dir/findings.jsonl"
