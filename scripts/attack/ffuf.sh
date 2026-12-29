#!/usr/bin/env bash
# scripts/attack/ffuf.sh <target_url> <wordlist_path> [extra ffuf args...]
#
# ffuf content/endpoint discovery against an allow-listed target. MIT
# (security-lab/LICENSES.md). `<wordlist_path>` is mounted read-only — never baked into the
# image, never committed under this repo (RoE §5: nothing produced/consumed here is shipped).
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode. DRY_RUN (the default) still exercises
# the full argument path without it; attack_require_pinned_image below refuses an actual live
# run (DRY_RUN=0) until the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

FFUF_IMAGE="${FFUF_IMAGE:-ghcr.io/ffuf/ffuf:latest}"

target="${1:?usage: ffuf.sh <target_url> <wordlist_path> [extra args...]}"
wordlist="${2:?usage: ffuf.sh <target_url> <wordlist_path> [extra args...]}"
shift 2 || true

attack_roe_guard "$target"
attack_require_pinned_image "$FFUF_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/ffuf"
mkdir -p "$out_dir"
container_name="secrag-attack-ffuf-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "ffuf" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" -v "$wordlist:/wordlist.txt:ro" "$FFUF_IMAGE" \
  -u "${target%/}/FUZZ" -w /wordlist.txt -of json -o /out/report.json "$@"

printf '%s\n' "$out_dir/report.json"
