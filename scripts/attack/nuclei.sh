#!/usr/bin/env bash
# scripts/attack/nuclei.sh <target_url> [extra nuclei args...]
#
# projectdiscovery/nuclei against an allow-listed target (T22.0.2/T22.0.3). Our own templates
# (none yet — T22.3.3 fixes grow `security/nuclei/` as regression checks) are added with
# `-t /zap/wrk/templates` once that directory exists; until then this runs nuclei's default
# community templates only.
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred by the no-PC-load rule for tonight's block — see the block
# report's "Pending heavy runs". DRY_RUN=1 still exercises the full argument path without it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
source lib/common.sh

NUCLEI_IMAGE="${NUCLEI_IMAGE:-projectdiscovery/nuclei:latest}"

target="${1:?usage: nuclei.sh <target_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/nuclei"
mkdir -p "$out_dir"

attack_maybe_run "nuclei" \
  docker run --rm -v "$out_dir:/out:rw" "$NUCLEI_IMAGE" \
  -u "$target" -jsonl -o /out/findings.jsonl "$@"

printf '%s\n' "$out_dir/findings.jsonl"
