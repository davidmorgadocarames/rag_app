#!/usr/bin/env bash
# scripts/attack/schemathesis.sh <openapi_schema_url> [extra schemathesis args...]
#
# Schemathesis property-based API fuzzing against an allow-listed OpenAPI schema URL. MIT
# (security-lab/LICENSES.md).
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode. DRY_RUN (the default) still exercises
# the full argument path without it; attack_require_pinned_image below refuses an actual live
# run (DRY_RUN=0) until the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

SCHEMATHESIS_IMAGE="${SCHEMATHESIS_IMAGE:-schemathesis/schemathesis:latest}"

target="${1:?usage: schemathesis.sh <openapi_schema_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$SCHEMATHESIS_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/schemathesis"
mkdir -p "$out_dir"
container_name="secrag-attack-schemathesis-${RUN_ID:-$$}"

attack_run_with_kill_watch "$run_dir" "$container_name" "schemathesis" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" "$SCHEMATHESIS_IMAGE" \
  run "$target" --checks all --report=/out/report.junit.xml "$@"

printf '%s\n' "$out_dir/report.junit.xml"
