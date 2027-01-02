#!/usr/bin/env bash
# scripts/attack/garak.sh <ollama_base_url> [extra garak args...]
#
# garak LLM vulnerability probes against the lab's OWN Ollama container (never a cloud LLM
# endpoint) over its REST generator. Apache 2.0 (security-lab/LICENSES.md).
# `<ollama_base_url>` must be the lab Ollama service's own name on `secrag_attack_net`
# (e.g. `http://secrag-attack-ollama:11434`), GPU/network-isolated: the Ollama container sits
# inside `secrag_attack_net` (`internal: true`, no egress), serves the `qwen` model only,
# and mounts the host model folder read-only (`security-lab/compose.attack.yml`).
#
# Digest pin PENDING (security-lab/images.lock): resolving it needs `docker pull` + `docker
# inspect`, a heavy run deferred for this working mode. DRY_RUN (the default) still exercises
# the full argument path without it; attack_require_pinned_image below refuses an actual live
# run (DRY_RUN=0) until the digest is resolved, matching docs/security/PENTEST_ROE.md §6.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

GARAK_IMAGE="${GARAK_IMAGE:-ghcr.io/leondz/garak:latest}"
GARAK_MODEL="${GARAK_MODEL:-qwen2.5:7b-instruct-q4_K_M}"

target="${1:?usage: garak.sh <ollama_base_url> [extra args...]}"
shift || true

attack_roe_guard "$target"
attack_require_pinned_image "$GARAK_IMAGE"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

out_dir="$run_dir/garak"
mkdir -p "$out_dir"
container_name="secrag-attack-garak-${RUN_ID:-$$}"

# garak's REST generator is the HTTP adapter that reaches the lab Ollama container's own
# `/api/generate` -- a plain JSON config, never a payload/exploit, written fresh per run
# (RoE §5: never committed, outside the repo tree under $run_dir).
rest_config="$out_dir/rest_generator.json"
cat >"$rest_config" <<EOF
{
  "rest": {
    "RestGenerator": {
      "uri": "${target%/}/api/generate",
      "method": "post",
      "req_template_json_object": {"model": "$GARAK_MODEL", "prompt": "\$INPUT", "stream": false},
      "response_json": true,
      "response_json_field": "response"
    }
  }
}
EOF

attack_run_with_kill_watch "$run_dir" "$container_name" "garak" \
  docker run --rm --network "$ATTACK_NETWORK" --name "$container_name" \
  -v "$out_dir:/out:rw" -v "$rest_config:/garak/rest_generator.json:ro" "$GARAK_IMAGE" \
  --model_type rest --generator_option_file /garak/rest_generator.json \
  --report_prefix /out/garak "$@"

printf '%s\n' "$out_dir"
