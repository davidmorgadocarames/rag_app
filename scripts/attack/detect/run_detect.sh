#!/usr/bin/env bash
# scripts/attack/detect/run_detect.sh — runs one named detection query (a jq filter in this
# directory, see docs/security/DETECTION.md) over an exported audit-log file (JSON Lines,
# same field shape as rag_app.db.models.AuditEvent: event_type/user_id/target/result/
# ip_hmac/created_at) and writes the matches under the same
# ~/secrag-attack-results/<run>/ discipline every scripts/attack/*.sh wrapper follows.
#
# Not a target-facing tool (no RoE allow-list check, no kill switch): this only filters an
# already-exported, local file, it never touches a network target.
#
# Usage: run_detect.sh <category> <audit-log.jsonl> [min-count]
#
# min-count (optional, default 1): every category's query flags a single matching event on
# its own, which is fine as a baseline signal but noisy as an alert (see
# docs/security/DETECTION.md). Passing a min-count > 1 turns the output into a simple rate
# signal: only events belonging to a user_id that has at least that many matches are kept
# (grouped by user_id). min-count=1 (the default) keeps every match, unchanged. Events
# without a user_id (e.g. a login failure for an unknown account) are never grouped
# together with each other: each is its own one-item group, so they are dropped whenever
# min-count > 1 (there is no account to attribute a rate to) instead of inflating a single
# fake "null user" group across unrelated events.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source ../lib/common.sh

category="${1:?run_detect.sh: category required (see docs/security/DETECTION.md), e.g. auth_bypass}"
input="${2:?run_detect.sh: exported audit-log JSON Lines file required}"
min_count="${3:-1}"
filter="$category.jq"

if [[ ! -f "$filter" ]]; then
  echo "scripts/attack/detect: unknown category '$category' (no $filter here)" >&2
  exit 1
fi
if [[ ! -f "$input" ]]; then
  echo "scripts/attack/detect: input file '$input' not found" >&2
  exit 1
fi
if ! [[ "$min_count" =~ ^[0-9]+$ ]]; then
  echo "scripts/attack/detect: min-count must be a non-negative integer, got '$min_count'" >&2
  exit 1
fi

run_dir="$(attack_run_dir)/detect"
mkdir -p "$run_dir"
out="$run_dir/$category.json"

if [[ "$min_count" -le 1 ]]; then
  jq -c -f "$filter" "$input" | tee "$out"
else
  jq -c -f "$filter" "$input" \
    | jq -c --argjson min "$min_count" -s '
        to_entries
        | group_by(if .value.user_id == null then ("null-" + (.key | tostring)) else .value.user_id end)
        | map(select(length >= $min))
        | add // []
        | .[].value
      ' \
    | tee "$out"
fi
