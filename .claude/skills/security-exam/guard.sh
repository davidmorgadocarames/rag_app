#!/usr/bin/env bash
# .claude/skills/security-exam/guard.sh <target_url> [--active]
#
# The rules-of-engagement check the security-exam skill runs before it ever invokes
# scripts/attack/campaign.sh. Two checks, in this order:
#   1. an Azure-shaped target (any `*.azurecontainerapps.io` host) is refused outright, by
#      default, whether the tool mode is passive or `--active` -- Azure stays frozen
#      (docs/security/PENTEST_ROE.md's Azure row is superseded while it does) and this skill
#      never drives an active tool against it. This duplicates what attack_roe_guard below
#      would refuse anyway (Azure is not in its allow-list); the duplication keeps the
#      Azure-specific reason visible instead of folding it into the generic message.
#   2. any other out-of-scope target is refused by scripts/attack/lib/common.sh's own
#      attack_roe_guard -- reused here rather than a second allow-list that could drift from
#      the first.
set -euo pipefail
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SKILL_DIR/../../.." && pwd)"
# shellcheck source=scripts/attack/lib/common.sh
source "$REPO_ROOT/scripts/attack/lib/common.sh"

target="${1:?usage: guard.sh <target_url> [--active]}"
mode="${2:-passive}"

azure_pattern='\.azurecontainerapps\.io'
if [[ "$target" =~ $azure_pattern ]]; then
  if [[ "$mode" == "--active" ]]; then
    echo "security-exam: refusing an active tool against an Azure-shaped target ($target) -- docs/security/PENTEST_ROE.md's Azure row is superseded while Azure stays frozen" >&2
  else
    echo "security-exam: Azure-shaped target ($target) refused by default -- docs/security/PENTEST_ROE.md's Azure row is superseded while Azure stays frozen" >&2
  fi
  exit 1
fi

attack_roe_guard "$target"
echo "security-exam: target accepted: $target"
