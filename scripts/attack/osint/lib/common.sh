#!/usr/bin/env bash
# scripts/attack/osint/lib/common.sh — shared helpers for every scripts/attack/osint/*.sh
# script (T22.0.5, block 22-osint-ti). Sourced, never executed directly:
#   source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
#
# These scripts are read-only reconnaissance (git history, tracked files, public registry
# lookups, public GitHub metadata) — they never touch a running target, so they intentionally
# do NOT need scripts/attack/lib/common.sh's RoE target allow-list / kill switch (that file
# does not exist in this worktree yet anyway — block 22-A is not merged into `next`). The one
# thing reused here is the "never trust a floating tag" rule: every scanner binary is a
# checksum-verified, pinned release download (osint_fetch_pinned), the same mechanism
# .github/workflows/ci.yml already uses for gitleaks (see secrets_history.sh).
set -euo pipefail

# osint_run_dir — one directory per run, outside the repo (raw output never committed, same
# convention as scripts/attack/lib/common.sh's attack_run_dir in block 22-A). Scanner reports
# may hold unredacted secret material before the caller filters/chmods individual files
# (DA-22-osint-ti-1), so the directory itself is created 0700 from the first mkdir -- never
# world/group readable even for the brief window before a script redacts its own output.
osint_run_dir() {
  local base="${SECRAG_ATTACK_RESULTS_DIR:-$HOME/secrag-attack-results}"
  local run_id="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
  local dir="$base/$run_id/osint"
  ( umask 077 && mkdir -p "$dir" )
  chmod 700 "$base/$run_id" "$dir"
  printf '%s\n' "$dir"
}

# osint_tool_cache_dir <name> <version> — a small, per-tool-version cache under the user's
# own cache dir (never a shared venv, never installed system-wide — F65) so a repeat run does
# not re-download the same checksum-verified binary every time.
osint_tool_cache_dir() {
  local name="${1:?osint_tool_cache_dir: tool name required}" version="${2:?osint_tool_cache_dir: version required}"
  local dir="${SECRAG_OSINT_TOOL_CACHE:-$HOME/.cache/secrag/osint-tools}/${name}-${version}"
  mkdir -p "$dir"
  printf '%s\n' "$dir"
}

# osint_fetch_pinned <url> <sha256> <dest_file> — downloads <url> into <dest_file> only if it
# is not already present with the right checksum; always verifies the checksum before
# returning. Refuses (non-zero exit) on any mismatch — never runs an unverified binary.
osint_fetch_pinned() {
  local url="${1:?osint_fetch_pinned: url required}" sha256="${2:?osint_fetch_pinned: sha256 required}" dest="${3:?osint_fetch_pinned: dest required}"
  if [[ -f "$dest" ]] && echo "$sha256  $dest" | sha256sum -c - >/dev/null 2>&1; then
    return 0
  fi
  curl -fsSL --retry 5 --retry-all-errors -o "$dest" "$url"
  echo "$sha256  $dest" | sha256sum -c -
}
