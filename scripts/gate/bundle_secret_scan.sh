#!/usr/bin/env bash
# T15.11.3 (15-H-containers): scans a built, git-ignored DIRECTORY (never git history/staged
# diffs) for secrets. step_gitleaks (scripts/gate.sh) only ever sees TRACKED/staged files, so
# a secret accidentally baked into the Next.js build output -- most importantly a real value
# behind a NEXT_PUBLIC_ env var, which Next inlines into the CLIENT bundle under
# frontend/.next/static at build time and ships to every browser -- would otherwise never be
# caught anywhere in the gate.
#
#   scripts/gate/bundle_secret_scan.sh <dir> [<dir> ...]   e.g. frontend/.next
#
# Reuses the EXACT gitleaks binary pre-commit already downloaded and pinned for step_gitleaks
# (.pre-commit-config.yaml's `rev: v8.30.1`) rather than a second, separately-pinned copy --
# the same binary-drift risk .pre-commit-config.yaml's own comment on F109 warns about.
# Extends .gitleaks.toml with one extra allowlist, scoped to this scan only, for Next.js's own
# internal preview/prerender build metadata (see bundle_secret_scan.gitleaks.toml) -- a real
# secret anywhere else in the scanned directory is still caught.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: bundle_secret_scan.sh <dir> [<dir> ...]" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONFIG="$REPO_ROOT/scripts/gate/bundle_secret_scan.gitleaks.toml"

PRE_COMMIT_HOME="${PRE_COMMIT_HOME:-$HOME/.cache/pre-commit}"
GITLEAKS_BIN="${GITLEAKS_BIN:-}"
if [ -z "$GITLEAKS_BIN" ]; then
  # The gitleaks hook's own golang-language environment (installed the first time any gate
  # step runs `pre-commit run gitleaks...`) -- never a second download of the same tool.
  GITLEAKS_BIN="$(find "$PRE_COMMIT_HOME" -maxdepth 4 -type f -path '*/golangenv-default/bin/gitleaks' 2>/dev/null | head -n1)"
fi

if [ -z "$GITLEAKS_BIN" ] || [ ! -x "$GITLEAKS_BIN" ]; then
  msg="gitleaks binary not found under $PRE_COMMIT_HOME -- run 'pre-commit run gitleaks --all-files' once (installs it) and retry"
  if [ "${GATE_MODE:-full}" = fast ]; then
    echo "  SKIP (missing tooling): $msg"
    exit 3
  fi
  echo "  FAIL (missing tooling): $msg"
  exit 1
fi

status=0
for dir in "$@"; do
  if [ ! -d "$dir" ]; then
    echo "  FAIL: $dir does not exist -- build it first" >&2
    status=1
    continue
  fi
  echo "  bundle secret scan: $dir (no-git, $(basename "$CONFIG"))"
  if ! (cd "$REPO_ROOT" && "$GITLEAKS_BIN" detect --no-git --source "$dir" --config "$CONFIG" --redact --no-banner); then
    status=1
  fi
done

exit "$status"
