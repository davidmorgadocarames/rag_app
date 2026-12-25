#!/usr/bin/env bash
# T15.11.3 (15-H-containers): scans a built, git-ignored DIRECTORY (never git history/staged
# diffs) for secrets. step_gitleaks (scripts/gate.sh) only ever sees TRACKED/staged files, so
# a secret accidentally baked into the Next.js build output -- most importantly a real value
# behind a NEXT_PUBLIC_ env var, which Next inlines into the CLIENT bundle under
# frontend/.next/static at build time and ships to every browser -- would otherwise never be
# caught anywhere in the gate.
#
#   scripts/gate/bundle_secret_scan.sh <dir> [<dir> ...]    e.g. frontend/.next (after the build)
#   scripts/gate/bundle_secret_scan.sh --env <frontend dir>  (BEFORE the build)
#
# --env (DA-15-H-containers-2): every NEXT_PUBLIC_* variable Next would inline -- from this
# process's environment and from the frontend dir's .env* files (never *.example) -- is
# written as NAME="value" into a private temp file and scanned with the same rules, so a
# secret-shaped value fails the gate before `next build` can inline it. Values are never
# printed (gitleaks runs with --redact).
#
# Reuses the EXACT gitleaks pre-commit already built for step_gitleaks at
# .pre-commit-config.yaml's pinned `rev:` (DA-15-H-containers-6): the binary is looked up in
# pre-commit's own repo database by (repo, rev), never "the first gitleaks under the cache"
# -- a stale older rev stays cached until `pre-commit gc`. A source-built hook binary reports
# no version of its own ("version is set by build process"), so that database key is the
# only reliable pin. Extends .gitleaks.toml with bundle-only rules/allowlists (see
# bundle_secret_scan.gitleaks.toml).
set -euo pipefail

usage() {
  echo "usage: bundle_secret_scan.sh <dir> [<dir> ...] | --env <frontend dir>" >&2
  exit 2
}
[ "$#" -eq 0 ] && usage
if [ "$1" = --env ] && [ "$#" -ne 2 ]; then usage; fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CONFIG="$REPO_ROOT/scripts/gate/bundle_secret_scan.gitleaks.toml"
PRE_COMMIT_HOME="${PRE_COMMIT_HOME:-$HOME/.cache/pre-commit}"
GITLEAKS_REPO="https://github.com/gitleaks/gitleaks"

missing() {
  if [ "${GATE_MODE:-full}" = fast ]; then
    echo "  SKIP (missing tooling): $1"
    exit 3
  fi
  echo "  FAIL (missing tooling): $1"
  exit 1
}

PINNED_REV="$(awk -v repo="$GITLEAKS_REPO" '
  $0 ~ "repo: *" repo "$" { found = 1; next }
  found && /rev:/ { print $2; exit }' "$REPO_ROOT/.pre-commit-config.yaml")"
[ -n "$PINNED_REV" ] || { echo "  FAIL: no gitleaks rev pinned in .pre-commit-config.yaml"; exit 1; }

command -v python3 >/dev/null || missing "python3 (reads pre-commit's repo database)"
REPO_PATH="$(python3 - "$PRE_COMMIT_HOME/db.db" "$GITLEAKS_REPO" "$PINNED_REV" <<'PY'
import os, sqlite3, sys
db, repo, rev = sys.argv[1:4]
if os.path.isfile(db):
    row = sqlite3.connect(f"file:{db}?mode=ro", uri=True).execute(
        "SELECT path FROM repos WHERE repo = ? AND ref = ?", (repo, rev)).fetchone()
    if row:
        print(row[0])
PY
)"
GITLEAKS_BIN="${REPO_PATH:+$REPO_PATH/golangenv-default/bin/gitleaks}"
if [ -z "$GITLEAKS_BIN" ] || [ ! -x "$GITLEAKS_BIN" ]; then
  missing "gitleaks $PINNED_REV (the pinned rev) not installed under $PRE_COMMIT_HOME -- run 'pre-commit run gitleaks --all-files' once and retry"
fi

scan() {
  (cd "$REPO_ROOT" && "$GITLEAKS_BIN" detect --no-git --source "$1" --config "$CONFIG" --redact --no-banner)
}

if [ "$1" = --env ]; then
  front="$2"
  [ -d "$front" ] || { echo "  FAIL: $front does not exist" >&2; exit 1; }
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  out="$tmp/next-public.env"
  (umask 077 && : > "$out")
  # Only names are ever handled on stdout; each value goes straight into the 0600 file.
  while IFS= read -r name; do
    printf '%s="%s"\n' "$name" "${!name}" >> "$out"
  done < <(compgen -e | grep '^NEXT_PUBLIC_' || true)
  for f in "$front"/.env*; do
    [ -f "$f" ] || continue
    case "$f" in *.example) continue ;; esac
    while IFS= read -r line; do
      line="${line#"${line%%[![:space:]]*}"}"
      line="${line#export }"
      name="${line%%=*}"
      value="${line#*=}"
      value="${value%\"}"; value="${value#\"}"; value="${value%\'}"; value="${value#\'}"
      printf '%s="%s"\n' "$name" "$value" >> "$out"
    done < <(grep -E '^[[:space:]]*(export[[:space:]]+)?NEXT_PUBLIC_[A-Za-z0-9_]*=' "$f" || true)
  done
  count="$(wc -l < "$out")"
  echo "  NEXT_PUBLIC_* build-time env scan: $count variable(s) (values never printed)"
  [ "$count" -eq 0 ] && exit 0
  scan "$tmp"
  exit $?
fi

status=0
for dir in "$@"; do
  if [ ! -d "$dir" ]; then
    echo "  FAIL: $dir does not exist -- build it first" >&2
    status=1
    continue
  fi
  echo "  bundle secret scan: $dir (no-git, $(basename "$CONFIG"), gitleaks $PINNED_REV)"
  scan "$dir" || status=1
done

exit "$status"
