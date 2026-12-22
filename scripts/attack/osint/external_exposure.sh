#!/usr/bin/env bash
# scripts/attack/osint/external_exposure.sh [owner/repo] — T22.0.5: what is publicly visible
# about this project from the outside. Read-only `gh api`/`curl` GETs only (no `gh` write
# command of any kind -- never a release, a Pages toggle, a label, a comment).
set -euo pipefail

REPO="${1:-davidmorgadocarames/rag_app}"

echo "== repo visibility/metadata =="
gh api "repos/${REPO}" -q '{visibility, description, homepage, has_wiki, has_discussions, default_branch, archived}'

echo "== GitHub Pages =="
if gh api "repos/${REPO}/pages" >/dev/null 2>&1; then
  echo "Pages is ENABLED -- review its published content by hand"
else
  echo "Pages disabled (404) -- nothing published"
fi

echo "== wiki =="
wiki_redirect="$(curl -sI "https://github.com/${REPO}/wiki" | grep -i '^location:' || true)"
if [[ "$wiki_redirect" == *"/wiki/"* || "$wiki_redirect" == *"/wiki"$'\r' ]]; then
  echo "wiki has at least one page -- review it by hand"
else
  echo "wiki redirects back to the repo root -- no pages published"
fi

echo "== releases =="
gh release list --repo "$REPO" 2>&1 || echo "(none)"

echo "== workflows (names only -- content reviewed separately for secret-printing patterns) =="
gh api "repos/${REPO}/actions/workflows" -q '.workflows[] | .name + " (" + .path + ")"'
