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
# DA-22-osint-ti-3: `2>&1 || echo "(none)"` used to turn a REAL gh error (auth, rate limit,
# network) into the same "(none)" text as a genuinely empty release list -- `gh release list`
# exits 0 with empty stdout when there truly are no releases, so no `||` fallback is needed;
# `set -euo pipefail` already lets a real gh failure abort this script instead of being
# printed as "(none)".
releases="$(gh release list --repo "$REPO")"
[[ -n "$releases" ]] && echo "$releases" || echo "(none)"

echo "== workflows (names only -- content reviewed separately for secret-printing patterns) =="
gh api "repos/${REPO}/actions/workflows" -q '.workflows[] | .name + " (" + .path + ")"'

echo "== Actions artifacts (retention surface: downloadable by any signed-in user on a public repo) =="
artifacts_json="$(gh api "repos/${REPO}/actions/artifacts" --paginate -q '.')"
# NOTE: `total_count` is the SAME overall value repeated on every paginated page -- take the
# first page's value, never sum across pages (summing double/triple-counts it per page).
artifacts_total="$(jq -s '.[0].total_count' <<< "$artifacts_json")"
artifacts_arr="$(jq -s '[.[].artifacts[]]' <<< "$artifacts_json")"
dockerbuild_count="$(jq '[.[] | select(.name | endswith(".dockerbuild"))] | length' <<< "$artifacts_arr")"
sarif_count="$(jq '[.[] | select(.name | test("sarif"; "i"))] | length' <<< "$artifacts_arr")"
other_names="$(jq -r '[.[] | select((.name | endswith(".dockerbuild")) or (.name | test("sarif"; "i")) | not) | .name] | unique | .[]' <<< "$artifacts_arr")"
retention_window="$(jq -r 'if length > 0 then ([.[].expires_at] | "oldest expiry=" + min + " newest expiry=" + max) else "n/a" end' <<< "$artifacts_arr")"
echo "total artifacts: $artifacts_total (.dockerbuild: $dockerbuild_count, *sarif*: $sarif_count) -- $retention_window"
if [[ -n "$other_names" ]]; then
  echo "names NOT matching the known .dockerbuild/*sarif* patterns (review by hand):"
  printf '%s\n' "$other_names"
fi

echo "== GHCR container packages (public = pullable by anyone; layers/ENV/history are OSINT surface) =="
owner="${REPO%%/*}"
repo_name="${REPO##*/}"
# ${owner}'s GHCR account may host packages from OTHER, unrelated projects too -- filter to
# this repo's own names (same prefix convention CI already publishes under: <repo_name>-*).
gh api "users/${owner}/packages?package_type=container" -q \
  ".[] | select(.name | startswith(\"${repo_name}\")) | .name + \" (\" + .visibility + \")\""

echo "== environments =="
environments="$(gh api "repos/${REPO}/environments" -q '.environments[]?.name')"
[[ -n "$environments" ]] && echo "$environments" || echo "(none)"

echo "== topics =="
topics="$(gh api "repos/${REPO}" -q '.topics[]?')"
[[ -n "$topics" ]] && echo "$topics" || echo "(none)"
