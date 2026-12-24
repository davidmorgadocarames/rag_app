#!/usr/bin/env bash
# scripts/github/apply_governance.sh -- T15.12.1 (block 15-OSS-gh), extended by
# main-gate-evidence (CI/supply review 2026-12-23 CI-M2/CI-M3/CI-M5/CI-L8/CI-L9).
#
# The ONE idempotent script the repository OWNER runs, in their own terminal, to apply the
# GitHub *settings* that only an account with admin rights on the repo can change (the
# governance *files* -- CODEOWNERS, CONTRIBUTING.md, SECURITY.md, issue/PR templates -- are
# committed in git; this script is only for what lives outside git). Never run by an agent.
#
# Usage (from the repo root):
#   scripts/github/apply_governance.sh            # dry-run (DEFAULT): prints every gh api
#                                                   # write call it would make, with its JSON
#                                                   # body -- writes nothing to GitHub.
#   scripts/github/apply_governance.sh --dry-run  # same, explicit.
#   scripts/github/apply_governance.sh --apply    # performs the calls for real.
#
# Both modes first take a read-only snapshot of every ruleset on the repository into
# $GOVERNANCE_BACKUP_DIR (default ~/github-governance-backups) and print the exact rollback
# commands for it. If the rulesets cannot be read, the script aborts before any change.
#
# What it does (idempotent -- rulesets are looked up by name, then updated in place (PUT) or
# created (POST), never duplicated):
#
#   1. Ruleset "main-ci" on `main`, NO bypass actors (enforced on everyone, the admin
#      included -- exactly as today): no branch deletion, no force-push, and the required CI
#      status checks. Every entry except `secrag/gate-full` is a job `name:` in
#      .github/workflows/ci.yml (the test checks both). `secrag/gate-full` (CI-M2) is the
#      commit status `scripts/gate.sh --full` posts for exactly the SHA it ran a clean PASS
#      on (`scripts/cd/gate_status.sh`) -- requiring it here is the server-side backstop for
#      the pre-push hook's own exact-SHA check (`.githooks/pre-push`): even a bypassed or
#      skipped local hook cannot make a SHA mergeable without that evidence existing.
#
#   2. Ruleset "main-review" on `main`: >=1 approving review + code-owner review for any
#      `.github/CODEOWNERS` zone, and a linear history. Its only bypass actor is the
#      repository ADMIN role (`actor_type: "RepositoryRole"`, `actor_id: 5`; GitHub's fixed
#      ids: read=1, triage=2, write=3, maintain=4, admin=5), `bypass_mode: "always"`.
#      Why a separate ruleset: a bypass actor lifts every rule of ITS ruleset, so the admin
#      bypass must not sit on "main-ci" (it would make force-push/deletion/checks optional
#      for the only pusher). Why the bypass: on a single-maintainer repo nobody else can
#      approve, so without it `main` is unmergeable. Why linear history lives HERE, not in
#      "main-ci": `main` already contains merge commits and maintainer promotions
#      fast-forward `main` to merge commits that exist on the integration branch; a
#      linear-history rule without a bypass would reject those pushes. Placed here, it makes
#      contributor pull requests squash/rebase-only while promotions keep working.
#
#   3. Ruleset "next-safety" (CI-L8) on `next`, NO bypass actors: no branch deletion, no
#      force-push. `next` is the shared integration branch every block merges into and every
#      promotion is cut from; unlike `main` it had no protection at all.
#
#   4. Ruleset "tags-immutable" (CI-L8), target `tag`: no deletion, no moving an existing tag,
#      for `refs/tags/phase-*`, `refs/tags/azure-final` and `refs/tags/v*` (creating a NEW tag
#      stays allowed -- only `deletion`/`update` are restricted). Covers the phase tags already
#      on the repo and the frozen Azure tag, and any future signed release tag.
#
#   5. Secret scanning + push protection + non-provider secret patterns (CI-M3 backstop):
#      enabled at the repository level.
#
#   6. Private vulnerability reporting: enabled (see SECURITY.md).
#
#   7. Actions permissions (main-actions-pin's settings, encoded here so a later change to
#      allowed actions/SHA pinning is reviewed the same way as every other governance change):
#      `allowed_actions=selected`, `sha_pinning_required=true`, and the selected-actions allow
#      list (GitHub-owned actions + the `docker/setup-buildx-action@*` /
#      `docker/build-push-action@*` patterns `ci.yml` already SHA-pins).
#
#   8. First-time-contributor workflow-run approval: GitHub has no REST endpoint for this
#      setting (Settings > Actions > General > "Fork pull request workflows"); the
#      Actions-permissions endpoints that exist do not cover it, so it is printed as a
#      MANUAL step in both modes.
#
# Explicitly NOT done here (DEC-123, Azure frozen at its final version): no deployment
# target protection, no required reviewer on one, no federated-credential change.
#
# gh must already be logged in with a token that can administer this repository
# (`gh auth status`); this script never reads, prints or stores a token itself.
set -euo pipefail

usage() { sed -n '2,75p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

MODE="dry-run"
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) MODE="apply" ;;
    --dry-run) MODE="dry-run" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "apply_governance: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

command -v gh >/dev/null || { echo "apply_governance: gh not found" >&2; exit 1; }
command -v jq >/dev/null || { echo "apply_governance: jq not found" >&2; exit 1; }

GH_REPO="${GH_REPO:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
export GH_REPO

log() { echo "[apply_governance] $*" >&2; }
die() { echo "apply_governance: ABORT: $*" >&2; exit 1; }

# api <method> <path> [json-body]
# <path> is relative to "repos/$GH_REPO" (empty = the repo resource itself). In dry-run mode
# this only ever PRINTS -- it never invokes gh api for a write.
api() {
  local method="$1" path="$2" body="${3:-}"
  local full="repos/$GH_REPO${path:+/$path}"
  if [ "$MODE" = dry-run ]; then
    echo "DRY-RUN: gh api -X $method $full${body:+ --input -}"
    [ -n "$body" ] && printf '%s\n' "$body" | jq .
    return 0
  fi
  if [ -n "$body" ]; then
    printf '%s\n' "$body" | gh api -X "$method" "$full" --input - --silent
  else
    gh api -X "$method" "$full" --silent
  fi
  log "applied: $method $full"
}

# --- 0: read-only lookup + snapshot (abort on any failure: never POST a duplicate) ---------
rulesets_json="$(gh api "repos/$GH_REPO/rulesets")" \
  || die "could not list rulesets of $GH_REPO (gh api failed) -- nothing was changed"
printf '%s' "$rulesets_json" | jq -e 'type == "array"' >/dev/null 2>&1 \
  || die "unexpected rulesets response (not a JSON array) -- nothing was changed"

# ruleset_id <name>: prints the id (empty if absent); fails if the name is ambiguous.
ruleset_id() {
  local ids
  ids="$(printf '%s' "$rulesets_json" | jq -r --arg n "$1" '.[] | select(.name == $n) | .id')"
  [ "$(printf '%s' "$ids" | grep -c .)" -le 1 ] || die "more than one ruleset named '$1' -- fix by hand first"
  printf '%s' "$ids"
}
ci_id="$(ruleset_id main-ci)" || exit 1
review_id="$(ruleset_id main-review)" || exit 1
next_safety_id="$(ruleset_id next-safety)" || exit 1
tags_immutable_id="$(ruleset_id tags-immutable)" || exit 1

backup_dir="${GOVERNANCE_BACKUP_DIR:-$HOME/github-governance-backups}"
mkdir -p "$backup_dir" || die "cannot create backup dir $backup_dir"
backup="$backup_dir/rulesets-$(date -u +%Y%m%dT%H%M%SZ).json"
# The list endpoint omits the rules, so each ruleset is fetched in full.
if ! {
  for id in $(printf '%s' "$rulesets_json" | jq -r '.[].id'); do
    gh api "repos/$GH_REPO/rulesets/$id" || exit 1
  done
} | jq -s . > "$backup"; then
  die "could not snapshot rulesets to $backup -- nothing was changed"
fi
log "snapshot of all current rulesets saved to $backup"

restore_filter='{name, target, enforcement, conditions, bypass_actors, rules}'
echo "[apply_governance] ROLLBACK (only if you need to undo an --apply). Snapshot: $backup"
for pair in "main-ci:$ci_id" "main-review:$review_id" "next-safety:$next_safety_id" \
            "tags-immutable:$tags_immutable_id"; do
  name="${pair%%:*}" id="${pair#*:}"
  if [ -n "$id" ]; then
    echo "  - restore $name exactly as it was:"
    echo "      jq '.[] | select(.id == $id) | $restore_filter' '$backup' | gh api -X PUT repos/$GH_REPO/rulesets/$id --input -"
  else
    echo "  - $name did not exist before: disable it (kept for later) or delete it:"
    echo "      id=\$(gh api repos/$GH_REPO/rulesets | jq -r '.[] | select(.name == \"$name\") | .id')"
    echo "      gh api -X PUT repos/$GH_REPO/rulesets/\$id -f enforcement=disabled   # or: gh api -X DELETE repos/$GH_REPO/rulesets/\$id"
  fi
done
echo "  - or in the web UI: Settings > Rules > Rulesets > <ruleset> > Enforcement status: Disabled."
echo "  - private vulnerability reporting off again: gh api -X DELETE repos/$GH_REPO/private-vulnerability-reporting"
echo "  - actions permissions off again: gh api -X PUT repos/$GH_REPO/actions/permissions -F enabled=true -f allowed_actions=all -F sha_pinning_required=false"

# --- 1: "main-ci" -- no bypass, same controls as today, plus secrag/gate-full (CI-M2) and the
#        image/manifests jobs ci.yml already builds (CI-M5's required-checks part) ----------
ci_body="$(jq -n '{
  name: "main-ci",
  target: "branch",
  enforcement: "active",
  conditions: { ref_name: { include: ["refs/heads/main"], exclude: [] } },
  bypass_actors: [],
  rules: [
    { type: "deletion" },
    { type: "non_fast_forward" },
    { type: "required_status_checks", parameters: {
        do_not_enforce_on_create: false,
        strict_required_status_checks_policy: false,
        required_status_checks: [
          { context: "Backend (lint, types, tests incl. DB)" },
          { context: "Frontend (lint, types, build)" },
          { context: "Jobs image (build, no torch, pg_dump 16, audit)" },
          { context: "Backend image (build, reranker baked in, offline rerank)" },
          { context: "Ollama image (build, bge-m3 baked in, offline embed)" },
          { context: "k8s manifests (kind cluster, Kyverno Audit, stub images)" },
          { context: "Secret scan" },
          { context: "Gate cheap checks (git modes, shellcheck, venv, dependency-audit, adr-links)" },
          { context: "secrag/gate-full" }
        ]
      } }
  ]
}')"

# --- 2: "main-review" -- review + linear history, admin bypass (see header) ----------------
review_body="$(jq -n '{
  name: "main-review",
  target: "branch",
  enforcement: "active",
  conditions: { ref_name: { include: ["refs/heads/main"], exclude: [] } },
  bypass_actors: [
    { actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "always" }
  ],
  rules: [
    { type: "required_linear_history" },
    { type: "pull_request", parameters: {
        required_approving_review_count: 1,
        require_code_owner_review: true,
        dismiss_stale_reviews_on_push: true,
        require_last_push_approval: false,
        required_review_thread_resolution: true
      } }
  ]
}')"

# --- 3: "next-safety" (CI-L8) -- the shared integration branch gets the same no-bypass
#        deletion/force-push protection `main-ci` already had ----------------------------
next_safety_body="$(jq -n '{
  name: "next-safety",
  target: "branch",
  enforcement: "active",
  conditions: { ref_name: { include: ["refs/heads/next"], exclude: [] } },
  bypass_actors: [],
  rules: [
    { type: "deletion" },
    { type: "non_fast_forward" }
  ]
}')"

# --- 4: "tags-immutable" (CI-L8) -- phase tags, the frozen Azure tag and any future signed
#        release tag can be created but never deleted or moved ----------------------------
tags_immutable_body="$(jq -n '{
  name: "tags-immutable",
  target: "tag",
  enforcement: "active",
  conditions: { ref_name: {
    include: ["refs/tags/phase-*", "refs/tags/azure-final", "refs/tags/v*"], exclude: []
  } },
  bypass_actors: [],
  rules: [
    { type: "deletion" },
    { type: "update" }
  ]
}')"

upsert() { # upsert <name> <id-or-empty> <body>
  if [ -n "$2" ]; then
    log "ruleset '$1' exists (id $2) -- updating"
    api PUT "rulesets/$2" "$3"
  else
    log "ruleset '$1' not found -- creating"
    api POST "rulesets" "$3"
  fi
}
upsert main-ci "$ci_id" "$ci_body"
upsert main-review "$review_id" "$review_body"
upsert next-safety "$next_safety_id" "$next_safety_body"
upsert tags-immutable "$tags_immutable_id" "$tags_immutable_body"

# --- 5: secret scanning + push protection + non-provider patterns (CI-M3 backstop) ---------
api PATCH "" "$(jq -n '{
  security_and_analysis: {
    secret_scanning: { status: "enabled" },
    secret_scanning_push_protection: { status: "enabled" },
    secret_scanning_non_provider_patterns: { status: "enabled" }
  }
}')"

# --- 6: private vulnerability reporting ------------------------------------------------------
api PUT "private-vulnerability-reporting" ""

# --- 7: actions permissions (main-actions-pin) ---------------------------------------------
api PUT "actions/permissions" "$(jq -n '{
  enabled: true,
  allowed_actions: "selected",
  sha_pinning_required: true
}')"
api PUT "actions/permissions/selected-actions" "$(jq -n '{
  github_owned_allowed: true,
  verified_allowed: false,
  patterns_allowed: ["docker/setup-buildx-action@*", "docker/build-push-action@*"]
}')"

# --- 8: first-time-contributor workflow approval (no REST endpoint -- manual) ---------------
cat <<'EOF'
[apply_governance] MANUAL STEP (no REST API for this setting): GitHub Settings for this
  repository -> Actions -> General -> "Fork pull request workflows" -> select "Require
  approval for first-time contributors". apply_governance.sh cannot do this for you.
EOF

if [ "$MODE" = dry-run ]; then
  log "dry-run complete -- nothing was written to GitHub. Re-run with --apply to perform these calls."
else
  log "apply complete."
fi
