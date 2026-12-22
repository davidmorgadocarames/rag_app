#!/usr/bin/env bash
# scripts/github/apply_governance.sh -- T15.12.1 (block 15-OSS-gh)
#
# The ONE idempotent script the repository OWNER runs, in their own terminal, to apply the
# GitHub *settings* that only an account with admin rights on the repo can change (the
# governance *files* -- CODEOWNERS, CONTRIBUTING.md, SECURITY.md, issue/PR templates -- are
# already committed by this same block; this script is only for what lives outside git).
# Never run by an agent: PARALLEL_PLAN.md's note on 15-OSS-gh is explicit that "GitHub
# settings are applied by the USER with one gh api script in their own terminal".
#
# Usage (from the repo root):
#   scripts/github/apply_governance.sh            # dry-run (DEFAULT): prints every gh api
#                                                   # call this would make, with its JSON
#                                                   # body where there is one -- writes
#                                                   # nothing, calls no write endpoint.
#   scripts/github/apply_governance.sh --dry-run  # same, explicit.
#   scripts/github/apply_governance.sh --apply    # performs the calls for real.
#
# What it does (idempotent -- re-running after a manual UI change reconciles state, never
# creates a duplicate):
#
#   1. Branch ruleset "main-ci" on `main`: >=1 approving review, code-owner review required
#      for any file under a `.github/CODEOWNERS` zone, the 5 CI jobs + `secrag/gate-full`
#      all green and the branch up to date (strict), linear history required, no
#      force-push, no branch deletion. Looked up by name first (a read-only GET), then
#      created (POST) or updated in place (PUT) -- never both.
#
#   2. The ADMIN BYPASS ACTOR on that same ruleset (R1,
#      status/proposals/2026-12-22_preparacion-promocion-fase15.md): without it, rule 1
#      above makes `main` permanently unmergeable on a single-maintainer repo -- nobody can
#      approve their own pull request, and today there is no second code owner to give the
#      review either. `actor_type: "RepositoryRole"`, `actor_id: 5` is GitHub's own fixed
#      role-id table for ruleset bypass actors (read=1, triage=2, write=3, maintain=4,
#      admin=5) -- the repository's "admin" role, which the owner already holds, may always
#      bypass this ruleset. A future second contributor who is NOT an admin still goes
#      through the full review + code-owner + green-checks path; only the admin role itself
#      bypasses, and only for this ruleset.
#
#   3. Secret scanning + push protection: enabled at the repository level.
#
#   4. Private vulnerability reporting: enabled (lets a reporter open a draft security
#      advisory instead of a public issue -- see SECURITY.md).
#
#   5. First-time-contributor workflow-run approval: GitHub has no REST endpoint for this
#      particular repository setting (Settings > Actions > General > "Fork pull request
#      workflows" > "Require approval for first-time contributors" is UI-only as of this
#      writing -- the Actions-permissions endpoints that DO exist, `/actions/permissions`
#      and `/actions/permissions/workflow`, do not cover it). Printing a fabricated gh api
#      call for it would silently fail or silently do the wrong thing, so this script prints
#      it as a MANUAL step instead, in both modes.
#
# Explicitly NOT done here (DEC-123, 2026-12-13, Azure frozen at its final version): no
# `azure-prod` environment, no required reviewer on an environment, no federated-credential
# change. If you ever see this script print "environment" or "azure-prod", that is a bug --
# it is supposed to never do that.
#
# gh must already be logged in with a token that can administer this repository
# (`gh auth status`); this script never reads, prints or stores a token itself -- gh handles
# its own stored credentials.
set -euo pipefail

usage() { sed -n '2,45p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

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

# api <method> <path> [json-body]
# <path> is relative to "repos/$GH_REPO" (empty = the repo resource itself, no trailing
# slash). In dry-run mode this only ever PRINTS -- it never invokes gh api for a write.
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

# --- 1 + 2: branch ruleset "main-ci" (+ admin bypass actor, R1) -----------------------------
RULESET_NAME="main-ci"
# Read-only GET, allowed in both modes: decides create (POST) vs update (PUT) so re-running
# this script is safe and never creates a duplicate ruleset.
ruleset_id="$(gh api "repos/$GH_REPO/rulesets" --jq ".[] | select(.name==\"$RULESET_NAME\") | .id" 2>/dev/null | head -n1 || true)"

ruleset_body="$(jq -n --arg name "$RULESET_NAME" '{
  name: $name,
  target: "branch",
  enforcement: "active",
  conditions: { ref_name: { include: ["refs/heads/main"], exclude: [] } },
  bypass_actors: [
    { actor_id: 5, actor_type: "RepositoryRole", bypass_mode: "always" }
  ],
  rules: [
    { type: "deletion" },
    { type: "non_fast_forward" },
    { type: "required_linear_history" },
    { type: "pull_request", parameters: {
        required_approving_review_count: 1,
        require_code_owner_review: true,
        dismiss_stale_reviews_on_push: true,
        require_last_push_approval: false,
        required_review_thread_resolution: true
      } },
    { type: "required_status_checks", parameters: {
        strict_required_status_checks_policy: true,
        required_status_checks: [
          { context: "Backend (lint, types, tests incl. DB)" },
          { context: "Frontend (lint, types, build)" },
          { context: "Jobs image (build, no torch, pg_dump 16, audit)" },
          { context: "Backend image (build, reranker baked in, offline rerank)" },
          { context: "Ollama image (build, bge-m3 baked in, offline embed)" },
          { context: "secrag/gate-full" }
        ]
      } }
  ]
}')"

if [ -n "$ruleset_id" ]; then
  log "ruleset '$RULESET_NAME' exists (id $ruleset_id) -- updating"
  api PUT "rulesets/$ruleset_id" "$ruleset_body"
else
  log "ruleset '$RULESET_NAME' not found -- creating"
  api POST "rulesets" "$ruleset_body"
fi

# --- 3: secret scanning + push protection --------------------------------------------------
api PATCH "" "$(jq -n '{
  security_and_analysis: {
    secret_scanning: { status: "enabled" },
    secret_scanning_push_protection: { status: "enabled" }
  }
}')"

# --- 4: private vulnerability reporting ------------------------------------------------------
api PUT "private-vulnerability-reporting" ""

# --- 5: first-time-contributor workflow approval (no REST endpoint -- manual) ---------------
cat <<'EOF'
[apply_governance] MANUAL STEP (no REST API for this setting): GitHub Settings for this
  repository -> Actions -> General -> "Fork pull request workflows" -> select "Require
  approval for first-time contributors". apply_governance.sh cannot do this for you.
EOF

if [ "$MODE" = dry-run ]; then
  log "dry-run complete -- nothing was written. Re-run with --apply to perform these calls."
else
  log "apply complete."
fi
