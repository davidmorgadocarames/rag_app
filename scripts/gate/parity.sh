#!/usr/bin/env bash
# T15.10.2 (X12 dual/three-target parity rule, DEC-073): the gate's own `parity` step. Three
# checks, none of which needs a live stack (safe for --fast):
#
#   [1/3] registry vs docs/DEPLOYMENT_TARGETS.md -- every FeatureEntry that sets
#         azure_only/local_only/k8s_only must have a matching row in that doc's "Justified
#         exceptions" table (rag_app.features.check_target_exceptions_documented). This is
#         T15.10.2's own Done-when: FAILS on an unlisted local-only (or k8s-only/azure-only)
#         flag.
#   [2/3] settings matrix -- every setting named in the doc's "Settings matrix" table is a
#         REAL setting (appears in at least one of the two committed env templates:
#         .env.example / docker-compose.yml / the k8s ConfigMaps), and no row is left as an
#         unfilled "TBD" placeholder.
#   [3/3] overlays/compose render check -- docker-compose.yml and the local k8s overlay both
#         still RENDER (interpolate/kustomize-build) without error. Lighter than the dedicated
#         `manifests` step (T16.1.7, which also runs kubeconform/kube-linter on the SAME
#         overlay) -- this is a cheap, fast-tier-safe parity smoke, not a replacement for it.
#
# Called from scripts/gate.sh's own `step_parity` ($PY/$REPO_ROOT/$GATE_MODE are exported by
# gate.sh before any step runs); falls back to sane defaults for a direct, manual invocation.
set -uo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
PYBIN="${PY:-python3}"
GATE_MODE="${GATE_MODE:-fast}"
rc=0

# missing_tool <message>: SKIP in --fast, FAIL otherwise -- same semantics as scripts/gate.sh's
# own helper (not sourced here: this script also runs as a plain, standalone invocation).
missing_tool() {
  if [ "$GATE_MODE" != fast ]; then
    echo "  FAIL (missing tooling under --$GATE_MODE): $1"
    return 1
  fi
  echo "  SKIP (missing tooling): $1"
  return 0
}

# --- [1/3] registry vs docs/DEPLOYMENT_TARGETS.md --------------------------------------------

echo "  [1/3] registry vs docs/DEPLOYMENT_TARGETS.md (azure_only/local_only/k8s_only exceptions)"
if ! "$PYBIN" - "$REPO_ROOT" <<'PYEOF'
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
doc_text = (repo_root / "docs" / "DEPLOYMENT_TARGETS.md").read_text(encoding="utf-8")

from rag_app.features import REGISTRY, check_target_exceptions_documented

problems = check_target_exceptions_documented(REGISTRY, deployment_targets_text=doc_text)
for problem in problems:
    print(f"  FAIL: {problem}")
sys.exit(1 if problems else 0)
PYEOF
then
  rc=1
fi

# --- [2/3] settings matrix: every documented setting is real, nothing left as TBD ------------

echo "  [2/3] settings matrix (docs/DEPLOYMENT_TARGETS.md vs the real env templates)"
DEPLOYMENT_TARGETS_DOC="$REPO_ROOT/docs/DEPLOYMENT_TARGETS.md"
if [ ! -f "$DEPLOYMENT_TARGETS_DOC" ]; then
  echo "  FAIL: $DEPLOYMENT_TARGETS_DOC does not exist"
  rc=1
else
  if ! grep -q '^## Settings matrix$' "$DEPLOYMENT_TARGETS_DOC"; then
    echo "  FAIL: docs/DEPLOYMENT_TARGETS.md has no '## Settings matrix' section"
    rc=1
  fi
  # The settings-matrix table section only (between its own header and the next '## ').
  matrix_section="$(awk '/^## Settings matrix$/{flag=1; next} /^## /{flag=0} flag' "$DEPLOYMENT_TARGETS_DOC")"
  if printf '%s\n' "$matrix_section" | grep -qi 'TBD'; then
    echo "  FAIL: docs/DEPLOYMENT_TARGETS.md's settings matrix has an unfilled 'TBD' cell"
    rc=1
  fi
  templates=(
    "$REPO_ROOT/.env.example"
    "$REPO_ROOT/docker-compose.yml"
    "$REPO_ROOT/deploy/k8s/base/backend/configmap.yaml"
    "$REPO_ROOT/deploy/k8s/base/frontend/configmap.yaml"
    "$REPO_ROOT/deploy/k8s/base/jobs/configmap.yaml"
  )
  # Every backtick-quoted NAME in the table's first (Setting) column -- a cell can name more
  # than one setting (e.g. "`FRONTEND_ORIGIN` / `PUBLIC_APP_URL`"), so this pulls every
  # backtick token out of column 2 (the first cell after the leading `|`) rather than just
  # the row's first token.
  # shellcheck disable=SC2016  # the `...` in the grep pattern below are literal Markdown
  # backticks, not command substitution
  while IFS= read -r setting; do
    [ -n "$setting" ] || continue
    found=0
    for template in "${templates[@]}"; do
      [ -f "$template" ] || continue
      grep -qE "\\<$setting\\>" "$template" && { found=1; break; }
    done
    if [ "$found" -eq 0 ]; then
      echo "  FAIL: settings matrix names '$setting', not found in any real env template"
      rc=1
    fi
  done < <(printf '%s\n' "$matrix_section" | awk -F'|' 'NF>=3 {print $2}' \
    | grep -oE '`[A-Z0-9_]+`' | tr -d '`')
fi

# --- [3/3] overlays/compose render check ------------------------------------------------------

echo "  [3/3] overlays/compose render check (docker-compose.yml, deploy/k8s/overlays/local)"

if command -v docker >/dev/null 2>&1; then
  # Throwaway secrets, generated exactly like scripts/restart_check.sh's own established
  # pattern -- these never leave this process's environment and are never real credentials,
  # only syntactically valid enough for `compose config` to interpolate the file.
  rand() { "$PYBIN" -c 'import secrets; print(secrets.token_urlsafe(32))'; }
  master_key() { "$PYBIN" -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'; }
  if ! CSRF_SECRET="$(rand)" CLIENT_IP_HMAC_KEYS="$(rand)" LOCKOUT_HMAC_SECRET="$(rand)" \
      AUDIT_CHAIN_HMAC_SECRET="$(rand)" \
      SECRAG_APP_PASSWORD="$(rand)" DATA_MASTER_KEY="$(master_key)" \
      AUTH_ALLOW_OPEN_SIGNUP=false ENV=prod \
      docker compose -f "$REPO_ROOT/docker-compose.yml" config --quiet
  then
    echo "  FAIL: docker-compose.yml does not render (docker compose config)"
    rc=1
  fi
else
  missing_tool "docker (needed to render docker-compose.yml)" || rc=1
fi

if command -v kustomize >/dev/null 2>&1; then
  # --load-restrictor LoadRestrictionsNone: deploy/k8s/base/jobs's roles-scripts
  # configMapGenerator reads files from OUTSIDE deploy/k8s/** by design (DEC-051) -- same
  # flag the `manifests` step's own scripts/k8s/smoke-16-1.sh uses.
  if ! kustomize build --load-restrictor LoadRestrictionsNone \
      "$REPO_ROOT/deploy/k8s/overlays/local" >/dev/null; then
    echo "  FAIL: deploy/k8s/overlays/local does not render (kustomize build)"
    rc=1
  fi
else
  missing_tool "kustomize (scripts/k8s/install-tools.sh kustomize)" || rc=1
fi

exit "$rc"
