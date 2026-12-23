#!/usr/bin/env bash
# k8s-db-least-priv (review H1+M3+M8): seals the 4 new least-privilege DB credential keys
# (SECRAG_APP_PASSWORD, SECRAG_APP_DATABASE_URL, SECRAG_RETENTION_PASSWORD,
# SECRAG_RETENTION_DATABASE_URL) into the EXISTING app-secrets SealedSecret document inside
# deploy/k8s/overlays/local/sealed-secrets.yaml -- that file carries SIX SealedSecret documents
# today (app-secrets, secrag-db-credentials, seaweedfs-credentials, seaweedfs-s3-config,
# valkey-credentials, seaweedfs-admin-credentials). Uses `kubeseal --merge-into`, which adds
# only the keys present in the Secret piped to it into the matching document (by namespace +
# name) and leaves every other document in the file, and every pre-existing key of app-secrets
# itself, byte-identical -- unlike scripts/k8s/seal-seaweedfs-identities.sh's own document-
# replace approach (correct there because that script regenerates every key of the 3 Secrets it
# owns; wrong here, since regenerating the whole app-secrets document from only these 4 keys
# would drop its other 8 already-sealed keys).
#
# Same convention the existing sealed-secrets.yaml header already documents for every value in
# that file: "a disposable, randomly generated, local-development-only value with no meaning
# outside this k3d cluster ... never printed to a file, never reused anywhere else".
#
# MUST be run by a human, in their own terminal, against the already-running k3d cluster
# (scripts/k8s/cluster-up.sh / cluster-start.sh) -- never by an agent (F43: no agent reads,
# prints or generates real/cluster-bound secret material). This script never prints a generated
# credential value, a connection string, or a key name -- only "sealed 4 keys" at the end.
#
# Refuses outright if any of the 4 keys already exist in app-secrets, unless `--rotate` is
# passed -- re-sealing after a real rotation is a deliberate choice, never an accidental
# overwrite of a value something else already depends on.
#
# Usage (from the repo root, kubectl already pointed at the k3d cluster):
#   scripts/k8s/seal-db-app-roles.sh [--rotate]
# Then review the diff yourself (`git diff deploy/k8s/overlays/local/sealed-secrets.yaml` --
# ciphertext only, safe to read) and re-apply (`kubectl apply -f
# deploy/k8s/overlays/local/sealed-secrets.yaml`, or re-run scripts/k8s/deploy-local.sh).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# SEAL_DB_APP_ROLES_TARGET_OVERRIDE: test-only hook (same convention as other scripts/k8s/*.sh
# test-only env overrides) -- a real run never sets it, always sealing the repo's own file.
TARGET="${SEAL_DB_APP_ROLES_TARGET_OVERRIDE:-$REPO_ROOT/deploy/k8s/overlays/local/sealed-secrets.yaml}"
NAMESPACE="secrag"
SECRET_NAME="app-secrets"
NEW_KEYS="SECRAG_APP_PASSWORD SECRAG_APP_DATABASE_URL SECRAG_RETENTION_PASSWORD SECRAG_RETENTION_DATABASE_URL"

rotate=0
for arg in "$@"; do
  case "$arg" in
    --rotate) rotate=1 ;;
    *)
      echo "seal-db-app-roles.sh: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

die() {
  echo "seal-db-app-roles.sh: $*" >&2
  exit 1
}

command -v kubeseal >/dev/null || die "kubeseal not found (scripts/k8s/install-tools.sh kubeseal)"
command -v kubectl >/dev/null || die "kubectl not found (scripts/k8s/install-tools.sh kubectl)"
command -v openssl >/dev/null || die "openssl not found"
command -v python3 >/dev/null || die "python3 not found"
[ -f "$TARGET" ] || die "$TARGET not found"

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 \
  || die "namespace $NAMESPACE not reachable -- is the k3d cluster up? (scripts/k8s/cluster-up.sh, orchestrator-run only)"

# Same regex-based document lookup convention as seal-seaweedfs-identities.sh's own
# replace_or_append (matches the TOP-LEVEL metadata.name, never template.metadata.name, which
# is indented deeper) -- read-only here: only key NAMES are extracted, never a ciphertext value.
existing_keys="$(python3 - "$TARGET" "$SECRET_NAME" <<'PYEOF'
import re
import sys

target_path, name = sys.argv[1:3]
with open(target_path, encoding="utf-8") as f:
    text = f.read()
pattern = re.compile(r"^metadata:\n  name: " + re.escape(name) + r"\n", re.MULTILINE)
for doc in text.split("\n---\n"):
    if pattern.search(doc):
        block = re.search(r"\n  encryptedData:\n((?:    [A-Za-z0-9_]+:.*\n)*)", doc)
        keys = re.findall(r"^    ([A-Za-z0-9_]+):", block.group(1), re.MULTILINE) if block else []
        print("\n".join(keys))
        break
PYEOF
)"

if [ "$rotate" -ne 1 ]; then
  for key in $NEW_KEYS; do
    if printf '%s\n' "$existing_keys" | grep -qx "$key"; then
      die "key $key already exists in $SECRET_NAME -- pass --rotate to deliberately re-seal it"
    fi
  done
fi

# Auto-discover the Sealed Secrets controller's Service name (same convention as
# seal-seaweedfs-identities.sh -- the chart's fullname can differ from kubeseal's own default).
controller_name="$(kubectl -n kube-system get svc -l app.kubernetes.io/name=sealed-secrets \
  -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
[ -n "$controller_name" ] || controller_name="sealed-secrets"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/seal-db-app-roles.XXXXXX")"
# shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
cleanup() {
  # Overwrite before removing -- belt-and-suspenders on top of mktemp's own 0700 perms; this
  # directory held plaintext credential values, however briefly.
  find "$tmp_dir" -type f -exec sh -c 'head -c "$(wc -c < "$1")" /dev/urandom > "$1"' _ {} \; 2>/dev/null || true
  rm -rf -- "$tmp_dir"
}
trap cleanup EXIT
chmod 700 "$tmp_dir"

app_password="$(openssl rand -hex 32)"
retention_password="$(openssl rand -hex 32)"
# In-cluster CNPG RW service (confirmed live: `kubectl -n secrag get svc` lists `secrag-pg-rw`),
# same role/credential shape as the compose DATABASE_URL (postgresql+psycopg://<role>:<password>@db:5432/rag).
db_host="secrag-pg-rw.secrag.svc.cluster.local"

secret_file="$tmp_dir/app-secrets.secret.yaml"
cat > "$secret_file" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: $SECRET_NAME
  namespace: $NAMESPACE
type: Opaque
stringData:
  SECRAG_APP_PASSWORD: "$app_password"
  SECRAG_APP_DATABASE_URL: "postgresql+psycopg://secrag_app:${app_password}@${db_host}:5432/rag"
  SECRAG_RETENTION_PASSWORD: "$retention_password"
  SECRAG_RETENTION_DATABASE_URL: "postgresql+psycopg://secrag_retention:${retention_password}@${db_host}:5432/rag"
EOF
chmod 600 "$secret_file"

kubeseal --format=yaml --controller-name="$controller_name" --controller-namespace=kube-system \
  --merge-into "$TARGET" < "$secret_file"

echo "sealed 4 keys"
