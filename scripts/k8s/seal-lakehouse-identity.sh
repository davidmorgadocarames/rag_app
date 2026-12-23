#!/usr/bin/env bash
# T19.1.1 (DEC-175 Q2, P19-D1): seals the ONE identity ("lakehouse") the dedicated lakehouse S3
# store (deploy/k8s/base/services/lakehouse-s3.yaml) uses, into
# deploy/k8s/overlays/local/sealed-secrets.yaml -- the pattern copied from
# scripts/k8s/seal-seaweedfs-identities.sh, simplified: this store has exactly one caller
# (Dagster/the lakehouse tooling, 19-A2+, always via `kubectl port-forward` on 127.0.0.1, never
# in-cluster) and exactly one bucket, so one identity with Admin actions suffices (no
# write/admin split -- see lakehouse-s3.yaml's own comment for why). Writes TWO Secrets:
#   - lakehouse-s3-config: the server's own identities file (mounted by lakehouse-s3.yaml)
#   - lakehouse-credentials: the SAME identity's access/secret key pair, for clients
#     (the bucket-init step below, and later Dagster/delta-rs via port-forward)
# NEVER touches seaweedfs-s3-config/seaweedfs-credentials/seaweedfs-admin-credentials (the
# BACKUP store's identities, DEC-147) -- this is a completely separate store/Secret set.
#
# MUST be run by a human, in their own terminal, against the already-running k3d cluster
# (scripts/k8s/cluster-up.sh / cluster-start.sh) -- never by an agent (F43: no agent reads,
# prints or generates real/cluster-bound secret material). This script itself never prints a
# generated credential value; only the resulting encrypted SealedSecret YAML (ciphertext --
# already committed in cleartext in sealed-secrets.yaml today, decryptable only by the
# cluster's own Sealed Secrets private key) is written to disk.
#
# Usage (from the repo root, kubectl already pointed at the k3d cluster):
#   scripts/k8s/seal-lakehouse-identity.sh
# Then review the diff (`git diff deploy/k8s/overlays/local/sealed-secrets.yaml` -- a ciphertext
# diff, safe to read) and re-apply: `kubectl apply -f deploy/k8s/overlays/local/sealed-secrets.yaml`
# (or re-run scripts/k8s/deploy-local.sh), then create the `lakehouse` bucket once (idempotent):
#   kubectl -n secrag wait --for=condition=Available deployment/lakehouse-s3 --timeout=60s
#   kubectl -n secrag port-forward svc/lakehouse-s3 18339:8333 &
#   ACCESS_KEY_ID=$(kubectl -n secrag get secret lakehouse-credentials -o jsonpath='{.data.ACCESS_KEY_ID}' | base64 -d) \
#   SECRET_ACCESS_KEY=$(kubectl -n secrag get secret lakehouse-credentials -o jsonpath='{.data.SECRET_ACCESS_KEY}' | base64 -d) \
#   python3 scripts/backup/local/s3_objlock.py init-plain-bucket --endpoint http://127.0.0.1:18339 --bucket lakehouse
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TARGET="$REPO_ROOT/deploy/k8s/overlays/local/sealed-secrets.yaml"
NAMESPACE="secrag"

die() { echo "seal-lakehouse-identity.sh: $*" >&2; exit 1; }
log() { echo "[seal-lakehouse-identity] $*"; }

command -v kubeseal >/dev/null || die "kubeseal not found (scripts/k8s/install-tools.sh kubeseal)"
command -v kubectl >/dev/null || die "kubectl not found (scripts/k8s/install-tools.sh kubectl)"
command -v openssl >/dev/null || die "openssl not found"
[ -f "$TARGET" ] || die "$TARGET not found"

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || die "namespace $NAMESPACE not reachable -- is the k3d cluster up? (scripts/k8s/cluster-up.sh, orchestrator-run only)"

controller_name="$(kubectl -n kube-system get svc -l app.kubernetes.io/name=sealed-secrets \
  -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
[ -n "$controller_name" ] || controller_name="sealed-secrets"
log "using Sealed Secrets controller Service '$controller_name' in kube-system"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/seal-lakehouse.XXXXXX")"
# shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
cleanup() {
  find "$tmp_dir" -type f -exec sh -c 'head -c "$(wc -c < "$1")" /dev/urandom > "$1"' _ {} \; 2>/dev/null || true
  rm -rf -- "$tmp_dir"
}
trap cleanup EXIT
chmod 700 "$tmp_dir"

access_key="LAKE$(openssl rand -hex 8 | tr '[:lower:]' '[:upper:]')"
secret_key="$(openssl rand -hex 32)"

# 1. lakehouse-s3-config: the server's own identities file (mounted by lakehouse-s3.yaml). One
#    identity, Admin actions (the only caller, scoped to the only bucket on this store).
s3_config_file="$tmp_dir/s3_config.json"
cat > "$s3_config_file" <<EOF
{"identities":[
  {"name":"lakehouse","credentials":[{"accessKey":"$access_key","secretKey":"$secret_key"}],"actions":["Admin"]}
]}
EOF
chmod 600 "$s3_config_file"

seal_secret() {
  kubeseal --format=yaml --controller-name="$controller_name" --controller-namespace=kube-system \
    < "$2"
}

s3_config_secret="$tmp_dir/s3_config.secret.yaml"
cat > "$s3_config_secret" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: lakehouse-s3-config
  namespace: $NAMESPACE
type: Opaque
stringData:
  s3_config.json: |
$(sed 's/^/    /' "$s3_config_file")
EOF
chmod 600 "$s3_config_secret"
s3_config_sealed="$tmp_dir/s3_config.sealed.yaml"
seal_secret lakehouse-s3-config "$s3_config_secret" > "$s3_config_sealed"

# 2. lakehouse-credentials: the SAME identity's access/secret key pair, for clients (bucket
#    init, Dagster/delta-rs via port-forward).
creds_secret="$tmp_dir/creds.secret.yaml"
cat > "$creds_secret" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: lakehouse-credentials
  namespace: $NAMESPACE
type: Opaque
stringData:
  ACCESS_KEY_ID: "$access_key"
  SECRET_ACCESS_KEY: "$secret_key"
EOF
chmod 600 "$creds_secret"
creds_sealed="$tmp_dir/creds.sealed.yaml"
seal_secret lakehouse-credentials "$creds_secret" > "$creds_sealed"

log "sealed both Secrets -- never printed any plaintext credential"
log "writing the 2 sealed blocks into $TARGET (manual review required before committing)"

python3 - "$TARGET" "$s3_config_sealed" "$creds_sealed" <<'PYEOF'
import re
import sys

target_path, s3_config_path, creds_path = sys.argv[1:4]

with open(target_path, encoding="utf-8") as f:
    text = f.read()


def replace_or_append(text: str, name: str, new_doc: str) -> str:
    docs = text.split("\n---\n")
    pattern = re.compile(r"^metadata:\n  name: " + re.escape(name) + r"\n", re.MULTILINE)
    for i, doc in enumerate(docs):
        if pattern.search(doc):
            docs[i] = new_doc.strip("\n")
            return "\n---\n".join(docs)
    return text.rstrip("\n") + "\n---\n" + new_doc.strip("\n") + "\n"


with open(s3_config_path, encoding="utf-8") as f:
    text = replace_or_append(text, "lakehouse-s3-config", f.read())
with open(creds_path, encoding="utf-8") as f:
    text = replace_or_append(text, "lakehouse-credentials", f.read())

with open(target_path, "w", encoding="utf-8") as f:
    f.write(text)
PYEOF

log "done. Next steps (run yourself):"
log "  git diff $TARGET   # ciphertext only, safe to read"
log "  kubectl apply -f $TARGET   # or re-run deploy-local.sh"
log "  create the 'lakehouse' bucket once -- see this script's own header comment for the port-forward + init-plain-bucket command"
