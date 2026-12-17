#!/usr/bin/env bash
# 16a-s3-auth fix round 1 (DA-16a-s3-auth-3, F43): regenerates the THREE SeaweedFS-related
# SealedSecrets in deploy/k8s/overlays/local/sealed-secrets.yaml (seaweedfs-s3-config,
# seaweedfs-credentials, seaweedfs-admin-credentials) after the identity split -- the WRITE
# identity ("backup-writer", actions Read/Write/List/Tagging/GetBucketObjectLockConfiguration/
# GetObjectRetention, used by CNPG's Barman Cloud client and objlock-drill-cronjob.yaml) and the
# ADMIN identity ("admin", actions Admin, used ONLY by objlock-init-job.yaml at install time).
# Same convention the existing sealed-secrets.yaml header already documents for every value in
# that file: "a disposable, randomly generated, local-development-only value with no meaning
# outside this k3d cluster ... never printed to a file, never reused anywhere else".
#
# MUST be run by a human, in their own terminal, against the already-running k3d cluster
# (scripts/k8s/cluster-up.sh / cluster-start.sh) -- never by an agent (F43: no agent reads,
# prints or generates real/cluster-bound secret material). This script itself never prints a
# generated credential value; only the resulting encrypted SealedSecret YAML (ciphertext --
# already committed in cleartext in sealed-secrets.yaml today, decryptable only by the
# cluster's own Sealed Secrets private key) is written to disk.
#
# Usage (from the repo root, kubectl already pointed at the k3d cluster):
#   scripts/k8s/seal-seaweedfs-identities.sh
# Then review the diff (`git diff deploy/k8s/overlays/local/sealed-secrets.yaml` -- a ciphertext
# diff, safe to read) and re-apply: `kubectl apply -f deploy/k8s/overlays/local/sealed-secrets.yaml`
# (or re-run scripts/k8s/deploy-local.sh), then re-run objlock-init-job.yaml (it is idempotent)
# so the new admin identity re-applies the Deny policy under its new ARN.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TARGET="$REPO_ROOT/deploy/k8s/overlays/local/sealed-secrets.yaml"
NAMESPACE="secrag"

die() { echo "seal-seaweedfs-identities.sh: $*" >&2; exit 1; }
log() { echo "[seal-seaweedfs-identities] $*"; }

command -v kubeseal >/dev/null || die "kubeseal not found (scripts/k8s/install-tools.sh kubeseal)"
command -v kubectl >/dev/null || die "kubectl not found (scripts/k8s/install-tools.sh kubectl)"
command -v openssl >/dev/null || die "openssl not found"
[ -f "$TARGET" ] || die "$TARGET not found"

kubectl get namespace "$NAMESPACE" >/dev/null 2>&1 || die "namespace $NAMESPACE not reachable -- is the k3d cluster up? (scripts/k8s/cluster-up.sh, orchestrator-run only)"

# Auto-discover the Sealed Secrets controller's Service name (helm release "sealed-secrets" in
# kube-system, per scripts/k8s/cluster-up.sh -- the chart's fullname can differ from kubeseal's
# own default "sealed-secrets-controller").
controller_name="$(kubectl -n kube-system get svc -l app.kubernetes.io/name=sealed-secrets \
  -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
[ -n "$controller_name" ] || controller_name="sealed-secrets"
log "using Sealed Secrets controller Service '$controller_name' in kube-system"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/seal-seaweedfs.XXXXXX")"
# shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
cleanup() {
  # Overwrite before removing -- belt-and-suspenders on top of mktemp's own 0700 perms; this
  # directory held plaintext credential values, however briefly.
  find "$tmp_dir" -type f -exec sh -c 'head -c "$(wc -c < "$1")" /dev/urandom > "$1"' _ {} \; 2>/dev/null || true
  rm -rf -- "$tmp_dir"
}
trap cleanup EXIT
chmod 700 "$tmp_dir"

admin_access_key="ADMIN$(openssl rand -hex 8 | tr '[:lower:]' '[:upper:]')"
admin_secret_key="$(openssl rand -hex 32)"
write_access_key="WRITE$(openssl rand -hex 8 | tr '[:lower:]' '[:upper:]')"
write_secret_key="$(openssl rand -hex 32)"

# 1. seaweedfs-s3-config: the server's own identities file (mounted by
#    deploy/k8s/base/services/seaweedfs.yaml). Two identities, matching the Docker-mode shape
#    in deploy/backup/compose.backup.yml and the --write-identity-name default
#    ("backup-writer") scripts/backup/local/s3_objlock.py and the k8s manifests assume.
s3_config_file="$tmp_dir/s3_config.json"
cat > "$s3_config_file" <<EOF
{"identities":[
  {"name":"admin","credentials":[{"accessKey":"$admin_access_key","secretKey":"$admin_secret_key"}],"actions":["Admin"]},
  {"name":"backup-writer","credentials":[{"accessKey":"$write_access_key","secretKey":"$write_secret_key"}],"actions":["Read","Write","List","Tagging","GetBucketObjectLockConfiguration","GetObjectRetention"]}
]}
EOF
chmod 600 "$s3_config_file"

seal_secret() {
  # $1 = secret name, $2 = plain Secret manifest file -> prints the SealedSecret YAML on stdout
  kubeseal --format=yaml --controller-name="$controller_name" --controller-namespace=kube-system \
    < "$2"
}

s3_config_secret="$tmp_dir/s3_config.secret.yaml"
cat > "$s3_config_secret" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: seaweedfs-s3-config
  namespace: $NAMESPACE
type: Opaque
stringData:
  s3_config.json: |
$(sed 's/^/    /' "$s3_config_file")
EOF
chmod 600 "$s3_config_secret"
s3_config_sealed="$tmp_dir/s3_config.sealed.yaml"
seal_secret seaweedfs-s3-config "$s3_config_secret" > "$s3_config_sealed"

# 2. seaweedfs-credentials: the WRITE identity -- what CNPG's Barman Cloud client
#    (deploy/k8s/base/cnpg/cluster.yaml) and objlock-drill-cronjob.yaml read. Never the admin
#    identity.
write_secret="$tmp_dir/write.secret.yaml"
cat > "$write_secret" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: seaweedfs-credentials
  namespace: $NAMESPACE
type: Opaque
stringData:
  ACCESS_KEY_ID: "$write_access_key"
  SECRET_ACCESS_KEY: "$write_secret_key"
EOF
chmod 600 "$write_secret"
write_sealed="$tmp_dir/write.sealed.yaml"
seal_secret seaweedfs-credentials "$write_secret" > "$write_sealed"

# 3. seaweedfs-admin-credentials: the ADMIN identity -- NEW secret, read only by
#    objlock-init-job.yaml, never mounted into a recurring Job/CronJob/Pod.
admin_secret="$tmp_dir/admin.secret.yaml"
cat > "$admin_secret" <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: seaweedfs-admin-credentials
  namespace: $NAMESPACE
type: Opaque
stringData:
  ACCESS_KEY_ID: "$admin_access_key"
  SECRET_ACCESS_KEY: "$admin_secret_key"
EOF
chmod 600 "$admin_secret"
admin_sealed="$tmp_dir/admin.sealed.yaml"
seal_secret seaweedfs-admin-credentials "$admin_secret" > "$admin_sealed"

log "sealed all 3 Secrets -- never printed any plaintext credential"
log "writing the 3 sealed blocks into $TARGET (manual review required before committing)"

python3 - "$TARGET" "$s3_config_sealed" "$write_sealed" "$admin_sealed" <<'PYEOF'
import re
import sys

target_path, s3_config_path, write_path, admin_path = sys.argv[1:5]

with open(target_path, encoding="utf-8") as f:
    text = f.read()


def replace_or_append(text: str, name: str, new_doc: str) -> str:
    # Each SealedSecret in this file is its own "---"-separated YAML document. Replace the
    # document whose `metadata.name:` (the top-level one, not `template.metadata.name`) matches;
    # append a new document (with a leading separator) if no match exists yet.
    docs = text.split("\n---\n")
    pattern = re.compile(r"^metadata:\n  name: " + re.escape(name) + r"\n", re.MULTILINE)
    for i, doc in enumerate(docs):
        if pattern.search(doc):
            docs[i] = new_doc.strip("\n")
            return "\n---\n".join(docs)
    return text.rstrip("\n") + "\n---\n" + new_doc.strip("\n") + "\n"


with open(s3_config_path, encoding="utf-8") as f:
    text = replace_or_append(text, "seaweedfs-s3-config", f.read())
with open(write_path, encoding="utf-8") as f:
    text = replace_or_append(text, "seaweedfs-credentials", f.read())
with open(admin_path, encoding="utf-8") as f:
    text = replace_or_append(text, "seaweedfs-admin-credentials", f.read())

with open(target_path, "w", encoding="utf-8") as f:
    f.write(text)
PYEOF

log "done. Next steps (run yourself):"
log "  git diff $TARGET   # ciphertext only, safe to read"
log "  kubectl apply -f $TARGET"
log "  kubectl apply -f $REPO_ROOT/deploy/k8s/base/backup/objlock-init-job.yaml --dry-run=client -o yaml | kubectl replace --force -f -   # or just re-run deploy-local.sh"
log "  kubectl delete job backup-objlock-init -n $NAMESPACE --ignore-not-found && kubectl apply -f $REPO_ROOT/deploy/k8s/base/backup/objlock-init-job.yaml   # re-applies the Deny policy under the new admin identity"
