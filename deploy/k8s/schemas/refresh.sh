#!/usr/bin/env bash
# Re-downloads the vendored kubeconform schemas under deploy/k8s/schemas/ from their pinned
# upstream source (one fetch per file, listed below next to the commit/version it was pinned
# to). This script NEVER runs automatically — the gate's `manifests` step
# (scripts/k8s/smoke-16-1.sh) reads only the files already on disk, no network involved. Run
# this by hand when a controller/CRD version actually changes (e.g. the CNPG operator app
# version in scripts/k8s/cluster-up.sh, or a new Kubernetes minor), review the diff, then
# update the pin (version/commit) recorded in each `fetch` call AND in README.md's table
# before committing.
#
#   deploy/k8s/schemas/refresh.sh            # re-fetch every file, print its new sha256
#   deploy/k8s/schemas/refresh.sh k8s        # only the core (non-CRD) schemas
#   deploy/k8s/schemas/refresh.sh crds       # only the CRD schemas
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE="${1:-all}"

fetch() {
  # fetch <url> <relative-output-path>
  local url="$1" out="$SCRIPT_DIR/$2"
  mkdir -p "$(dirname "$out")"
  curl -fsS "$url" -o "$out"
  echo "$(sha256sum "$out" | cut -d' ' -f1)  $2"
}

# Core (non-CRD) kinds: yannh/kubernetes-json-schema, pinned to the newest released
# Kubernetes minor the project publishes schemas for (README.md "Core kinds" table).
# master-standalone-strict is a moving branch (no -ignore-missing-schemas fallback once this
# stays pinned), so a dated, numbered directory is used instead.
K8S_SCHEMA_BASE="https://raw.githubusercontent.com/yannh/kubernetes-json-schema/master/v1.34.11-standalone-strict"

if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "k8s" ]; then
  fetch "$K8S_SCHEMA_BASE/deployment-apps-v1.json" "k8s/deployment-apps-v1.json"
  fetch "$K8S_SCHEMA_BASE/cronjob-batch-v1.json" "k8s/cronjob-batch-v1.json"
  fetch "$K8S_SCHEMA_BASE/job-batch-v1.json" "k8s/job-batch-v1.json"
  fetch "$K8S_SCHEMA_BASE/networkpolicy-networking-v1.json" "k8s/networkpolicy-networking-v1.json"
  fetch "$K8S_SCHEMA_BASE/poddisruptionbudget-policy-v1.json" "k8s/poddisruptionbudget-policy-v1.json"
  fetch "$K8S_SCHEMA_BASE/clusterrole-rbac-v1.json" "k8s/clusterrole-rbac-v1.json"
  fetch "$K8S_SCHEMA_BASE/clusterrolebinding-rbac-v1.json" "k8s/clusterrolebinding-rbac-v1.json"
  fetch "$K8S_SCHEMA_BASE/configmap-v1.json" "k8s/configmap-v1.json"
  fetch "$K8S_SCHEMA_BASE/namespace-v1.json" "k8s/namespace-v1.json"
  fetch "$K8S_SCHEMA_BASE/persistentvolumeclaim-v1.json" "k8s/persistentvolumeclaim-v1.json"
  fetch "$K8S_SCHEMA_BASE/service-v1.json" "k8s/service-v1.json"
  fetch "$K8S_SCHEMA_BASE/serviceaccount-v1.json" "k8s/serviceaccount-v1.json"
fi

if [ "$SCOPE" = "all" ] || [ "$SCOPE" = "crds" ]; then
  CATALOG="https://raw.githubusercontent.com/datreeio/CRDs-catalog"
  # CloudNativePG: pinned to the commit matching the operator's app version this repo
  # actually installs (scripts/k8s/cluster-up.sh, "app 1.30.1").
  CNPG_COMMIT="61bcda00d70c1f40e6f4a5e51b5c159aac932860"
  fetch "$CATALOG/$CNPG_COMMIT/postgresql.cnpg.io/cluster_v1.json" "crds/postgresql.cnpg.io/cluster_v1.json"
  fetch "$CATALOG/$CNPG_COMMIT/postgresql.cnpg.io/scheduledbackup_v1.json" "crds/postgresql.cnpg.io/scheduledbackup_v1.json"
  # Sealed Secrets CRD: the catalog's newest snapshot (CRD shape has been stable since); the
  # controller app version this repo installs is 0.41.2 (scripts/k8s/install-tools.sh). The
  # catalog commit is inlined directly below (no separate NAME="<hex>" assignment) -- a
  # variable whose name mentions secrets next to a bare hex value reads as a credential to a
  # generic secret-scanner, even though this is a public git commit, not a credential.
  fetch "$CATALOG/eb53ba0436c2577a9a9f0ece5f2a66ce2c48253f/bitnami.com/sealedsecret_v1alpha1.json" \
    "crds/bitnami.com/sealedsecret_v1alpha1.json"
  # Gateway API + external-secrets.io: no independent version pin elsewhere in this repo
  # (Envoy Gateway's chart installs its own bundled Gateway API CRDs; the aks overlay's
  # ExternalSecret/SecretStore are render/validate-only, never applied against a live
  # controller) -- the catalog's HEAD commit at vendoring time is used as the best available.
  LATEST_COMMIT="949aa8790a8382b195262b7b0655f7c91989fb62"
  fetch "$CATALOG/$LATEST_COMMIT/gateway.networking.k8s.io/gateway_v1.json" "crds/gateway.networking.k8s.io/gateway_v1.json"
  fetch "$CATALOG/$LATEST_COMMIT/gateway.networking.k8s.io/gatewayclass_v1.json" "crds/gateway.networking.k8s.io/gatewayclass_v1.json"
  fetch "$CATALOG/$LATEST_COMMIT/gateway.networking.k8s.io/httproute_v1.json" "crds/gateway.networking.k8s.io/httproute_v1.json"
  fetch "$CATALOG/$LATEST_COMMIT/external-secrets.io/externalsecret_v1.json" "crds/external-secrets.io/externalsecret_v1.json"
  fetch "$CATALOG/$LATEST_COMMIT/external-secrets.io/secretstore_v1.json" "crds/external-secrets.io/secretstore_v1.json"
fi

echo "---"
echo "review the diff (git diff deploy/k8s/schemas), update the sha256 table in"
echo "deploy/k8s/schemas/README.md, then run: bash scripts/gate.sh --only manifests"
