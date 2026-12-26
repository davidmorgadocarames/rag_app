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
#
# Needs python3 with PyYAML on PATH for the two CRDs fetched straight from their own
# project's exact-tag CRD bundle (fetch_crd_schema below extracts spec.versions[*].schema.
# openAPIV3Schema from the raw CustomResourceDefinition YAML -- the same JSON Schema shape
# kubeconform expects, no transformation needed).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE="${1:-all}"

fetch() {
  # fetch <url> <relative-output-path> -- for a schema already published in kubeconform's
  # own JSON shape (yannh/kubernetes-json-schema, datreeio/CRDs-catalog).
  local url="$1" out="$SCRIPT_DIR/$2"
  mkdir -p "$(dirname "$out")"
  curl -fsS "$url" -o "$out"
  echo "$(sha256sum "$out" | cut -d' ' -f1)  $2"
}

fetch_crd_schema() {
  # fetch_crd_schema <crd-bundle-url> <crd-metadata-name> <crd-version> <relative-output-path>
  # Downloads a project's own CustomResourceDefinition YAML (its exact installed/pinned
  # release, not a third-party catalog snapshot) and extracts the one version's
  # openAPIV3Schema -- the exact JSON Schema kubeconform needs, straight from the source of
  # truth. A raw openAPIV3Schema has no `additionalProperties: false` anywhere (Kubernetes'
  # own apiserver already enforces pruning, so the CRD YAML never needs to say so) -- without
  # it, kubeconform's own `-strict` has nothing to reject an unknown field WITH on every
  # object sub-schema that defines `properties`, silently accepting typos/renamed fields.
  # The third-party catalogs this repo also vendors from (CRDs-catalog, kubernetes-json-
  # schema) already run this same "openapi2jsonschema" strict conversion themselves; this
  # mirrors it here so a schema from either kind of source is equally strict: every object
  # sub-schema with `properties` and neither an existing `additionalProperties` key nor
  # `x-kubernetes-preserve-unknown-fields: true` gets `additionalProperties: false` added.
  local url="$1" crd_name="$2" crd_version="$3" out="$SCRIPT_DIR/$4" bundle
  mkdir -p "$(dirname "$out")"
  bundle="$(mktemp)"
  curl -fsSL "$url" -o "$bundle"
  python3 - "$bundle" "$crd_name" "$crd_version" "$out" <<'PY'
import json
import sys

import yaml

bundle_path, crd_name, crd_version, out_path = sys.argv[1:5]
with open(bundle_path) as f:
    docs = [d for d in yaml.safe_load_all(f) if d]
crd = next(
    d for d in docs if d.get("kind") == "CustomResourceDefinition" and d["metadata"]["name"] == crd_name
)
version = next(v for v in crd["spec"]["versions"] if v["name"] == crd_version)
schema = version["schema"]["openAPIV3Schema"]


def close_objects(node):
    """Recursively add additionalProperties: false to every object sub-schema that
    defines `properties` and does not already have an additionalProperties key or opt out
    via x-kubernetes-preserve-unknown-fields: true."""
    if not isinstance(node, dict):
        return
    if (
        "properties" in node
        and "additionalProperties" not in node
        and node.get("x-kubernetes-preserve-unknown-fields") is not True
    ):
        node["additionalProperties"] = False
    for key, value in node.items():
        if key == "properties" and isinstance(value, dict):
            for sub in value.values():
                close_objects(sub)
        elif key == "items":
            close_objects(value)
        elif key == "additionalProperties" and isinstance(value, dict):
            close_objects(value)
        elif key in ("oneOf", "anyOf", "allOf") and isinstance(value, list):
            for sub in value:
                close_objects(sub)


close_objects(schema)

with open(out_path, "w") as f:
    json.dump(schema, f, indent=2, sort_keys=True)
    f.write("\n")
PY
  rm -f "$bundle"
  echo "$(sha256sum "$out" | cut -d' ' -f1)  $4"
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
  # actually installs (scripts/k8s/cluster-up.sh, "app 1.30.1"). The CRDs-catalog repo has
  # no per-release tag that lines up with a specific CNPG app version, only commits, so this
  # stays commit-pinned -- "COMMIT" carries no secret-like word, so this value shape was
  # never flagged by a secret scanner.
  CNPG_COMMIT="61bcda00d70c1f40e6f4a5e51b5c159aac932860"
  fetch "$CATALOG/$CNPG_COMMIT/postgresql.cnpg.io/cluster_v1.json" "crds/postgresql.cnpg.io/cluster_v1.json"
  fetch "$CATALOG/$CNPG_COMMIT/postgresql.cnpg.io/scheduledbackup_v1.json" "crds/postgresql.cnpg.io/scheduledbackup_v1.json"

  # Sealed Secrets CRD: fetched straight from the exact controller release this repo installs
  # (scripts/k8s/install-tools.sh's KUBESEAL_VERSION, "app 0.41.2") -- an exact match, not a
  # third-party catalog's nearest snapshot. Uses a git TAG (v0.41.2), never a bare commit
  # hash, by design: a 40-hex value next to this CRD's name/group ("sealed secrets"/
  # "bitnami.com") previously tripped a secret scanner's generic-api-key rule even with no
  # "SECRET"-named shell variable involved (the value shape alone was enough) -- a tag string
  # carries no such risk.
  fetch_crd_schema \
    "https://raw.githubusercontent.com/bitnami-labs/sealed-secrets/v0.41.2/helm/sealed-secrets/crds/bitnami.com_sealedsecrets.yaml" \
    "sealedsecrets.bitnami.com" "v1alpha1" "crds/bitnami.com/sealedsecret_v1alpha1.json"

  # Gateway API (Gateway/GatewayClass/HTTPRoute): fetched straight from the Gateway API
  # project's own release matching what Envoy Gateway 1.10.0 actually bundles -- its
  # Makefile pins GATEWAY_API_VERSION=v1.6.1 (kubernetes-sigs/gateway-api), confirmed by
  # reading that Makefile at the envoyproxy/gateway v1.10.0 tag. An exact match, like CNPG
  # and Sealed Secrets above -- no longer the catalog's best-effort HEAD commit.
  GWAPI_BUNDLE="https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml"
  fetch_crd_schema "$GWAPI_BUNDLE" "gateways.gateway.networking.k8s.io" "v1" \
    "crds/gateway.networking.k8s.io/gateway_v1.json"
  fetch_crd_schema "$GWAPI_BUNDLE" "gatewayclasses.gateway.networking.k8s.io" "v1" \
    "crds/gateway.networking.k8s.io/gatewayclass_v1.json"
  fetch_crd_schema "$GWAPI_BUNDLE" "httproutes.gateway.networking.k8s.io" "v1" \
    "crds/gateway.networking.k8s.io/httproute_v1.json"

  # external-secrets.io: no independent version pin exists anywhere else in this repo (the
  # aks overlay's ExternalSecret/SecretStore are render/validate-only, never applied against
  # a live controller) -- the catalog's HEAD commit at vendoring time remains the best
  # available source. "LATEST_COMMIT" carries no secret-like word either.
  LATEST_COMMIT="949aa8790a8382b195262b7b0655f7c91989fb62"
  fetch "$CATALOG/$LATEST_COMMIT/external-secrets.io/externalsecret_v1.json" "crds/external-secrets.io/externalsecret_v1.json"
  fetch "$CATALOG/$LATEST_COMMIT/external-secrets.io/secretstore_v1.json" "crds/external-secrets.io/secretstore_v1.json"
fi

echo "---"
echo "review the diff (git diff deploy/k8s/schemas), update the sha256 table in"
echo "deploy/k8s/schemas/README.md, then run: bash scripts/gate.sh --only manifests"
