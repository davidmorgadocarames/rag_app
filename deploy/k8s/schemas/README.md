# Vendored kubeconform schemas

The gate's `manifests` step (`scripts/gate.sh step_manifests`, delegating to
`scripts/k8s/smoke-16-1.sh`) validates the rendered `local` and `aks` overlays with
`kubeconform -strict`. Before this directory existed, kubeconform fetched every schema over
HTTPS from `raw.githubusercontent.com` at run time (the default Kubernetes schema location,
plus `-ignore-missing-schemas` to tolerate the CRDs it never had a schema for). A transient
network failure there failed the whole step with no code change involved, and every CRD
(`SealedSecret`, `Gateway`/`GatewayClass`/`HTTPRoute`, CloudNativePG's `Cluster`/
`ScheduledBackup`) was silently **skipped**, never actually validated.

The schemas under this directory are the exact set used by the `local` and `aks` overlays
(derived by rendering both with `kustomize build` and listing every distinct `kind`+
`apiVersion`) — nothing more. `scripts/k8s/smoke-16-1.sh` points kubeconform's
`-schema-location` at this local directory only; the step makes **no HTTP(S) request**.
`-ignore-missing-schemas` is no longer passed: every kind rendered by either overlay now has
a vendored schema, so a future manifest that introduces a kind with no vendored schema makes
the step **fail** (never silently skip) until that schema is added here.

## Layout

- `k8s/` — core/built-in kinds, named exactly as the upstream schema project names them
  (`{kind}-{short-group}-{version}.json`, e.g. `deployment-apps-v1.json`; no group segment for
  the core `v1` group, e.g. `service-v1.json`).
- `crds/{group}/{kind}_{version}.json` — the four CRD API groups the overlays use (8 files:
  `SealedSecret`, the `Gateway`/`GatewayClass`/`HTTPRoute` trio, CNPG's `Cluster`/
  `ScheduledBackup`, `ExternalSecret`/`SecretStore`), named `{lower-cased kind}_{version}.json`
  (the naming convention the CRDs-catalog below uses, kept for every file regardless of which
  source it actually comes from — see the table below).

## Sources, pins and sha256 (refreshed: 2026-12-26)

| File | Source | Pin | sha256 |
| --- | --- | --- | --- |
| `k8s/deployment-apps-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `92b7a333a49124f5300095d3e7786ca2038b7d6e602c309f73e90631377e4b0a` |
| `k8s/cronjob-batch-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `fb921edacc3ded080ca322233197727f8c110254ba3514e6faade5fa06513ae4` |
| `k8s/job-batch-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `967234ab9eb5477fd8e5538c83c85817a560aecc1aaf886fafbe8a4ac0972023` |
| `k8s/networkpolicy-networking-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `f6324cc464f62228b0418f438d167208e4f86c7e3677ba30f608e79a8b26ba79` |
| `k8s/poddisruptionbudget-policy-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `da73f50ad0264d73f668eecaa9959da65afe2846602a7a5c8fd51f7799d6a258` |
| `k8s/clusterrole-rbac-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `0777f91c4fa08bd3989b6db8c59dad0429a63dec8f59e883ff55c947a14d0d5f` |
| `k8s/clusterrolebinding-rbac-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `e2d0471b444cf7ea4fd69d7eba1b16e06215503bfbc650450c2b6ad9b40f863c` |
| `k8s/configmap-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `e0eaddebd677c08aa092b2da2264d86ac4fc34eed112b9fac2945b3f00c1e9b1` |
| `k8s/namespace-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `324fae677b98d1a6d54340db0c334d053e8ffbafceb3f73326e41de2610d5843` |
| `k8s/persistentvolumeclaim-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `5ec592cb5f004c0e24fa080dd84f48b9339cd0c82248a78d37b6a3e1b4d7ab34` |
| `k8s/service-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `8bf019854daed511e7c174896a898173fa65d88ec5937c687a37303d4cc9351b` |
| `k8s/serviceaccount-v1.json` | yannh/kubernetes-json-schema | `v1.34.11-standalone-strict` | `8193d6c3561475c6d3d5c44e1faedb1df53905373d904bc17015694326d659cf` |
| `crds/postgresql.cnpg.io/cluster_v1.json` | datreeio/CRDs-catalog | commit `61bcda00d70c1f40e6f4a5e51b5c159aac932860` | `a1ce79eb4a72a1a0f8348f93706b6c67598937d7f371da8cf6d92e09fedb4769` |
| `crds/postgresql.cnpg.io/scheduledbackup_v1.json` | datreeio/CRDs-catalog | commit `61bcda00d70c1f40e6f4a5e51b5c159aac932860` | `50efa2cae452b43dacf9a4aac5cd9dc99ce5bb97c828b8a631f608d1a30a25f2` |
| `crds/bitnami.com/sealedsecret_v1alpha1.json` | bitnami-labs/sealed-secrets (own CRD, not a third-party catalog) | tag `v0.41.2` | `46054344d76a4172bbc4c00fc4387646257db2066157f872fae2bf63d64a1215` |
| `crds/gateway.networking.k8s.io/gateway_v1.json` | kubernetes-sigs/gateway-api (own CRD bundle, not a third-party catalog) | tag `v1.6.1` | `4317fb3217d4f74a94f1ca91dd57914b2661cec2d16e08c2556868f8cce96e73` |
| `crds/gateway.networking.k8s.io/gatewayclass_v1.json` | kubernetes-sigs/gateway-api (own CRD bundle, not a third-party catalog) | tag `v1.6.1` | `26ff34c23c2300c8c671b98b6fdf69fd6876dc5a449a9845ed0693a9b579ea92` |
| `crds/gateway.networking.k8s.io/httproute_v1.json` | kubernetes-sigs/gateway-api (own CRD bundle, not a third-party catalog) | tag `v1.6.1` | `e163143e2bf0d3f62593a5ee4b329b00d9e604c0fcb16e241c4db6d12c37b440` |
| `crds/external-secrets.io/externalsecret_v1.json` | datreeio/CRDs-catalog | commit `949aa8790a8382b195262b7b0655f7c91989fb62` | `7634aa711997c50e952970bc149fad4b2ac9e1fbc90047bc43e28e8c2682d570` |
| `crds/external-secrets.io/secretstore_v1.json` | datreeio/CRDs-catalog | commit `949aa8790a8382b195262b7b0655f7c91989fb62` | `94db482fe614022da3c4280e18b3e5af3dec1dc90359a507b8d027306ebab012` |

`sealedsecret_v1alpha1.json` and the three `gateway.networking.k8s.io` files are no longer
sourced from the third-party CRDs-catalog: they are extracted straight from each project's own
CRD YAML at the exact tag that matches what this repo actually installs/targets (see the pins
above), via `refresh.sh`'s `fetch_crd_schema` (pulls `spec.versions[*].schema.openAPIV3Schema`
out of the raw `CustomResourceDefinition`). A raw `openAPIV3Schema` has no
`additionalProperties: false` anywhere by itself (the Kubernetes apiserver already prunes
unknown fields, so the CRD YAML never needs to say so) — `fetch_crd_schema` adds it to every
object sub-schema that defines `properties` and does not already opt out via
`x-kubernetes-preserve-unknown-fields: true`, mirroring the same strict conversion the
third-party catalogs below already apply themselves. Without this, kubeconform's own
`-strict` flag has nothing to reject an unknown field with on these 4 kinds — see
`backend/tests/test_gate_script.py`'s `vendored_crd_schema` tests for the negative/positive
controls that prove it. Pinned by git **tag**, never a bare 40-hex commit hash, for both: a commit
hash next to either CRD's name/group tripped a secret scanner's `generic-api-key` rule during
this change even with no `*SECRET*`-named shell variable involved (the value shape alone was
enough) — a version tag string carries no such risk, and is also more readable provenance.

## Known pin mismatches (self-reported)

- **Core kinds / Kubernetes version**: `scripts/k8s/install-tools.sh` pins `kubectl` to
  `1.37.2`, but `yannh/kubernetes-json-schema` had not published a `v1.37.x` directory at
  vendoring time (`v1.34.11` was the newest). The core-kind schemas below (Deployment, Job,
  Service, …) have been stable across these minors for every field this repo's manifests use;
  re-run `refresh.sh k8s` once a `v1.37.x` (or later) directory appears upstream.
- **external-secrets.io CRDs**: no external-secrets.io controller version is independently
  pinned anywhere else in this repo (the `aks` overlay's `ExternalSecret`/`SecretStore` are
  render/validate-only, never applied against a live controller, so there is no "actually
  installed version" to match against) — the CRDs-catalog's newest commit at vendoring time
  remains the best available schema for these two files only.

Resolved (no longer a known mismatch): **SealedSecret CRD** and **Gateway API CRDs**
(`Gateway`/`GatewayClass`/`HTTPRoute`) are now fetched from an exact-match source each —
Sealed Secrets' own `v0.41.2` release (matching `scripts/k8s/install-tools.sh`'s
`KUBESEAL_VERSION`) and the Gateway API's own `v1.6.1` release (matching
`GATEWAY_API_VERSION` pinned in Envoy Gateway's `v1.10.0` `Makefile`, confirmed by reading
that file at that tag) — rather than a third-party catalog's nearest available snapshot.

## Refreshing

Run `bash deploy/k8s/schemas/refresh.sh` (or `… k8s` / `… crds` for a subset), review the diff,
update the sha256 column above and the pin in `refresh.sh` itself, then re-run
`bash scripts/gate.sh --only manifests` before committing.
