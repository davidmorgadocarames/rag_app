# ADR phase 16 — Kubernetes on k3d

- **Status:** **16-A + 16-B (toolchain/cluster + manifests, T16.0.1–T16.1.6) code-complete** on
  `phase-16-kubernetes`, not yet promoted. This ADR records decisions as each block of Phase 16
  lands; it will gain further sections (health/rollouts, autoscaling, cluster security,
  observability) as blocks 16-C…16-F complete.
- **Related:** the private Phase 16 planning record (P16-D1…D4, TF32–TF37),
  [ADR phase 11](adr_phase11_stability.md) (T11.0.12's native-Ollama-from-container pattern,
  reused here for native-Ollama-from-pod). Phase 15's ADR (signed images / restricted role,
  consumed from T16.4.4 on) has not landed yet at this branch's base — link added once it exists.

## Context

Phase 16 runs the whole app on a local multi-node Kubernetes cluster (k3d) with production
practices — health probes, zero-downtime rollouts, autoscaling, NetworkPolicies, signed images —
while keeping an AKS overlay rendered-and-validated-only (never deployed; cost). Everything here
is local: no Azure cost, no production exposure.

## Decisions

### 16-A — Toolchain + local cluster (T16.0.1–T16.0.6)

**Toolchain (T16.0.2).** `scripts/k8s/install-tools.sh` pins k3d 5.9.0, kubectl 1.37.2, helm
4.3.2, kustomize 5.8.3, k6 2.4.0, kubeconform 0.8.0, kube-linter 0.8.3 and cosign 3.1.4, installed
as user binaries under `~/.local/opt/<tool>-<version>` with `~/.local/bin` symlinks — same
atomic stage-then-rename pattern as `scripts/prereqs/install.sh`. Every SHA-256 was cross-checked
against the project's own published checksum file (`kubectl.sha256`, k3d's `checksums.txt`,
helm's `.sha256sum`, kustomize's `checksums.txt`, k6's `*-checksums.txt`, kubeconform's
`CHECKSUMS`, cosign's `cosign_checksums.txt`) at pin time, **except kube-linter**: v0.8.3
publishes no plain checksum file for its Linux asset, only `.sigstore.json` keyless-signature
bundles, and `cosign verify-blob --bundle … ` against that bundle failed with "failed to verify
log inclusion: transparency log certificate does not match" (most likely a bundle-format
mismatch between that release and cosign 3.1.4, not an actual tampering signal — the binary's
SHA-256 was still recomputed directly from the HTTPS download, the same provenance level
`scripts/prereqs/install.sh` already relies on for several of its own pins that have no
published checksum file either). Re-verify kube-linter's pin independently before any future
version bump.

**Cluster (T16.0.3).** `scripts/k8s/cluster-up.sh` / `cluster-down.sh` create a k3d cluster named
`secrag`: 1 server + 2 agents, Traefik disabled (`--k3s-arg --disable=traefik@server:0` — Envoy
Gateway takes over at T16.1.1), a k3d-managed local image registry (`secrag-registry`, port
5050), and Docker memory limits per node (`--servers-memory 2g --agents-memory 1g`). Both scripts
are idempotent (`cluster-up.sh` starts an existing cluster rather than recreating it;
`cluster-down.sh` is a no-op if the cluster does not exist). The Sealed Secrets controller's
active key (added at T16.1.3) is backed up/restored outside git via `age`
(`scripts/k8s/sealed-secrets-key.sh`, default path `~/.secrag-k8s/sealed-secrets-key.age`,
0600, never a git work tree) — both subcommands are no-ops today (the controller does not exist
yet) and the round-trip is proven with a disposable Secret + disposable age keypair in
`scripts/k8s/smoke-16-0.sh`, never a real key.

**Native Ollama from pods (T16.0.4).** Reuses the T11.0.12 Docker-Compose pattern: no Ollama
container runs in the cluster. A selector-less Service `ollama-host` in the `secrag` namespace
(`deploy/k8s/base/ollama/service.yaml`) is paired with a hand-managed `EndpointSlice`
(`endpointslice.yaml.tmpl`, rendered with `envsubst` by `cluster-up.sh`) pointing at the host's
resolved IP. The host IP is resolved by `docker exec`-ing into the k3d server node container and
running `nslookup host.docker.internal` there (the k3s node image ships no `getent`), on every
`cluster-up.sh` run — container/VM IPs are not stable across a teardown/recreate cycle. Proven
end-to-end with a real pod (`smoke-16-0.sh`'s `ollama-reachable-from-pod`: a busybox pod
`wget`s `http://ollama-host.secrag.svc.cluster.local:11434/api/version` and gets a real answer).
A templated `NetworkPolicy` (`networkpolicy.yaml.tmpl`) restricts the *intended* backend egress
to that IP:port once T16.1.1 labels a backend Deployment `app.kubernetes.io/name: backend`.

**Self-reported boundary 1 — Ollama port collision on the dev machine.** The connectivity
*mechanism* above is proven correct, but on the machine this block ran on, a separately
installed Windows-native Ollama app
(`C:\Users\Gatrix\AppData\Local\Programs\Ollama\ollama.exe`, confirmed via
`Get-NetTCPConnection -LocalPort 11434` → PID → `Get-Process`) already owns Windows'
`127.0.0.1:11434` ahead of the WSL-native `ollama serve` the project is built around — so
`host.docker.internal` (Docker Desktop → Windows loopback) reaches the Windows app's Ollama
(version 0.40.17 at the time) instead of the WSL one (version 0.34.2, the one with the project's
pulled models). This is **not a Phase-16 defect**: the identical mechanism is already how the
Phase 11+ Docker-Compose stack reaches Ollama (`docker-compose.yml`'s own header), so the same
collision — if present — already affects today's dev/gate stack on a machine with both installed.
Fix is a user/environment choice (stop or disable autostart of the Windows app while developing
SecRAG), not a code change; recorded for the user's decision in the 16-A handback.

**Self-reported boundary 2 — NetworkPolicy is not yet enforced.** k3d's default CNI (flannel,
via k3s) does not enforce `NetworkPolicy` objects — `backend-egress-ollama` is accepted by the
API server today but has no effect on traffic until T16.4.1 (block 16-E) picks a
NetworkPolicy-capable CNI (e.g. Calico). This is by design (T16.4 owns the CNI decision, not
16-A) but is worth stating plainly: nothing in this block's manifests actually blocks traffic
yet.

**S3-compatible store (T16.0.5, resolves TF35).** Verified live: the upstream `minio/minio`
GitHub repository now reads "THIS REPOSITORY IS NO LONGER MAINTAINED" and documents **source-only
distribution** for the community edition starting at release `RELEASE.2025-10-15T17-29-55Z` (0
release assets, versus 48 assets on the prior release `RELEASE.2025-09-07T16-13-09Z`); the
`minio/minio` Docker Hub repository itself returns `401 Unauthorized` even with a freshly issued
anonymous pull token, i.e. it is no longer a usable public image source at all, not just
"unmaintained." **Decision: use SeaweedFS instead of MinIO or Garage.** SeaweedFS is Apache-2.0
licensed (confirmed from its `LICENSE` file) and actively maintained — its latest GitHub release
(`4.55`) was published 2026-11-23, the day before this block ran — with a built-in S3 API gateway
and an official container image still published on Docker Hub
(`chrislusf/seaweedfs`, tag `4.55` present, confirmed via the registry API). Garage (the plan's
other fallback) was considered and rejected for this use: it is AGPLv3 (vs. SeaweedFS's
permissive Apache-2.0) and has a narrower S3 API compatibility history, which matters because
T16.1.5 needs it to work as Barman Cloud's backup target (multipart upload, standard bucket
operations) for CloudNativePG. Pinned image for T16.1.5:
`chrislusf/seaweedfs@sha256:7ca46aeae2f223b37e5d91593c17ab37738eec6df6ab69b48a0487f7643342b9`
(resolved from tag `4.55`). No in-cluster deployment happens in this block — that is T16.1.5's
job; this row only verifies and chooses. *Recommendation for the orchestrator:* record this
choice in the Phase-16 decision log (e.g. as a new `P16-D5`) alongside P16-D1..D4, since it is a
real architectural decision, not just a toolchain pin.

**Memory budget (T16.0.6).** Idle-cluster RSS measured via `docker stats --no-stream` after the
cluster settled (~20 s post-create): server 488 MiB, agent-0 97 MiB, agent-1 113 MiB, serverlb 24
MiB, registry 6 MiB — **≈ 0.73 GB total**, well inside the plan's ~8 GB envelope for the whole
Phase-16 end state and leaving ~7.3 GB for CNPG, Valkey, Prometheus, KEDA, Kyverno, Mailpit and
Envoy Gateway as they are added in 16-B..16-E, plus native Ollama, the IDE and Docker Desktop's
own overhead. Host-level `free -h` showed `used` rise from 1.7 GiB to 3.3 GiB across the same
window — the extra ~0.9 GiB beyond the five containers' own reported RSS is Docker Desktop's
WSL2-VM-level overhead for running the cluster at all, not attributable to any single container;
it should be re-measured as the full component set lands in later blocks, not assumed constant.

### 16-B — Manifests: Kustomize base + overlays (T16.1.1–T16.1.6)

**Base layout.** `deploy/k8s/base/{backend,frontend,jobs,gateway,cnpg,services}` plus the
T16.0 `namespace.yaml`/`ollama/`, aggregated by a new `deploy/k8s/base/kustomization.yaml`
(`namespace: secrag` set at the top level — see "self-reported bug" below). No hand-written
HPAs anywhere (KEDA owns scaling from T16.3, TF37). `deploy/k8s/overlays/{local,aks}` sit on
top: `local` is applied for real against the k3d cluster (`ENV=dev` patches on
`backend-config`/`jobs-config`, real `SealedSecret`s); `aks` is rendered/validated only
(`ENV` stays at the base's own `prod` default, `ExternalSecret`/`SecretStore` resources against
Azure Key Vault that name a vault/identity which do not exist on Azure — nothing is ever
`kubectl apply`'d against it).

**Controllers vs. application manifests.** Three Helm-chart controllers — Envoy Gateway
(1.10.0), Sealed Secrets (2.22.0, app `v0.41.2`) and the CloudNativePG operator (0.29.2, app
`1.30.1`) — are installed by `scripts/k8s/cluster-up.sh`, NOT by `deploy/k8s/base`: this is
cluster-level infrastructure (the same category as the k3d registry/Traefik-disable already in
that script), and keeping it out of the kustomize base means `kustomize build` stays
deterministic and network-free (no Helm chart fetch at build time, no `--enable-helm`).
`deploy/k8s/base` holds only the application-facing CRs those controllers reconcile: `Gateway`/
`HTTPRoute`/`GatewayClass` (Envoy Gateway), `SealedSecret`s (the local overlay) /
`ExternalSecret`s (the aks overlay), and the CNPG `Cluster`/`ScheduledBackup`.

**Envoy Gateway (T16.1.1).** A single `HTTPRoute` sends every path to the frontend Service
(its own `app/api/[...path]` BFF catch-all already proxies `/api/*` to the backend
server-side — there is no separate backend route). Two rules, same `backendRef`, different
Gateway API v1 `timeouts` (GEP-1742, supported by Envoy Gateway): `POST /api/chat/stream` (the
SSE answer stream) gets `request`/`backendRequest` = 300s; everything else gets 30s, so a hung
backend fails fast instead of holding a connection open forever. Listener hostname
`secrag.localtest.me` (a public wildcard DNS name resolving to 127.0.0.1, the usual local
Gateway-API-testing convention).

**Database roles Job (T16.1.1, resolves DEC-051).** A new `roles` Job runs `db/roles.sql` +
`scripts/db/apply_roles.sh`/`scram_verifier.pl`, mounted from a `configMapGenerator` that reads
those THREE files directly from the repo (`db/`, `scripts/db/`) — never duplicated into
`deploy/k8s/**`. This requires `kustomize build --load-restrictor LoadRestrictionsNone`
(confirmed: the default restrictor refuses a `configMapGenerator` file source outside the
kustomization's own root) — **every future `kustomize build`/`kubectl apply -k` of this repo's
manifests needs the same flag**, noted here for 16-C's own "manifests" gate step.
**DEC-051's known boundary restated:** this Job packages TODAY's `db/roles.sql`
(`secrag_purger`/`secrag_backup` only); Phase 15's restricted/retention roles land in that same
file only at 15-P, and this Job will start applying them automatically the day that file
changes — no separate code path, read at kustomize-build time.

**CloudNativePG + pgvector (T16.1.4, resolves TF32).** CNPG's official `postgresql` image has
no pgvector; `deploy/k8s/images/cnpg-postgres-pgvector/Dockerfile` builds it from source
(pgvector v0.8.7) in a throwaway builder stage FROM the pinned CNPG base
(`ghcr.io/cloudnative-pg/postgresql@sha256:bf0b0ec...`, tag `16.10-bookworm`), copying only the
compiled extension files into a fresh layer of the SAME base (so CNPG's own
entrypoint/user/metadata are untouched). Built and pushed by hand into the k3d-managed local
registry for this block's own verification; a later block should decide whether
`cluster-up.sh`/CI builds+pushes this image automatically rather than relying on a one-off local
build (not required by any T16.1 Done-when, flagged as a follow-up). **Self-reported boundary:**
a locally built image has no meaningful upstream digest to pin ahead of time (unlike a published
registry image) — reproducibility instead comes from the Dockerfile's own pinned `FROM` digest
and pinned pgvector tag, not from pinning the resulting local image's digest; the in-cluster tag
(`secrag-registry:5050/...`) is mutable across rebuilds until that follow-up exists.

`cnpg/cluster.yaml`: 2 instances (primary + replica), `podAntiAffinityType: required` across
nodes, bootstrap owner = the `secrag-db-credentials` SealedSecret (the SAME credential the
app/Jobs read as `DATABASE_URL` — no secret duplication beyond the one unavoidable copy, the
composed URL also containing the password), `postInitApplicationSQL: ["CREATE EXTENSION IF NOT
EXISTS vector;"]`. Three real CNPG behaviours were discovered only by applying this to the live
cluster, not by reading CNPG's docs in isolation, and are recorded here as self-reported
boundaries future blocks should know about:
1. `shared_preload_libraries` is a CNPG "fixed configuration parameter" — apps may not set it
   directly (rejected: "Can't set fixed configuration parameter"). Not needed anyway: pgvector
   is a pure SQL-level extension with no background worker.
2. CNPG's bootstrap owner role is **not** a superuser (unlike the compose/Azure model, where
   `POSTGRES_USER` always is one) — `db/roles.sql`'s `CREATE ROLE` statements failed with
   "permission denied to create role" under the real owner. `db/roles.sql` is outside this
   block's `touches` and was left unmodified; the fix lives in `cluster.yaml`'s
   `spec.managed.roles` (grants the owner role `createrole: true` — note the lowercase field
   name, confirmed via `kubectl explain`; a first attempt using `createRole` was rejected by
   strict API decoding).
3. CNPG's own Barman Cloud backup support (`spec.backup.barmanObjectStore`) prints a
   deprecation warning on every apply ("will be completely removed in CloudNativePG 1.32.0...
   migrate to the Barman Cloud Plugin"). Accepted as-is for this block (migrating to the plugin
   is a separate operator install, out of scope here) — flagged for whichever later block
   bumps the CNPG chart past the version that removes native support.

**DEBT-078 follow-up (`k8s-roles-fix`, T16.7.12).** Point 2 above grants `rag` `createrole:
true` declaratively, but that reconciliation runs on a CNPG controller loop separate from the
Cluster's `Ready` condition — on a cluster where the roles Job happened to run before CNPG had
finished applying it, `rag` would create `secrag_purger`/`secrag_backup` without PG16's
self-granted `ADMIN OPTION`, and `scripts/db/apply_roles.sh`'s later `ALTER ROLE ... LOGIN
PASSWORD` would fail (`exit 5`, masked by `k8s-chaos`'s tolerance of that code). **Self-reported
boundary, confirmed live against a real cluster:** once that happens there is no SQL-level
repair — a non-superuser `CREATEROLE` holder cannot `GRANT`/`ALTER`/`DROP` a role it did not
itself create and was never granted admin on, even with `CREATEROLE` (PG16 raises
`insufficient_privilege`/`permission denied`; see `backend/tests/test_roles_createrole_pg16.py`).
`db/roles.sql`/`scripts/db/apply_roles.sh` stay unmodified (X12: one code path for Azure/Docker/
k3d) — the fix closes the race itself: `scripts/k8s/deploy-local.sh`'s `stage_cnpg` now also
waits for CNPG to report `rag` as a reconciled managed role
(`status.managedRolesStatus.byStatus.reconciled`) before the roles Job is ever applied
(`check_cnpg_roles_reconciled`, `CNPG_ROLES_TIMEOUT`, default 60s). Verified on a freshly
recreated k3d cluster (2026-12-05): the roles Job completed with no fix needed for that specific
run (CNPG reconciled `rag` well within the existing `CNPG_HEALTHY` wait), consistent with the
race being real but narrow — the new wait makes it impossible rather than merely unlikely.

**Follow-up: the wait above cannot repair a cluster that is already broken.** It only ever
prevents the race at the moment a `secrag_*` role is first created; if a role already exists
without `rag`'s ADMIN OPTION on it — for any reason, including a narrower timing window the
existing wait does not cover, or simply a long-lived cluster/PVC whose roles predate that fix —
there is no SQL-level repair (see `test_roles_createrole_pg16.py`), and `db/roles.sql`'s
`CREATE ROLE IF NOT EXISTS` never retries the grant on a later run: the gap silently survives
every subsequent redeploy until the roles Job's `ALTER ROLE ... LOGIN PASSWORD` step fails and
is noticed. This boundary was not called out when the earlier fix landed; it should have been.
**Fix attempt (reverted, see Fix round 2 below): `cluster.yaml` set `enableSuperuserAccess:
true`, and the roles Job connected as CNPG's own `postgres` superuser over the network (the
`secrag-pg-superuser` Secret) instead of as `rag`.** A superuser never needs CREATEROLE/ADMIN
to CREATE or ALTER any role, so this did close the whole class of failure — but it made the
`postgres` account reachable over the network (previously its password was `NULL`, no network
login at all), which the user rejected: no network superuser, even scoped to one Secret read by
one Job. Superseded below.

**Fix round 2 (user decision: no network superuser) — the permanent fix actually shipped.**
`cluster.yaml` keeps `enableSuperuserAccess` unset; the roles Job keeps connecting as `rag`,
exactly like every other target (X12). `scripts/k8s/roles-admin-repair.sh`, run by
`scripts/k8s/deploy-local.sh`'s `stage_roles_job` right before every roles Job apply, connects
as `postgres` via a **local-socket** `kubectl exec` into the CNPG primary pod (the same
convention `scripts/gate.sh`'s CNPG failover drill already uses to write/read its marker row) —
never over the network, no new Secret, no new credential. For every `secrag_*` role that
already exists it runs `GRANT "<role>" TO "rag" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE`
(skipping roles that do not exist yet); a role without `rag`'s ADMIN now gets repaired on every
deploy, not just once, closing the same class of failure as the superuser attempt above without
widening network reachability at all. `stage_roles_job` also deletes a leftover
finished/failed `roles` Job first (`kubectl -n secrag delete job roles --ignore-not-found
--wait=true`): on the shared k3d cluster a concurrent block/train can leave one behind with a
different spec, which `kubectl apply` then rejects ("field is immutable") — confirmed live
during this fix.

**Which path actually recreates/loses the grant (read-only finding, confirmed in the repo, not
by re-running anything live).** `scripts/gate.sh`'s `step_k8s-chaos()` (around line 613) first
re-runs `scripts/k8s/deploy-local.sh` in full (line ~620 — this is what re-applies the CNPG
`Cluster` and re-runs the roles Job on every `gate.sh --k8s` chaos run, not only a fresh
bring-up), then at the end of the same step calls `k8s_chaos_cnpg_failover()` (function at
`scripts/gate.sh:750-785`), which deletes the CNPG primary pod (`kubectl delete pod
"$old_primary"`, line 762) to force CNPG to promote a replica — the only code path in this repo
that deletes/recreates a CNPG pod outside a human running `kubectl` by hand. `stage_roles_job`'s
repair above already covers this path unconditionally: it does not matter *why* a `secrag_*`
role lost `rag`'s ADMIN (the failover drill, a concurrent block's own superuser-path
experiment, or a long-lived cluster/PVC that predates any fix) — the repair re-asserts the grant
on every single `deploy-local.sh` run, including every run `step_k8s-chaos` itself triggers,
before the roles Job that would otherwise fail.

`cnpg/scheduledbackup.yaml` is this block's answer to T16.1.6's "backup CronJobs": rather than
re-pointing the Azure-Blob-specific `scripts/db/backup.sh --blob` at a different object store
(which would duplicate what Barman Cloud/CNPG already does correctly for a cluster it manages —
continuous WAL archiving + scheduled base backups + point-in-time recovery), the CNPG
`ScheduledBackup` CR **is** the scheduled-backup mechanism here, confirmed targeting the real
`secrag-pg` cluster daily at 03:00, retention 14d (X9).

**In-cluster services (T16.1.5).** Mailpit and Prometheus reuse the exact same pinned digests
as `docker-compose.yml`'s own services (one image, two dev stacks, no drift). Valkey
(D16.3/P16-D3's future `LimiterStore` backend — the store itself, not yet wired to any limiter
code, which is T16.3/block 16-D) has deliberately no persistence (plain Deployment + `emptyDir`,
matching the plan's own "no persistence" decision) and a password from a new `valkey-credentials`
SealedSecret. SeaweedFS (T16.0.5's choice) runs as a single all-in-one `weed server -s3` process
with its own S3-identity config file (`seaweedfs-s3-config` SealedSecret) sharing the SAME
access/secret key pair as `seaweedfs-credentials` (what CNPG's Barman Cloud client reads) — a
disposable curl request against its S3 port returning `403` (not a connection error) confirms
the gateway is live and actually enforcing that identity, not just listening.
**Self-reported boundary (kube-state-metrics):** the upstream image's container `USER` is
`nobody` (non-numeric) — `runAsNonRoot: true` alone cannot be verified by the kubelet from a
non-numeric image user ("cannot verify user is non-root"); fixed with an explicit
`runAsUser: 65534`, confirmed correct (the pod reached `Running`/`Ready` immediately after).

**Jobs/CronJobs (T16.1.6).** The migration Job (T16.1.1) and the new hourly `purge` CronJob (on
the slim `jobs` image, mirroring `deploy/azure/jobs/purge.yaml`'s own command and `"0 * * * *"`
schedule exactly, running as `secrag_purger`) both still use a PLACEHOLDER `jobs`/`backend`/
`frontend` image tag (X1 convention — building the real application images is a separate CI/CD
concern this block does not own), so their own command logic could not be executed end to end
on this cluster; only their manifest shape, env/secret wiring and RBAC were verified (the SAME
`secretKeyRef` pattern the roles Job already proved correct). **Self-reported boundary
(audit-retention CronJob):** grepped the real repo read-only and confirmed Phase 15's "audit log
= append-only Postgres table" (D15.2) has not merged to `main` yet at this branch's base — no
`audit_log` table, no retention command exists anywhere in `backend/src/rag_app` today. Rather
than inventing a fake command or skipping the row, `audit-retention-cronjob.yaml` ships the
manifest SHAPE now with `suspend: true` and an explicit `secrag.io/known-boundary` annotation,
referencing a placeholder `rag_app.audit retain` module path that does not exist yet — whichever
Phase-15 block adds the real table/command must also flip `suspend` to `false` here.

**Update (historical paragraph above left as written):** the table and the
`rag_app.audit retain`/`loop` command exist now (the `audit_events` retention work plus the
original audit work), and a later fix also
wired `request_log`'s own retention sweep into this same command/role. `suspend` is still
`true`, but for a different, narrower reason now: `audit-retention-cronjob.yaml`'s
`DATABASE_URL` was switched from the DB owner's `secrag-db-credentials` secret (a
placeholder stand-in, never least-privilege) to the correct `app-secrets` /
`SECRAG_RETENTION_DATABASE_URL` key — which has not been sealed into the live cluster's
`app-secrets` SealedSecret yet (only the orchestrator, who holds the Sealed Secrets
controller, can run `kubeseal` for that) — same `optional: true` pattern `roles-job.yaml`
already uses for `SECRAG_PURGER_PASSWORD`/`SECRAG_BACKUP_PASSWORD` now covers
`SECRAG_RETENTION_PASSWORD` too, so the role is ready to get `LOGIN` the moment that value
exists. `suspend` flips to `false` once that secret is sealed AND the real
(non-`:placeholder`) jobs image lands.

**Self-reported boundary (namespace bug, found by the cluster smoke, not a design review).** A
`configMapGenerator`-produced ConfigMap (`roles-scripts`) has no `metadata.namespace` of its own
(generators never set one) — on `kubectl apply` it silently landed in the cluster's `default`
namespace, not `secrag`, with **no error at all** (`kubectl apply` happily creates whatever the
current context's default namespace implies). Only surfaced because the in-cluster smoke
(`smoke-16-1-cluster.sh`) actually ran the `roles` Job and watched it fail to mount the volume
("configmap \"roles-scripts\" not found" — in the `secrag` namespace it was looking in). Fixed
with a top-level `namespace: secrag` in `deploy/k8s/base/kustomization.yaml` (Kustomize's
namespace transformer, applied to every resource in the base — correctly left alone the two
cluster-scoped kinds already in the base, `Namespace` and `GatewayClass`, confirmed by
re-building and inspecting their rendered output). **Lesson for 16-C onward:** a resource that
only renders correctly in `kustomize build` output is not proof it lands in the right place —
the cluster smoke is what caught this, which is exactly why this block's prompt asked for one.

**Verification method.** Every claim above that says "confirmed live"/"verified" was checked
against this repo's own real k3d cluster (`scripts/k8s/cluster-up.sh`), never assumed from
reading CNPG/Envoy Gateway/SeaweedFS documentation alone: the local overlay was actually
applied, the roles Job actually ran against a real database, CNPG actually reached "Cluster in
healthy state" with `pgvector 0.8.7` installed, every SealedSecret actually decrypted, and all
five in-cluster services actually reached `Running`/`Ready`. `scripts/k8s/smoke-16-1-cluster.sh`
re-runs this whole chain (19 checks) on demand; `scripts/k8s/smoke-16-1.sh` covers the
cluster-free half (kustomize build + kubeconform + kube-linter on both overlays, the T16.1.2
"aks has no dev-only flag" Done-when).

### 16-B-fix — DA-16-B-1 apply-ordering script + structural SealedSecret test (T16.1.1/T16.1.6)

**The blocker (DA-16-B.md).** The 16-B section above, and the manifests themselves
(`migrate-job.yaml`, `roles-job.yaml`, `backend/deployment.yaml`, `cluster-up.sh`) all claimed
Job ordering was "enforced by `scripts/k8s/deploy-local.sh`" — a script that did not exist
anywhere in the repo (`status/failures.md` F20). `smoke-16-1-cluster.sh` only ever did a single
flat `kustomize build | kubectl apply` of the whole overlay: roles Job, migrate Job and
backend/frontend Deployments were all submitted at once, with no ordering at all. The bug was
never observable because backend/frontend/jobs images are still `:placeholder` — real pods never
start, so a real "backend before migration finished" race was never exercised.

**The fix: `scripts/k8s/deploy-local.sh`.** A single ordered-apply script, idempotent, enforcing
exactly the sequence the manifests already described: namespace → wait for the 3 controllers'
CRDs/Deployments to be ready (pre-installed by `cluster-up.sh`, this is a readiness check, not an
install) → every other non-order-critical resource (SealedSecrets, ConfigMaps, RBAC, Services,
CronJobs, the Gateway/HTTPRoute stack — none of these has a correctness dependency on the stages
below) → the CNPG `Cluster` + `ScheduledBackup`, wait Ready → the `roles` Job, wait Complete → the
`migrate` Job, wait Complete → the backend/frontend Deployments, `kubectl rollout status` both.
Every wait is **fail-closed**: a distinct exit code per stage (3 controllers, 4 CNPG, 5 roles, 6
migrate, 7 rollout) and the script stops immediately — it never reaches a later stage — if a wait
does not succeed in time. `smoke-16-1-cluster.sh` now calls this script instead of the flat
apply, and treats exit code 6 (migrate Job did not Complete) as the expected, documented X1
outcome today (placeholder `jobs` image can never pull), not a smoke failure — every other
non-zero exit code still fails the smoke.

Splits the kustomize-built multi-document YAML into per-document files, indexed by
`kind`/`metadata.name` via `awk` (no `yq` in this environment, same convention as the rest of
this repo's k8s scripts), so each stage can `kubectl apply -f` only the resources it owns.

**Proof the ordering is real, not just asserted (this fix's own Done-when).** Two kinds of
evidence, since the app images are still placeholders and the real race can therefore never be
observed end-to-end on this cluster today:
1. **Offline, dry-run trace** (`backend/tests/test_k8s_deploy_order.py`, runs under the `pytest`
   gate step, no cluster/kustomize needed): `deploy-local.sh --dry-run --trace FILE` walks the
   exact same function-call order the real path uses (each stage logs its own keyword before the
   real/skipped action), and the test asserts the full sequence — in particular that
   `CHECK_MIGRATE_JOB_COMPLETE` always precedes `APPLY_APPS`. This fails on the pre-fix code
   trivially: the script did not exist.
2. **Real cluster run, up to the Jobs.** Against a live k3d cluster (CNPG image rebuilt/pushed by
   hand — no scripted build/push step exists yet, see the F20 fix below), `deploy-local.sh`
   really reached `Cluster in healthy state`, really completed the `roles` Job, then really timed
   out waiting on the `migrate` Job (placeholder `jobs` image, `ImagePullBackOff`) and exited 6 —
   confirmed with `kubectl get deployment backend frontend` returning `NotFound` immediately
   after: the ordering genuinely prevented the backend/frontend Deployments from ever being
   applied, not merely from becoming Ready.

**Structural SealedSecret test (DEC-055).** Independent of whichever gitleaks-allowlist option
the user picks for DEC-055, `backend/tests/test_k8s_sealed_secrets.py` (wired into the `pytest`
gate step) asserts every YAML document in any `deploy/k8s/**/sealed-secrets.yaml` is
`bitnami.com/v1alpha1` `SealedSecret` with only `spec.encryptedData` populated (no `stringData`,
no plain `data`, on the spec or its `template`), and that no plain `kind: Secret` with a
`data`/`stringData` block exists anywhere under `deploy/k8s`. A deterministic YAML-shape
assertion, not a heuristic — it would catch a real `kind: Secret`/`stringData` landing in that
file even if gitleaks' own rule were ever disabled or missed it.

**F20 self-check, 2 more findings fixed (same class as the original blocker, found while
auditing every path this fix's own comments reference).**
- `deploy/k8s/base/backend/configmap.yaml` referenced
  `deploy/k8s/base/secrets/app-secrets.sealedsecret.yaml` — that path never existed; the real
  file is `deploy/k8s/overlays/local/sealed-secrets.yaml` (T16.1.3). Fixed.
- `deploy/k8s/images/cnpg-postgres-pgvector/Dockerfile` and `backend/deployment.yaml` both
  claimed the pgvector/backend image build+push was performed by an existing script
  (`cluster-up.sh` / `deploy-local.sh`). Neither script builds or pushes any image — the pgvector
  image used by every verification in this ADR (16-B and 16-B-fix) was built and pushed by hand.
  **Self-reported boundary, not yet fixed in code:** a scripted local build+push step for the
  pgvector/backend/frontend/jobs images does not exist yet; a later block (T16.1.7/16.2-adjacent)
  should add one. Comments corrected to say so plainly instead of asserting a mechanism that
  isn't there.

**Known boundary (self-reported, not a regression).** `deploy-local.sh`'s migrate-Job wait will
legitimately fail-closed (exit 6) on every real local run until that scripted build+push step
above exists and produces a real `jobs` image — this is the CORRECT behaviour (refuse the
backend rollout, not "usually" refuse), not a bug to silence; `smoke-16-1-cluster.sh`'s own
comment header says so.

### 16-C — `manifests` gate step, CI `kind` job, `--k8s` mode, probes (T16.1.7, T16.1.8, T16.2.1)

**`manifests` gate step (T16.1.7).** Promotes `scripts/k8s/smoke-16-1.sh` (16-B's own static
manifest smoke) from informational to the project's real gate step: `kustomize build` of both
overlays + `kubeconform -strict` + `kube-linter lint` + the T16.1.2
"aks carries no dev-only flag" assertion. Stack-free (fast tier, also CI's `cheap-checks`
job). kube-linter is now **enforced** (was informational in 16-B): two project-wide, dated
exceptions in the new `deploy/k8s/.kube-linter.yaml` (`run-as-non-root`, `no-read-only-root-fs`
— no image under `deploy/k8s/**` sets either yet, not just backend/frontend as 16-B's own
"known boundaries" said, but every third-party service image and the `jobs`-image Jobs too;
T16.4.2/16-E fixes both together, re-enable here in the same block), plus one narrow,
per-object `ignore-check.kube-linter.io/dangling-service` annotation on `ollama-host`
(selector-less by design, T16.0.4 — the one and only `dangling-service` finding this project
ever expects). Two real `job-ttl-seconds-after-finished` findings fixed for real (not
excepted): `purge-cronjob.yaml`/`audit-retention-cronjob.yaml` no longer set
`ttlSecondsAfterFinished` at the Job-template level — a CronJob-owned Job's cleanup is the
CronJob's own `successfulJobsHistoryLimit`/`failedJobsHistoryLimit`, never a per-Job TTL that
can disagree with it. Result: 0 kube-linter findings on both overlays (down from 21, measured
before this row's fixes).

**CI `kind` job (T16.1.7, P16-D4).** `.github/workflows/ci.yml`'s `k8s-manifests-kind` — a
real `kind` cluster on a free GitHub-hosted runner, never the real torch-heavy
backend/frontend images (those stay local, `--k8s` mode). Renders the REAL local overlay,
then filters it to the kinds a vanilla kind cluster understands without installing
Envoy Gateway/Sealed Secrets/CNPG (`Namespace`/`Deployment`/`Service`/`ConfigMap` only —
`SealedSecret`/`Cluster`/`Gateway`/`HTTPRoute`/Jobs/CronJobs stay `--k8s`'s own job, which
installs the real controllers) and substitutes a tiny, always-pullable stub image
(`registry.k8s.io/pause`) for backend/frontend, stripping their Secret references and probes
(the real probes are unit-tested on their own, T16.2.1 below — this stub run proves the
Deployment/Service/ConfigMap SHAPE survives a real API server, not that the probes ran).
Installs Kyverno (pinned chart) and applies this repo's own image-signature `ClusterPolicy`
(`deploy/k8s/policies/verify-image-signatures.yaml`, Audit mode, P16-D1/TF33 — "our images
only": `imageReferences` scoped to `ghcr.io/davidmorgadocarames/rag_app-*`, third-party images
stay digest-pinned instead). Not yet wired into `deploy/k8s/base`'s own kustomization —
Kyverno itself is not installed locally until 16-E (T16.4.4); applied ad-hoc by this CI job
for now, 16-E folds it in and flips `Audit` to `Enforce`.

**Two real Kyverno findings, both self-reported and fixed (verified locally first, kind +
the exact pinned chart, before ever touching CI):**
1. Kyverno chart **3.10.0** (app v1.20.0) **removed admission (create/update) of the legacy
   `kyverno.io/v1 ClusterPolicy` type entirely** — applying this exact policy against a fresh
   3.10.0 install is rejected outright by Kyverno's own validating webhook ("Kyverno v1.20
   removed execution of legacy kyverno.io policy types"). Pinned to **3.9.2** (app v1.19.2)
   instead, which still accepts it. The CEL-based `policies.kyverno.io/ImageValidatingPolicy`
   replacement is real, out-of-scope-for-this-row future work for 16-E to pick up when it
   builds the real Enforce policy.
2. `validationFailureAction: Audit` on a `verifyImages` rule **requires `mutateDigest: false`
   explicitly** — the default (`true`) makes Kyverno's own policy-validating webhook reject the
   policy itself ("mutateDigest must be set to false for 'Audit' failure action"), before it
   is ever active. Fixed in the policy file, with the finding recorded in its own comment.

**What Audit mode actually does, confirmed locally (not assumed):** a throwaway pod whose
image matches the policy's pattern but is not signed (and does not even exist — no real
`ghcr.io/davidmorgadocarames/rag_app-*` image is published before 15-P) is **admitted**
(`kubectl run`'s own exit code is 0) with a `Warning:` in the API response naming the policy,
and Kyverno writes a real `PolicyReport` with `FAIL >= 1` for it — this is the CI job's own
"Kyverno is actually evaluating admission" proof, not a `PolicyReport` existing unconditionally
(confirmed empty when no pod in the cluster matches the policy's `imageReferences` at all).
**Self-reported note for 16-E's real Enforce rollout:** confirm a VALIDLY signed image is
still admitted once 15-P ships one, before flipping `Enforce` — an untested assumption until
then.

**`--k8s` mode (T16.1.8).** A new, separate `gate.sh` mode and step table
(`k8s-chaos`/`k8s-autoscale`/`k8s-policies`/`k8s-restart-check`/`k8s-eval`), never mixed into
`--fast`/`--full`/`--only`'s own step count, and never managing the k3d cluster's own
lifecycle (bring-up/tear-down stays the operator's explicit, separate step — RAM, when a
concurrent block's `--full` needs the same Docker Desktop budget). Only `k8s-chaos` is
implemented today: applies the local overlay via `deploy-local.sh` with short per-stage
timeouts (`APPLY_FOUNDATION`, including Valkey, happens before CNPG/roles/migrate, so it is
already applied by the time `deploy-local.sh` fail-closes on the still-placeholder
jobs/backend/frontend images), then kills the Valkey pod and proves the Deployment recreates
it and the Service's Endpoints come back. The other four are an **explicit, named SKIP**
(never a fake PASS): `k8s-autoscale` (KEDA `ScaledObject`s, TF37, block 16-D),
`k8s-policies` (Kyverno `ClusterPolicy`s, P16-D1, block 16-E), `k8s-restart-check`/`k8s-eval`
(no scripted backend/frontend/jobs image build+push step exists yet — the same self-reported
boundary 16-B-fix recorded; there is no real backend to exercise in-cluster yet). **Planning
gap noticed, not fixed here:** the task rows for Resources/Rollouts/Chaos drills (16.2.2–
16.2.4) do not appear to have an owning block in the current private block split — flagged
for the orchestrator, not resolved by this senior agent (no private planning-file edits in
this block's scope).

**Pre-push `--k8s` scoping (T16.1.8).** `.githooks/pre-push` requires a recorded
`gate.sh --k8s` PASS (`.gate/k8s-pass`, exact SHA — gate.sh writes it only on a real `--k8s`
PASS) when the pushed **diff** touches `deploy/k8s/**`, a probe implementation
(`backend/src/rag_app/api/app.py`, `frontend/app/api/health/**`) or a scaling path
(`backend/src/rag_app/rate_limit.py`) — scoped by the diff, never the branch name (the exact
lesson from an earlier gitleaks cross-branch scoping mistake, so a push on an unrelated branch
is never blocked by this). Never runs k3d inside the pre-push worktree itself.

**Probes (T16.2.1).** The three k8s probes stop sharing one endpoint. Backend: new
`GET /health/ready` (checks Postgres via the existing `SessionDep`, 503 on failure) is
readiness; the existing `GET /health` (already named "Liveness endpoint" in
`rag_app.features.REGISTRY` since 11a) stays liveness, unchanged behaviour — every existing
caller (`restart_check.sh`, `erasure_scale.py`, `negative_control.py`, the frontend's
`/api/health` proxy) keeps working exactly as before. Startup stays on `/health` too: the
backend's own `lifespan` already blocks Uvicorn from serving ANY request, including this
probe, until the DB check + reranker warm-up both succeed, so hitting the cheap liveness path
for startup is still a real "did startup finish" signal, not a weaker one — `failureThreshold`
raised 30→60 (150s→300s) for a slower, real (not placeholder) image's cold model load.
Frontend: the existing `GET /api/health` (already a real dependency check — it proxies the
backend's own `/health`, used by Azure's CD health check) becomes the readiness/startup
target unchanged; new `GET /api/health/live` (static `{"status":"ok"}`, no backend call) is
liveness — a transient backend outage must never restart the frontend container.
`backend/tests/test_api.py` proves both ends structurally: liveness never resolves a DB
session even when the override is set up to crash if it tried; readiness fails closed (503)
on a DB error, never a bare 500.

### 16-C-fix — wire `manifests` into CI, name `.gate/k8s-pass`'s trust model (DA-16-C-1, DA-16-C-2)

**DA-16-C-1 (blocker, fixed).** 16-C's own `manifests` gate step claimed "fast tier + CI's
`cheap-checks` job" but `cheap-checks`' `gate.sh --only ...` line never named `manifests`,
and the job never installed kustomize/kubeconform/kube-linter at all — a push that skipped
the pre-push hook (`core.hooksPath` unset, `--no-verify`, or any clone without the hook)
shipped a kube-linter/manifest regression with **zero server-side signal**; the `kind` job
doesn't run kubeconform/kube-linter either (it only proves manifests apply to a real API
server, a different check). Fixed: `manifests` added to both the step's `name:` and the
`run:` line of `cheap-checks`' `gate.sh --only ...` step; a new step installs
kustomize/kubeconform/kube-linter by calling `scripts/k8s/install-tools.sh` **directly**
(never a second, hand-copied pin table) — one source of truth for the pins/checksums,
fail-closed on any mismatch via the installer's own `set -euo pipefail` + `sha256sum -c`.
Confirmed the `k8s-manifests-kind` job is unaffected (single diff hunk, confined to
`cheap-checks`; `backend/tests/test_ci_cheap_checks.py::test_k8s_manifests_kind_job_is_unaffected_by_the_cheap_checks_fix`).

**Self-reported fix needed to make the reuse work:** `install-tools.sh`'s `check()` always
verified all nine tools unconditionally, even for a partial install — on a bare CI runner
that only ever asked for kustomize/kubeconform/kube-linter, the other six (k3d, kubectl,
helm, k6, cosign, kubeseal) are never installed by design, and the old `check()` would still
report them `KO` and fail the whole step. `check()` now takes an optional tool-name subset
(`check kustomize kubeconform kubelinter`) and verifies only what was requested; the no-args
default (full install, or a bare `install-tools.sh check`) is unchanged.
`backend/tests/test_gate_script.py::test_install_tools_check_verifies_only_the_requested_subset`
proves both the subset and the unchanged-default behaviour, with no network access (stub
binary + the `check` subcommand, not a real download).

**DA-16-C-2 (named, not fixed as a gap — accepted as documented residual risk).**
`docs/DEFINITION_OF_DONE.md`'s `--k8s` row and its "Pre-push `--k8s` scoping" paragraph now
state explicitly that `.gate/k8s-pass` is a **self-attested, non-cryptographic local
marker** — the same trust model as every other git-ignored `.gate/` state file in this repo.
The exact-SHA match (`scripts/gate.sh`, `.githooks/pre-push`) prevents *stale* reuse across
commits (the main risk this control targets) but does not stop a developer from
hand-writing a false PASS for the SHA about to be pushed. Backstops: CI's `k8s-manifests-kind`
job (independent of this marker, a real kind cluster) and 16-F's own exact-SHA `--k8s` run at
the promotion SHA (DEC-16-C-1, adopted into 16-F's checklist).

### 16-C2 — Resources from measurements, zero-downtime rollouts, chaos drills (T16.2.2-T16.2.4)

**T16.2.2 — Resources from measurements.** Built fresh `backend`/`frontend`/`jobs` images
from this exact HEAD (throwaway docker network + Postgres, never `rag_ia_pgdata`) and
measured `/proc/1/status` VmRSS (trusted over `docker stats`' cgroup number, per the
phase-11 ADR's own finding that the cgroup figure under-counts): backend idle **1.92-2.0
GiB**, VmHWM **2.93 GiB** after the reranker's load+quantize at startup (no native Ollama in
this throwaway harness, so a real concurrent `/chat` burst could not be reproduced here —
reused phase-11's own historical concurrent-burst delta instead: idle 2.02 GiB → burst 2.32
GiB → VmHWM peak 3.72 GiB, same reranker config, still the best evidence available for that
specific number); CPU ~105% (just over 1 vCPU) during a 300-request/50-worker
`/health/ready` burst. Frontend idle VmRSS ~90 MiB. `limits.memory: 4Gi` / `limits.cpu:
2000m` for backend match the already-adopted Azure Container App sizing for
`secrag-backend` (cpu 2 / mem 4Gi, ADR phase11 decision 8: "1 vCPU/2 GiB is not
viable") and comfortably clear both measured peaks above; `requests` sit just above the
measured idle floor. **Self-reported finding and fix:** the pre-block manifest's
`limits.memory: 2Gi` was BELOW the measured idle floor (1.92-2.0 GiB) — a real deploy would
have left essentially zero headroom before an OOMKill on the very first reranker load.
**Second self-reported finding and fix:** the running app (unlike
`rag_app.eval.latency`'s own measurement harness) never pinned torch's thread pool — a k8s
CPU `limit` is a CFS quota, not a cpuset, so without `OMP_NUM_THREADS`/`MKL_NUM_THREADS` set
to match `limits.cpu` (now in `backend-config`), torch sizes its intra-op thread pool from
the node's full core count, not the pod's quota, and throttles hard under load once more
threads are runnable than the quota allows.

**T16.2.3 — Rollouts.** `backend`/`frontend` Deployments: `strategy.rollingUpdate.
maxUnavailable: 0` / `maxSurge: 1` (a surge pod is always created and proven Ready before
the old one is removed, true even at `replicas: 1`); `lifecycle.preStop` sleeps 10s (lets
Service/EndpointSlice removal propagate before the app itself starts shutting down, so a new
connection never races onto a pod that is already draining); `terminationGracePeriodSeconds:
310` = the 10s preStop + the Gateway's own 300s `POST /api/chat/stream` request/
backendRequest timeout (`base/gateway/httproute.yaml`), so an in-flight SSE stream is never
cut by the grace period itself. The Gateway's `HTTPRoute` routes EVERY path (including the
SSE stream) to the **frontend** Service first (the Next.js BFF proxies to the backend
server-side) — found while implementing this row — so the frontend needs the identical
grace-period treatment, not just the backend; Next.js's standalone `server.js` already calls
Node's own `http.Server.close()` on SIGTERM, which lets in-flight connections finish
naturally with no extra flag. Backend additionally overrides its container `command` to add
uvicorn's own `--timeout-graceful-shutdown 300` (via the Deployment, not
`backend/Dockerfile`'s CMD, which is outside this block's `touches`) — without it uvicorn's
default graceful-shutdown window is far shorter than the k8s-level grace period, making the
manifest-level grace period cosmetic. `topologySpreadConstraints` (soft, `ScheduleAnyway`,
`kubernetes.io/hostname`) on both apps — a no-op today at `replicas: 1`, forward-looking for
16-D's KEDA scale-up and for AKS's multi-node pool. New `PodDisruptionBudget`s
(`minAvailable: 1`, `unhealthyPodEvictionPolicy: AlwaysAllow`) for both apps — at
`replicas: 1` this correctly blocks ANY voluntary disruption (there is no safe way to evict
the only replica without a gap); kube-linter's `pdb-min-available` check flags exactly this
as an anti-pattern at scale, so it is a per-object, dated, self-reported exception (same
convention as the `ollama-host` `dangling-service` exception) rather than silently
suppressed, with an explicit re-check instruction for 16-D once `replicas > 1`. **Self-
reported gap found by this block's own node-drain drill:** `scripts/k8s/deploy-local.sh`'s
`stage_foundation()` applies every resource with no ordering dependency (Services,
ConfigMaps, SealedSecrets, ...) but its `awk` filter predated `PodDisruptionBudget` — a real
`deploy-local.sh` run never actually applied either PDB, so a real `kubectl drain` evicted
the "protected" backend pod outright. Fixed by adding `PodDisruptionBudget` to the filter;
re-verified live (see T16.2.4 below).

**T16.2.4 — Chaos drills, extending `gate.sh`'s `k8s-chaos` step.** Real, scripted (never a
fake PASS): **Valkey pod-kill** (T16.1.8, unchanged) — kill the pod, the Service's Endpoints
recover. **Crash-loop back-off** (new) — a pod that always exits 1 (reusing the CNPG image
already pulled onto every node, no new pull) reaches `restartCount >= 2` within 90s; the
exact `CrashLoopBackOff` waiting-reason string is only present DURING the backoff wait
between two restart attempts, which an earlier 5s poll interval could straddle and miss even
with a correctly climbing restart count (observed live: `restarts=4`, reason read empty at
every sample) — tightened to a 2s poll and made `restartCount >= 2` the primary pass signal,
the reason string corroborating evidence only. **CNPG failover** (new) — write a marker row
through the current primary's local trust-authenticated `psql` (CNPG's own convention),
delete that primary pod, wait for CNPG to promote the replica and the cluster to report
"Cluster in healthy state" again (observed live: ~180-235s under this block's own test load,
well inside the step's 600s budget — the initial 150s timeout this drill shipped with was
too tight and had to be widened to 240s after a live FAIL), then read the marker back
through the NEW primary — proving both the failover and that no data was lost.

**Explicit, named SKIPs (never scripted here) for the three drills that need a REAL running
backend image:** backend/frontend pod-kill traffic-continuity, rolling update under k6 with
zero failed requests, and backup → restore + `replay_deletions`. No scripted
backend/frontend/jobs image build+push pipeline exists yet (same boundary as
`k8s-restart-check`/`k8s-eval`, 16-B-fix). Per this block's own brief, hand-built the three
images from this exact HEAD and pushed them to the k3d registry **by hand** (never
scripted) to verify the design for real: backend/frontend came up Ready, single-replica
pod-kill recovery worked (new pod Ready ~25s after the kill, including the preStop delay),
and the node-drain/PDB interaction was proven correctly (`kubectl drain` blocked on the
backend pod with "Cannot evict pod as it would violate the pod's disruption budget" until
uncordoned). **Pod-kill traffic-CONTINUITY specifically (≥2 live backend replicas) was
attempted and found to NOT fit the local k3d cluster's memory budget** at this block's own
measured `requests.memory: 2Gi` — confirmed live (`0/3 nodes are available: Insufficient
memory` scaling `backend` to `replicas: 2`), which is *why* `cluster-up.sh`'s per-node
memory caps were raised from `2g`/`1g`/`1g` to `2g`/`3g`/`3g` (8GB total, matching the
internal planning docs' own already-stated "Resource budget (local)" figure, never actually
realised by 16-A's original k3d flags) — even after that raise, two live backend replicas
(2Gi request each) plus CNPG×2/Valkey/SeaweedFS/Prometheus/Mailpit/Envoy Gateway/the CNPG
operator/kube-state-metrics do not fit in 8GB simultaneously. Rolling-update-under-k6 was not
attempted for the same reason (it needs the same ≥1-extra-replica headroom during the surge).
Backup → restore + `replay_deletions` needs the `jobs` image plus Phase 15's GDPR
erasure/`replay_deletions` integration against a RESTORED cluster — a materially larger,
multi-cluster-recreate piece of work, explicitly deferred rather than attempted partially.

**Major self-reported finding (T16.2.2/T16.2.4): the `backend-egress-ollama`
NetworkPolicy IS enforced on this cluster, contrary to 16-A's own comment.** 16-A's
`deploy/k8s/base/ollama/networkpolicy.yaml.tmpl` asserted "k3d's default CNI (flannel) does
NOT enforce NetworkPolicy" and that the Ollama-only egress rule was therefore a harmless,
unverified no-op. That claim is **false** on this cluster's actual k3s version
(`v1.35.5+k3s1`, confirmed via `k3d version`) — proven live while bringing up the first real
backend image for this block's drills: the pod went `CrashLoopBackOff` with
`OperationalError: [Errno -3] Temporary failure in name resolution` trying to reach
Postgres; a raw UDP probe to `kube-dns` timed out and a raw TCP probe to both
`kube-dns:53` and `secrag-pg-rw:5432` came back "Connection refused" (an ACTIVE reject, not a
route failure); `kubectl delete networkpolicy backend-egress-ollama` made both connect
immediately — conclusive. The policy as originally written (ONLY `Ollama:11434` allowed)
therefore silently broke the backend's own DNS and Postgres egress the instant a real image
replaced the placeholder — never caught before because no real backend had ever run against
it until this block built one. Fixed by broadening the SAME object (kept its name, to avoid
disturbing the one existing reference in this ADR) to the backend's real egress set: DNS (to
`kube-dns` in `kube-system`), Postgres (to `cnpg.io/cluster: secrag-pg` pods), Mailpit, and
Prometheus, in addition to the original Ollama rule. T16.4 (block 16-E, the namespace-wide
default-deny + every OTHER service's own egress rules + Pod Security `restricted`) still
owns the complete, coordinated policy set — this only fixes the backend's own rule so it is
CORRECT today, not a "no real enforcement yet, so it doesn't matter" placeholder; 16-E
should re-read this finding before assuming NetworkPolicy is inert on this cluster.

**Gate:** `k8s-chaos`'s step budget raised 300s → 600s (crash-loop + the widened-after-a-
live-FAIL CNPG failover timeout need the room). `scripts/gate.sh --k8s` real run (fresh k3d,
2g/3g/3g node memory, hand-built drill images for the backend/frontend Deployments only —
never committed, the manifests stay `:placeholder`): **PASS, 268s** (Valkey pod-kill,
crash-loop back-off, CNPG failover all real PASSes; the three image-dependent drills an
explicit, named SKIP). `gate.sh --fast`/`--full` and CI results are in
the 16-C2 block review.

## k3d-reboot (2026-12-06): the cluster did not survive a PC/Docker Desktop restart

**Root cause, verified.** k3d's `--servers-memory`/`--agents-memory` flags (used by
`cluster-up.sh` since T16.2.2 above) make k3d write a fake `/proc/meminfo` file — purely so
kubelet's reported node Allocatable reflects the artificial cap instead of the real host total
(k3d's `pkg/util/infofaker.go`: `MakeFakeMeminfo`) — and bind-mount it read-only into the node
container. That call happens only from `NodeCreate`, never refreshed on `NodeStart`
(`pkg/client/node.go`). Under Docker Desktop's WSL2 backend, a bind mount sourced from a WSL
distro other than the one dockerd itself runs in (the k3d CLI runs in the project's own `Ubuntu`
distro; dockerd runs inside Docker Desktop's internal `docker-desktop` distro/VM) is proxied
through an ephemeral path,
`/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/<Distro>/<hash-of-source-path>`, confirmed
live via `docker inspect` on both the real `secrag` cluster and a throwaway one, and confirmed
that `/run` inside the `docker-desktop` distro is `tmpfs` (`mount` output: `none on /run type
tmpfs`) — wiped on every Docker Desktop VM boot, i.e. every Windows/Docker Desktop restart. A
node container's bind config is frozen at creation time; `k3d cluster start` only calls `docker
start` on the already-existing container, so after a restart it tries to re-resolve the
now-stale proxy entry and fails with exactly the reported two-stage error ("Failed executing
preStartAction 'WriteFileAction' ... mkdirat proc/meminfo: file exists" then "... not a
directory") — this exact signature matches a known, previously-reported k3d bug
(`k3d-io/k3d#1087`). `docker inspect` on every node container's full mount list showed this is
the ONLY cross-distro host bind mount among all of its mounts: the k3s data dir, kubelet dir,
cni dir, `/var/log` and the registry's images volume are all Docker-managed NAMED VOLUMES, which
live entirely inside Docker Desktop's own VM storage and are immune to this proxy-staleness
class of bug — confirmed empirically (see below).

**Fix.** `cluster-up.sh` no longer passes `--servers-memory`/`--agents-memory` to `k3d cluster
create` — no fake-meminfo bind mount is ever created. The real memory ceiling is applied
instead via `docker update --memory`/`--memory-swap` on the freshly created node containers (a
cgroup-level limit stored in the container's own persisted config — not a host file, not
cross-distro, survives any number of Docker Desktop restarts; same OOM-kill enforcement k3d's
own flag gave via `HostConfig.Memory`). kubelet's Allocatable (which the fake-meminfo file
existed only to shrink) is restored to the identical budget via the standard Kubernetes
`--kubelet-arg=system-reserved=memory=<reserve>` mechanism (passed through k3d's own
`--k3s-arg`), with `<reserve>` computed at cluster-create time from the REAL host memory the
containers see (`docker run --rm alpine cat /proc/meminfo`), so the fix adapts to whatever RAM
Docker Desktop's VM actually has rather than a hardcoded guess. A new, lean
`scripts/k8s/cluster-start.sh` is the recommended daily "morning after a shutdown" entrypoint
(plain `k3d cluster start` + wait-for-Ready, no Helm/manifest re-apply); it delegates to
`cluster-up.sh` if the cluster does not exist yet. Both scripts detect the old failure signature
on `k3d cluster start` and print an actionable one-time-migration hint (`cluster-down.sh` then
`cluster-up.sh`, restoring the Sealed Secrets key as usual) rather than a bare docker mount
error, for a cluster still carrying the pre-fix node containers.

**Proof (throwaway cluster `secrag-rb`, never the live `secrag` cluster, deleted at the end).**
Recreating the cluster with the new flags and `docker update`: `docker inspect` showed zero bind
mounts; `kubectl get nodes -o custom-columns=...allocatable.memory` came back `2097208Ki`
(server) / `3145784Ki` (agent) — exactly the old 2Gi/3Gi budgets — while `capacity.memory`
correctly showed the real host total (more accurate than the old fake-meminfo approach, which
hid the real total entirely). A Secret created before `k3d cluster stop` was still present,
decoding to the same value, after `k3d cluster start` — proving ordinary stop/start persistence
(etcd lives in the named `/var/lib/rancher/k3s` volume, never in the container's own layer, so
it is unaffected either way).

**Self-reported boundary — the literal "PC reboot" step was not reproduced live.** The task
asked for a true simulated reboot (stop the throwaway cluster, then reproduce what a Docker
Desktop restart does to the stale proxy entry, e.g. by actually restarting Docker Desktop while
idle). The agent's own tool-use safety classifier denied the command to stop/restart the Docker
Desktop processes as a "Destructive or Unwanted Action", before any such restart happened; per
this project's standing rule for a safety-denied command, it was not retried through any other
method (no `wsl --terminate docker-desktop`, no scheduled restart, etc.) — root cause and fix
are instead backed by: the exact matching historical k3d issue text, k3d's own source code
(`infofaker.go`/`node.go`/`translate.go`), `docker inspect` evidence from both the live and the
throwaway cluster, and the `tmpfs`-on-`/run` evidence from the `docker-desktop` distro itself.
The fix removes the only mechanism that could possibly be affected by the proxy-staleness bug
(no bind mount at all, vs. the old approach's one bind mount), so the live full-reboot
validation is believed unnecessary for correctness, but a real end-to-end confirmation (one
natural PC reboot, or the user restarting Docker Desktop themselves) after this merges would
close the loop completely — recorded for the user's decision, not assumed.

**Migration note for the existing `secrag` cluster.** This fix only changes how FUTURE node
containers are created; the live `secrag` cluster's current node containers were created with
the old flags and still carry the fragile bind mount. One more `cluster-down.sh` +
`cluster-up.sh` cycle (one more Sealed Secrets key backup/restore, as already practised daily)
is needed to adopt the fix — after that one migration, `cluster-start.sh` should survive every
future reboot without recreating the cluster or touching the key again. Run that migration
**while the cluster is healthy** (see DA-k3d-reboot-1 below) — not reactively, right after a
failed start, without checking the newest backup's date first.

## k3d-reboot-fix (2026-12-06): DA findings on the k3d-reboot block

**DA-k3d-reboot-1 (high, fixed).** `sealed-secrets-key.sh backup` used to treat "the Kubernetes
API is unreachable" and "the Sealed Secrets controller isn't installed / no key has rotated yet"
identically — both fell through the same `kubectl ... 2>/dev/null || true` and logged the
identical "skipping backup" message. That silent collapse was dangerous exactly in the reactive
path this block's own migration hint recommends: a user who just hit the stale-bind-mount
failure and runs `cluster-down.sh` next finds the API unreachable (the server node never
started), so the backup step would have silently no-op'd right before `k3d cluster delete`
destroyed the cluster — losing any key rotated since the last successful backup, with no
warning. Fixed: `sealed-secrets-key.sh backup` now checks API reachability FIRST
(`kubectl get namespace kube-system`, present on any healthy cluster) and exits with a distinct
code (`RC_API_UNREACHABLE=3`) if that fails, instead of folding it into the same quiet skip.
`cluster-down.sh` now checks that exit code and REFUSES to run `k3d cluster delete` on it unless
`--i-have-a-current-backup` is passed, printing the newest on-disk backup's path and modification
date so the operator can judge whether it's acceptable before overriding. The migration hint text
in `cluster-up.sh`/`cluster-start.sh` (and the "Migration note" above) now says explicitly: do the
one-time migration while the cluster is healthy (fresh backup first), never reactively right
after a failed start without checking the backup date.

**DA-k3d-reboot-2 (medium, confirmed and fixed).** The `k3d-<cluster>-tools` sidecar container
(used only by `k3d image import` / load-balancer config push) carries the SAME class of
cross-distro bind mount as the server/agent nodes did before this block's main fix — confirmed
live via `docker inspect`: `.../docker-desktop-bind-mounts/<Distro>/docker.sock ->
/var/run/docker.sock`, `RestartPolicy=no`. Reading k3d's own source
(`k3d-io/k3d` `pkg/client/cluster.go`, `ClusterStart`) confirms this is not just theoretical: it
sorts cluster nodes into servers/agents/"aux" (everything else, including the tools node) and
starts the aux/helper nodes too, returning `"Failed to add one or more helper nodes"` (aborting
the whole `k3d cluster start`) if any of them fails to start — so a stale bind on just this one
helper container could still break `k3d cluster start` after a Docker Desktop restart, even
though server/agent nodes are now immune. The tools container is stateless (its real data lives
in the k3d-managed NAMED volume `k3d-<cluster>-images`, never in the container's own layer) and
k3d recreates it on demand (`EnsureToolsNode`, called by `k3d image import` and similar) whenever
anything actually needs it — so the fix removes it, if present and not already running, before
calling `k3d cluster start` (new shared `scripts/k8s/cluster-start-common.sh`,
`k3d_remove_stale_tools_helper`). A fresh one, created after the current Docker Desktop boot, has
a current, non-stale bind. Not reproduced against a literal Docker Desktop restart (same
self-reported boundary as the main k3d-reboot fix below — the safety classifier denies
restarting Docker Desktop), but the removal is unconditionally safe (stateless container, k3d's
own documented recreate-on-demand behaviour) regardless of whether the bind would actually have
gone stale.

**DA-k3d-reboot-3 (low, documented — intentional).** `cluster-up.sh`'s `docker update
--memory=X --memory-swap=X` sets `memory-swap == memory`, i.e. disables swap entirely for the
node containers. This is a deliberate behaviour change from the old k3d
`--servers-memory`/`--agents-memory` flags' own implicit `memory-swap ≈ 2× memory` (some swap
allowed), not merely an Allocatable-matching side effect: Kubernetes' own guidance is that
kubelet nodes should run with swap disabled, since kubelet's memory accounting and the
scheduler's bin-packing both assume no swap. Intentional, documented here and at the `docker
update` call site in `cluster-up.sh`.

**DA-k3d-reboot-4 (low, fixed).** `cluster-start.sh` used to duplicate the stale-bind-mount
detection/hint logic from `cluster-up.sh`'s `start_cluster_with_hint` verbatim (cosmetic drift
risk only, no functional bug found). Both scripts now source one shared
`scripts/k8s/cluster-start-common.sh` (`k3d_start_cluster_with_hint`,
`k3d_remove_stale_tools_helper`) instead.

## 16a-backup (2026-12-15): undeletable backups (Object Lock) + restore drill (T16.7.5)

**First task, per the row: verify the mechanism before designing around it.** SeaweedFS's S3
gateway, at the exact pinned digest both `services/seaweedfs.yaml` and
`deploy/backup/compose.backup.yml` run (`chrislusf/seaweedfs@sha256:7ca4…42b9`, tag `4.55`),
was checked live in a throwaway container: `CreateBucket` with the object-lock header
auto-enables versioning, a bucket-wide default `COMPLIANCE` retention locks every object
written afterwards, a real `DeleteObject`/`DeleteObjects` of a locked version is refused (403),
and an overwrite creates a new version while the locked one keeps its original bytes — real S3
Object Lock semantics, not an approximation. Full transcript in `docs/BACKUP_RESTORE.md`
"Verification evidence". Because it held, the row's named fallback (restic +
`rest-server --append-only`) was not needed — one mechanism, one implementation, for both
Docker and Kubernetes (X12).

**Decision: one pure-stdlib Python client, not a new dependency.** `scripts/backup/local/
s3_objlock.py` implements the small slice of AWS SigV4 + S3 REST this needs
(`hashlib`/`hmac`/`urllib` only). Azure's own SDK (`azure-storage-blob`) has no S3 Object Lock
concept and Azure is frozen (DEC-123) — adding `boto3` as a permanent backend dependency for an
S3-only, local-only feature would be disproportionate (DEC-100). The same file runs directly on
a Docker host (`python3` is already a hard requirement of `scripts/db/backup_lib.sh`'s
`pg_env_from_url`) and is mounted into a Kubernetes `ConfigMap` for the `jobs` image — one
implementation, two invocations.

**Decision: lock at the bucket, never per object.** A live check (both with `boto3` and with
this script) showed that `PutObjectRetention` asking for a *shorter* retention than an object
already carries under `COMPLIANCE` mode is itself refused (403) — real S3 behaviour, not a bug.
Since the bucket's own default retention already locks every object automatically, calling
`PutObjectRetention` per object would only ever fight that default. `push`/`drill` therefore
never call it; `init-bucket` sets the retention once, at the bucket.

**KNOWN BOUNDARY, self-reported (per the orchestrator's instruction, same convention as
DEC-051 above):** Object Lock can only be enabled **at bucket creation**, never retroactively —
an S3/SeaweedFS rule, not a shortcut taken here. This cluster's own `secrag-backups` bucket
already existed (created by an earlier CNPG `ScheduledBackup` run, before
`objlock-init-job.yaml` existed) **without** lock; running `init-bucket` against it today only
prints a warning and changes nothing — recreating it is an operator action, not scripted (no
production install exists yet to migrate). A fresh install is protected from the first backup
on.

**KNOWN BOUNDARY, shared with `k8s-restart-check`/`k8s-eval` (16-B-fix):** `objlock-init-job.yaml`
and `objlock-drill-cronjob.yaml` reference `secrag-registry:5050/secrag/jobs:placeholder` — no
scripted build+push exists yet (16a-k8s-prep), so on today's cluster they would sit in
`ImagePullBackOff`, same as the existing `purge` CronJob already does. The manifests are
kubeconform/kube-linter clean (`scripts/k8s/smoke-16-1.sh`) but were never applied as live Job/
CronJob objects against the shared cluster for that reason. The gate's new
`step_k8s-backup-objlock` works around the blocker differently: it port-forwards to the
already-Running `seaweedfs` Service and runs `s3_objlock.py` directly (the gate's own Python,
the real `seaweedfs-credentials` Secret, a disposable test bucket — never `secrag-backups`
itself, to avoid disturbing CNPG's real backup target on a cluster other blocks share) — real
in-cluster parity evidence for the script+server pair without needing the real `jobs` image.

**Retention trade-off.** The Object Lock default (7 days) is deliberately shorter than CNPG's
own `retentionPolicy` (14 days): by the time Barman Cloud's ordinary pruning would delete a
14-day-old backup, that backup's own lock already expired a week earlier, so routine pruning is
never blocked — Object Lock only refuses an *early* delete.

**Fix round 1 (2026-12-15, DA-16a-backup-2): the "undeletable ... including an administrator"
claim is narrower than first written.** The first task's verification only tried a plain
`DeleteObject`/`DeleteObjects` with the app's own `seaweedfs-credentials` (shared with CNPG's
Barman Cloud write path — no separate identity exists). `s3_objlock.py verify-credential-scope`
(wired into both `backup-drill` and `k8s-backup-objlock`) then tried, with that SAME credential:
lowering/removing the bucket's default retention (both **accepted**), suspending bucket
versioning (**refused**, HTTP 409, matching real S3), and bulk-delete/delete-the-bucket while a
locked object existed (both **refused**). Result: **every already-locked object survived every
attack** — the claim holds for the past. But **a new object written after the default-retention
rule is removed gets no lock at all** (confirmed: `DeleteObject` on it succeeds immediately) —
the one credential that writes backups can disable protection for *future* backups. See
`docs/BACKUP_RESTORE.md` "Verification evidence — credential scope" for the full transcript and
the proposed restricted-identity follow-up (not built this round — a new IAM identity/Secret
split is a plan decision, DEC-100).

**Self-reported boundary (DA low note): Kubernetes-mode restore is asserted, not drilled.** Only
the Docker-mode restore (`backup_drill.sh`'s T11.2.10 row-count proof) actually runs in this
repo's gate; CNPG's native PITR restore has never been exercised on this cluster (`k8s-chaos`'s
`backup-restore` check `SKIP`s for the pre-existing `jobs:placeholder` boundary, 16a-k8s-prep).

**Signals for alerting (16a-alerting, not touched by this block):** CNPG's own exporter already
has `cnpg_collector_last_failed_backup_timestamp` /
`cnpg_collector_last_available_backup_timestamp` (confirmed live on this cluster, port 9187,
zero new code); the weekly drill CronJob's own `kube_cronjob_status_last_successful_time` /
`kube_job_status_failed` (via `kube-state-metrics`, already running) give "drill overdue" /
"drill failed" for free. Docker mode has no Prometheus assumed, so the signal there is the
wrapper scripts' own exit status and their final log line (`docs/BACKUP_RESTORE.md` "Signals
for alerting").

## 16a-alerting (2026-12-15): Alerting -- Alertmanager -> SMTP + shared Prometheus rule files (T16.7.6)

**Design.** One set of Prometheus rule files, `deploy/prometheus/alerts/{cnpg,backup,cert,
limiter}.yml`, byte-identical on both targets: mounted read-only on Docker
(`docker-compose.yml`'s `prometheus` service) and generated into the `secrag-alert-rules`
ConfigMap on Kubernetes (`deploy/k8s/base/alertmanager/kustomization.yaml`'s
`configMapGenerator`, no duplication of the rule text). Each target runs its own Alertmanager
(`prom/alertmanager`, pinned by digest) routed to the same local SMTP sink the app's own
15-H-alerts notifier already uses (Mailpit on Docker, `mailpit.secrag.svc.cluster.local:1025`
on Kubernetes) -- DEC-P4 A ("app/Job notifier over SMTP both + Alertmanager on-prem"), one
`email` receiver, same grouping (`group_by: [alertname]`, `group_wait: 30s`, `group_interval:
5m`, `repeat_interval: 4h`). Azure has no variant anywhere (DEC-123, frozen).

**Live vs dormant, per rule file:**
- `cnpg.yml` (`CNPGPodNotReady`) -- **LIVE**: `kube_pod_status_ready{pod=~"secrag-pg-.*"}`,
  already scraped by kube-state-metrics.
- `backup.yml` (`CNPGBackupFailed`/`CNPGBackupTooOld`/`RestoreDrillOverdue`/
  `RestoreDrillFailed`) -- **LIVE on Kubernetes as of fix round 1** (DA-16a-alerting-1): the
  original draft invented `secrag_backup_last_success_timestamp_seconds` /
  `secrag_backup_drill_last_run_timestamp_seconds`, metrics nobody was going to implement.
  16a-backup's own CronJob manifest and `docs/BACKUP_RESTORE.md` "Signals for alerting"
  document real producers instead: CNPG's Barman Cloud exporter
  (`cnpg_collector_last_failed_backup_timestamp` /
  `cnpg_collector_last_available_backup_timestamp`, port 9187, verified live on this cluster,
  marked "(Deprecated)" in CNPG 1.30.2's own HELP text but still exported, no replacement
  name) and kube-state-metrics' `kube_cronjob_status_last_successful_time` /
  `kube_job_status_failed` for the `backup-objlock-drill` CronJob (both confirmed STABLE
  metric names on the live pod). The CNPG exporter had no Service exposing it to Prometheus
  before this fix; `deploy/k8s/base/services/prometheus.yaml` gained a new, independent
  `secrag-pg-metrics` Service (selects the same instance pods CNPG's own Services select,
  never a port added to a CNPG-managed Service) and a `cnpg` scrape job. **Docker mode has no
  equivalent metric (DEC-145, open)** -- the Docker-only backup path
  (`scripts/backup/local/push.sh`/`drill.sh`) has no Prometheus exporter; its signal today is
  the wrapper scripts' own exit status/log line, read by the app notifier, not Prometheus. No
  metric name is invented for that case; DEC-145 is whether/how to add one later.
  **KNOWN BOUNDARY, self-reported (DA-16a-alerting-r2-1, fix round 2):** on a fresh cluster,
  before the first CNPG backup ever completes, `cnpg_collector_last_available_backup_timestamp`
  reads 0 (not absent) -- `CNPGBackupTooOld` carries an `unless ... == 0` guard so a fresh
  cluster stays silent instead of firing immediately; `CNPGBackupFailed`/`CNPGBackupTooOld`
  take over normal duty from the first real backup onward.
- `cert.yml` (`CertificateExpiringSoon`) -- **DORMANT**: cert-manager (16a-tls) is not
  installed yet; uses cert-manager's own real metric name
  (`certmanager_certificate_expiration_timestamp_seconds`), not invented.
- `limiter.yml` (`LimiterStoreDown`) -- **DORMANT**: the Valkey-backed shared limiter store
  (16-D, DEBT-097) has not landed; `secrag_limiter_store_up` is a proposed contract for that
  block to confirm/adjust.

**KNOWN BOUNDARY, self-reported: the SMTP smarthost/recipient must be patched before go-live.**
Both Alertmanager configs ship dev-only placeholder `to`/`from` addresses and an unauthenticated
Mailpit smarthost (catches everything, no real delivery). Nothing in this phase makes a real
email leave the host. The on-prem production overlay (16a-overlay/16a-install, not built yet)
must patch `smtp_smarthost`/`to` with a real relay + recipient via a SealedSecret before any
alert is expected to reach a real inbox -- not done here, flagged for those blocks.

## 16a-backup-iam (2026-12-15): SeaweedFS IAM identity split (DEC-146 option A) BLOCKED upstream; detective retention-drift control (option C) built and real

**Attempted fix, found impossible on the pinned SeaweedFS build.** DEC-146 option A asked for a
write-only identity (no `PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket`
rights) for `push.sh`/Barman, with an admin identity kept offline. Before wiring any Secret/
manifest, the mechanism was verified the same way the original `16a-backup` block verified
Object Lock itself: live, in a throwaway container running the EXACT command
`deploy/k8s/base/services/seaweedfs.yaml`/`compose.backup.yml` both use
(`weed server -dir=/data -s3 -s3.config=<identities.json> ...`, pinned digest
`chrislusf/seaweedfs@sha256:7ca4…42b9`, tag `4.55`). Result: **the per-identity `actions` list is
not enforced for any data-plane or bucket-config S3 call** — confirmed three independent ways
(unconfigured access key, known key with the wrong secret, and zero `Authorization` header at
all, the last one cross-checked from a *different* container on the Docker bridge network to
rule out a loopback/port-mapping artefact) against `PutObject`, `DeleteObject`, bulk
`DeleteObjects`, `PutBucketObjectLockConfiguration`, `PutBucketVersioning` and `DeleteBucket` —
all succeed or fail purely on the object-lock/S3 rules themselves, never on the caller's
identity. The one exception found is `-autoCreateBucket`'s own admin-only gate at bucket-creation
time, unrelated to reads/writes on an existing bucket. Full reproduction steps (including the
`security.toml` `jwt.filer_signing.key` fix needed just to clear the unrelated
"Failed to load IAM configuration" STS error, which made no difference to the result) are in
`docs/BACKUP_RESTORE.md` "16a-backup-iam". **A write-only identity split would therefore be
security theatre today, not a real control** — worse than DEC-146's original framing, which
assumed `actions` restrictions were the gate.

Per the senior-engineer workflow's "row is wrong/impossible" rule, option A is not implemented as
a working control this round; three options (investigate a different SeaweedFS invocation shape;
accept as a documented residual risk relying on the network boundary + the detective control
below; or a network-layer proxy/NetworkPolicy restriction instead of S3 IAM) are recorded in
`docs/BACKUP_RESTORE.md` with a recommendation, for the orchestrator/user to decide.

**Option C (detective control): built, real, independent of the finding above.** `s3_objlock.py
drill --expected-retention-days N` now fetches the bucket's LIVE default retention
(`get_bucket_default_retention`, a new `GetBucketObjectLockConfiguration` parse) and fails the
whole drill immediately if it does not match `N`/the configured mode, or if the default-retention
rule is missing — the exact DA-16a-backup-2 attack-a weakening. Wired into
`scripts/backup/local/drill.sh` (Docker), `objlock-drill-cronjob.yaml` (Kubernetes — a drift now
makes that Job fail, which is the **existing** `RestoreDrillFailed` alert/`kube_job_status_failed`
signal 16a-alerting already wired — no new metric invented), and both of `scripts/gate.sh`'s
`backup_drill_objlock`/`step_k8s-backup-objlock`. Proven for real: removing a throwaway bucket's
default-retention rule makes the next `drill` run print `RETENTION DRIFT` and exit 1, where it
previously printed `PASS`. 7 new unit tests in `test_s3_objlock.py` cover the XML parsing and the
drill's early-fail branch without a server.

**Fix round 1 (2026-12-16, DA review of 2150ce7, findings 1 and 2).**

- **Finding 1 — drift vs. inconclusive.** `get_bucket_default_retention` used to return
  `(None, None)` both for a confirmed-absent default-retention rule and for ANY non-200 response
  (transient 403/500/network failure), so `cmd_drill` reported both as the same alarming
  "RETENTION DRIFT". Fixed: a non-200 response now raises `S3Error` (same convention every other
  `S3Client` method already uses) and a socket-level failure propagates as the underlying
  `OSError`; `cmd_drill` catches both separately and reports `"FAIL (could not verify)"` with
  exit code 2, distinct from `"RETENTION DRIFT"`'s exit code 1 — still fail-closed either way
  (both fail the drill and still trip the existing `RestoreDrillFailed` alert), only the
  message/exit code now lets an on-call responder tell a transient failure apart from a
  confirmed configuration change. Covered on both Docker and Kubernetes by the same
  `cmd_drill` code path (X12 parity, one test suite); see `docs/BACKUP_RESTORE.md`
  "16a-backup-iam" for the test names.
- **Finding 2 — the locked-version delete gap.** The original reproduction generalized "every S3
  call tested is accepted/refused on its own merits, never on identity" to `DeleteObject` too,
  but had only tried that specific call against a plain, non-locked bucket. Re-run against a
  fresh throwaway container (same pinned digest, no project volume, torn down after): a baseline
  object was written and locked under a 1-day `COMPLIANCE` default retention, then `DeleteObject`
  on that exact locked version was tried with the real credential, a known key with the wrong
  secret, and a raw `DELETE` with no `Authorization` header at all — **all three refused
  identically (`403 AccessDenied`)**, content unchanged on re-read. This confirms, rather than
  weakens, the "undeletable ... including an administrator" claim for `DeleteObject`: the Object
  Lock refusal on an already-locked version is enforced by the lock mechanism itself, independent
  of identity, so the total absence of auth enforcement found elsewhere in this ADR section does
  not open a delete path for an already-locked version. The claim still does not cover the
  bucket's *configuration* path (unchanged from the original finding).

## 16a-s3-auth (2026-12-16): DEC-147 root-cause fix (Docker-mode SeaweedFS ran with no S3 identity config at all) + DEC-146 option A made real via a bucket-policy Deny; DEC-147 A3 NetworkPolicy

**Design.** DEC-147 asked for A1 (find/fix the invocation that enforces S3 auth) + A3 (a network
boundary so only backup jobs reach the S3 port). Step 1 (mandatory): probe the REAL running
stores, never guess. Live `kubectl port-forward` to the in-cluster `seaweedfs` Service showed it
**already** refused an anonymous request, an unknown access key and a known-key-wrong-secret
request (`403 AccessDenied`) — `deploy/k8s/base/services/seaweedfs.yaml` already mounted a
correctly-formed identities file via the `seaweedfs-s3-config` sealed Secret, unchanged by this
block. The gap was Docker-mode only: `deploy/backup/compose.backup.yml`'s `backup-store` service
and `scripts/gate.sh`'s own throwaway `backup_drill_objlock` container both started `weed server
-s3` with **no `-s3.config` at all** — confirmed live that this runs the S3 gateway fully open
(anonymous `ListBuckets`/`CreateBucket`/`PutObject`/`GetObject`/`DeleteObject` all succeeded with
no `Authorization` header). Fix: both now generate an identities file from the same
access/secret pair the client scripts already require, then pass `-s3.config=<file>` — the same
shape the k8s manifest already used. `scripts/backup/local/s3_objlock.py verify-auth-enforced`
(new command) proves, against a real server, that anonymous/unknown-key/wrong-secret are refused
and the real credential still works; wired into both gate steps (the k8s one as a regression
guard for the side that was already correct).

For DEC-146 option A, the 16a-backup-iam finding above (per-identity `actions` not enforced)
still holds — this fix does not retest or reverse it. Instead, a **bucket POLICY** (a different
S3 mechanism) with an explicit `Deny` for `Principal: "*"` on `DeleteObject`/
`PutBucketObjectLockConfiguration`/`PutBucketVersioning`/`DeleteBucket` was proven live to
override even the writing identity's own `actions: ["Admin"]`. `init-bucket` now applies this
policy on every branch (idempotent — a re-run also heals a removed/weakened policy), so the
existing `backup-objlock-init` Job enforces it automatically with no manifest change needed.

For A3, `deploy/k8s/base/services/seaweedfs.yaml` gained a `seaweedfs-ingress` NetworkPolicy:
ingress to the S3 port (8333) is allowed only from CNPG's own pods
(`cnpg.io/cluster: secrag-pg`), the `backup-objlock-init` Job and the `backup-objlock-drill`
CronJob; a separate, unrestricted-port rule allows SeaweedFS's own pod as a source, because this
single pod's master/volume/filer/S3 sub-components register with each other via the **pod's own
IP**, confirmed live in the container's own logs (`+ s3@<pod-ip>:18333 noticed .filer
<pod-ip>:8888.18888`), not only loopback.

**Self-reported boundary.** A3's Docker-compose half (restricting which containers on the
compose network can reach `backup-store`) was explicitly **not built by this block** — it was a
separate decision (a doc-only note vs. an actual internal-only Docker network) left for the
user; built in the `backup-net-docker` block below (DEC-147 A3, user decision 2026-12-16 = A3,
real isolation). The 16a-backup-iam per-identity `actions` finding is unchanged and still stands
on its own (the bucket-policy Deny only covers the four named actions, not a general
authorization model).

**Verification evidence (live, 2026-12-16).** k8s: `kubectl port-forward` anonymous/unknown-key/
wrong-key probes against the real cluster (refused, before any change); after applying the
NetworkPolicy, the `seaweedfs` Deployment stayed `1/1 Available` (no restart), a disposable check
from the existing `mailpit` pod to `seaweedfs:8333` was refused (`nc -zv` exit 1), and a check
from the real `secrag-pg-1` CNPG pod to the same address succeeded. Docker: the real
`compose.backup.yml` stack generated the identity file from env vars correctly (confirmed via
`docker compose exec … cat /etc/seaweedfs/s3_config.json`), the running process's argv showed no
credential (`docker compose top`), `verify-auth-enforced` printed `PASS`, and `init-bucket`/
`drill` still succeeded end-to-end, including a second idempotent `init-bucket` run re-applying
the Deny policy. A throwaway container (pinned digest, no project volume) proved the bucket
policy Deny overrides the Admin identity's own actions. See `docs/BACKUP_RESTORE.md`
"16a-s3-auth" for the full transcript and the new tests (`VerifyAuthEnforcedTest`,
`DenyPolicyTest`, `PutGetBucketPolicyTest` in `test_s3_objlock.py`;
`test_k8s_seaweedfs_networkpolicy.py`, a pure YAML-shape test, new file).

### Fix round 1 (2026-12-16, DA-16a-s3-auth-2/-3)

**DA-16a-s3-auth-2 (functional regression, caught before merge).** The `Principal: "*"` Deny
above also denied `s3:DeleteObject` unconditionally — including once a lock had already
expired, which would have silently stopped CNPG/Barman Cloud's routine pruning of backups past
the retention window (contradicting this ADR's own "Retention trade-off" reasoning elsewhere in
`docs/BACKUP_RESTORE.md`). Fix: `s3:DeleteObject` removed from the Deny entirely. Object Lock's
own enforcement (independent of any bucket policy) already refuses `DeleteObject` on an in-force
version for every identity; a new `verify-expired-lock-deletable` command proves, live, that the
SAME write identity CAN delete the SAME object once its retention date has passed.

**DA-16a-s3-auth-3 (design gap, caught before merge).** The reviewed commit mounted exactly one
`Admin`-capable identity into every daily job — the same credential embedded in CronJobs/
`push.sh` could therefore remove its own Deny policy (`Admin` grants
`PutBucketPolicy`/`DeleteBucketPolicy`), defeating the backstop for DEC-147's own threat model.
Fix: a real identity split. A WRITE identity (`backup-writer`,
`Read`/`Write`/`List`/`Tagging`/`GetBucketObjectLockConfiguration`/`GetObjectRetention`, no
`Admin`) for `push.sh`/`drill.sh`/Barman; an ADMIN identity (`admin`, `Admin`) used only by
`init-bucket` at install time, never mounted into a recurring Job/CronJob/Pod. The Deny policy's
`Principal` now names the write identity specifically.

**Self-reported boundary (the design actually tried, and why it changed).** The original intent
was a `NotPrincipal` Deny ("everyone except the admin identity") — generic, and automatically
correct if a third identity were ever added. Confirmed LIVE against the pinned SeaweedFS 4.55
digest that this build rejects a bucket policy using `NotPrincipal` alone
(`400 InvalidPolicyDocument`), and confirmed from source
(`weed/s3api/policy_engine/bucket_policy.go::ValidateBucketPolicy` requires `Principal` on
every statement unconditionally; `policy_engine/types.go` separately forbids combining
`Principal` and `NotPrincipal` in one statement) that `NotPrincipal`-only is not usable for a
SeaweedFS 4.55 BUCKET policy at all — only for an identity's own ATTACHED policy, a different,
advanced-IAM-only feature this project does not use. Naming the write identity directly by
`Principal` is equivalent for this deployment (exactly two identities exist), but is NOT
automatically correct if a third non-admin identity is ever added — it would need adding to the
Deny's `Principal` list by hand. This is recorded here, not just in the senior's report, per the
project's own "an ADR section must document any self-reported boundary" rule.

**Kubernetes secret rotation (F43).** `objlock-init-job.yaml` now reads a NEW
`seaweedfs-admin-credentials` Secret; `seaweedfs-s3-config` must contain both identities.
Regenerating real, cluster-bound credentials is not something an agent does (F43) —
`scripts/k8s/seal-seaweedfs-identities.sh` is a new script a human runs against the live
cluster (generates both identities with `openssl rand`, seals each with `kubeseal`, writes only
ciphertext into `deploy/k8s/overlays/local/sealed-secrets.yaml`). Until it is run, the committed
local-overlay SealedSecrets for `seaweedfs-credentials`/`seaweedfs-s3-config` are the PRE-split
shape and `backup-objlock-init` cannot start (`seaweedfs-admin-credentials` does not exist) —
intentional: a k8s secret rotation needs a human in the loop.

**Verification evidence (live, 2026-12-16, throwaway containers, pinned digest).**
`verify-expired-lock-deletable` and `verify-bucket-config-denied` (both new) proven against real
servers with the real two-identity shape: the write identity's `DeleteObject` refused while a
lock is in force and allowed once it expires; the same write identity refused all five
bucket-config actions; the admin identity unaffected and able to heal (re-apply) the Deny
policy. 10 new unit tests (`VerifyExpiredLockDeletableTest`, `VerifyBucketConfigDeniedTest`), 40
total in `test_s3_objlock.py`, all pass, no network. See `docs/BACKUP_RESTORE.md` "16a-s3-auth
fix round 1" for the full transcript.

### Fix round 2 (2026-12-17, two consequences of the fix round 1 identity split going live)

**Self-reported boundary, confirmed by what actually broke.** Fix round 1 added the design
(write identity cannot `CreateBucket`); this round is what happened the first time that design
ran against a REAL cluster, after a human ran `seal-seaweedfs-identities.sh` and the SeaweedFS
pod restarted to pick up the new mounted identities. `deploy/k8s/base/services/seaweedfs.yaml`'s
pod has only `emptyDir` storage (documented there already, for a different reason — losing
backup history, never live app data) — a restart wipes every bucket, including
`secrag-backups`, CNPG's own Barman Cloud target. The next WAL archive attempt used the WRITE
identity against a bucket that no longer existed and got the same `403 AccessDenied` on
`CreateBucket` this ADR's fix round 1 section predicts — reproduced live, `kubectl logs
secrag-pg-1 -c postgres` showing `barman-cloud-wal-archive` retrying that exact error for 30+
minutes while a real primary switchover sat stuck waiting for the old primary to finish
archiving its last WAL segment.

**Second, independent bug in the same area: the gate's own regression test used the wrong
identity too.** `step_k8s-backup-objlock` (fix round 1's own "real in-cluster parity evidence"
step) called `init-bucket` with the WRITE identity (`seaweedfs-credentials`) on its disposable
test bucket — the exact same mistake, just never exercised against a cluster with auth fully
enforced and the bucket actually missing until this round.

**Fix.** `step_k8s-backup-objlock` now fetches `seaweedfs-admin-credentials` and uses it only
for `init-bucket`; `drill`/`verify-credential-scope`/`verify-auth-enforced` keep using the write
identity (unchanged — they deliberately test ITS restrictions). A new
`k8s_ensure_backup_bucket()`, called at the top of `step_k8s-chaos`, runs the admin identity
against `secrag-backups` with the exact bucket/retention/write-identity-name arguments
`objlock-init-job.yaml` already hard-codes — same host-side port-forward workaround
`step_k8s-backup-objlock` already uses, for the same still-unresolved reason
(`backup-objlock-init` cannot run as a real in-cluster Job until the `jobs` image stops being
`:placeholder`, 16a-k8s-prep/16-D). `init-bucket` is idempotent, so once that Job can run for
real this call becomes a no-op rather than a conflicting second writer.

**Residual risk, unchanged by this fix:** on THIS shared, persistent cluster, `secrag-backups`
is re-created only when `gate.sh --k8s`'s `k8s-chaos` step runs (or an operator runs the same
command by hand) — a SeaweedFS pod restart between those runs still leaves CNPG's Barman Cloud
client stuck in the same retry loop until the next one. The structural fix (a real
`backup-objlock-init` Job that runs automatically on every SeaweedFS/cluster bring-up) is the
same `jobs`-image boundary already tracked for 16a-k8s-prep/16-D, not a new gap.

**Verified live, 2026-12-17:** manually running the admin-identity `init-bucket` against the
real, already-broken cluster healed CNPG from `1/2 ready` (`secrag-pg-1` stuck mid-switchover)
to `Cluster in healthy state` `2/2` within ~50s, with no other change. `gate.sh --k8s` then
PASSed both `k8s-chaos` (105s, includes the CNPG failover drill) and `k8s-backup-objlock` (4s).

### Fix round 3 — `k8s-tooling-fix` block (2026-12-17): F112 chaos-drill ordering, F105
serverlb staleness, and the backup-bucket residual (b) left open by fix round 2

Three small, independent tooling fixes, each reproduced live first (status/failures.md F112,
F105) or named as a residual by the fix round 2 report.

**F112 — the CNPG failover drill must never delete a primary before CNPG is confirmed
healthy.** Reproduced live during a `wt_merge` `--k8s` run (`status/failures.md` F112):
`k8s-chaos` started while CNPG was still rebuilding from a PREVIOUS `--k8s` run's own failover
(`secrag-pg-1` had restarted 12 minutes earlier) — `deploy-local.sh`'s own `CNPG_HEALTHY` check
timed out (fail-closed, but tolerated by `step_k8s-chaos`'s own exit-code handling, by design,
since that exit code also covers the expected X1 placeholder-image timeouts), and the drill then
deleted a primary that was never actually stable, producing the TRUE but MISLEADING "no new
primary was promoted within 240s" — the real problem (an already-unhealthy cluster) never
appeared in that message. **Fix:** a new `k8s_wait_cnpg_healthy_before_drill()` in
`scripts/gate.sh`, called as the first thing `k8s_chaos_cnpg_failover()` does, polls CNPG's
`Cluster` for BOTH `status.phase == "Cluster in healthy state"` AND `status.readyInstances ==
status.instances` (> 0), bounded at 300s (same order of magnitude as the drill's own 240s
promotion wait) — on timeout it refuses with a specific message naming the still-unhealthy
state instead of proceeding into the drill at all. A test-only `--k8s-wait-cnpg-healthy`
re-entrant entry point (same shape as the pre-existing `--check-replicas-preflight`/
`--render-overlay-or-fail`) lets `backend/tests/test_gate_script.py` exercise the function
directly against a stubbed `kubectl` on PATH, with the 300s/5s bounds shrunk via
`K8S_CHAOS_HEALTHY_WAIT_TIMEOUT`/`_POLL` env vars (test-only; a real run always uses the
defaults).

**F105 — `k3d-secrag-serverlb` keeps a stale upstream after a Docker Desktop restart.**
Reproduced live (`status/failures.md` F105): after Docker Desktop restarted, the k3d server
node came back with a new IP, but `k3d-secrag-serverlb` (the nginx load balancer every
`kubectl` call actually talks to, not the server node directly) kept proxying to the OLD one —
every API call failed with "connection reset by peer" until `docker restart
k3d-secrag-serverlb` was run by hand. **Fix:** `scripts/k8s/cluster-start.sh`'s node-readiness
wait now catches exactly that failure signature (`connection reset by peer` / `connection
refused`, never any other kubectl error) on the first `kubectl wait --for=condition=Ready nodes`
call, restarts `k3d-<cluster>-serverlb` **once**, and retries the same wait **once** — bounded,
never a loop. Any other kubectl error, or a reset that persists after the restart, still fails
the script (no silent masking). Kept local to `cluster-start.sh` (not moved into the shared
`cluster-start-common.sh`) since this is the smallest change that fixes the named row; a second
occurrence in `cluster-up.sh`'s own "already exists" start branch would be the point to dedup it,
not pre-emptively. Verified against a logging `k3d`/`docker`/`kubectl` stub on PATH
(`backend/tests/test_k8s_cluster_start.py`) — no real cluster, no Docker required.

**16a-s3-auth residual (b) — the real bucket only got re-created by a `gate.sh --k8s` run.**
Fix round 2 (above) left this explicit residual: `secrag-backups` only came back after a
SeaweedFS restart when `k8s-chaos` happened to run (or an operator ran the same command by
hand) — a real bring-up on its own left CNPG's Barman Cloud client stuck. **Fix:**
`k8s_ensure_backup_bucket()` moved from `scripts/gate.sh` into `scripts/k8s/deploy-local.sh`
itself (as `stage_backup_bucket`, a new ordering stage between `APPLY_FOUNDATION` and
`APPLY_CNPG` — `backend/tests/test_k8s_deploy_order.py` now asserts
`ENSURE_BACKUP_BUCKET` sits exactly there), so **every** real bring-up re-creates the bucket
idempotently, not only a gate run — this closes the duplication DA-16a-s3-auth-r2-1 flagged
(the logic now lives in exactly one place) and the residual itself: `step_k8s-chaos` no longer
calls it separately, it simply relies on the `deploy-local.sh` call it already makes. A new
`EXIT_BACKUP_BUCKET_FAILED=8` exit code gives `step_k8s-chaos`'s own exit-code handling a
specific, named FAIL instead of folding it into the generic "before APPLY_FOUNDATION" case.
Credentials stay env-scoped to the `init-bucket` subshell only (never argv/logs), same as the
fix round 2 version. **Residual risk, still not fully closed:** this now covers every
`deploy-local.sh` run, but a SeaweedFS pod restart that happens BETWEEN `deploy-local.sh` runs
(with no new bring-up in between) still leaves the gap open until the next one — the structural
fix (a real in-cluster `backup-objlock-init` Job that reconciles continuously) still waits on
the same `jobs`-image boundary as 16a-k8s-prep/16-D, unchanged by this block.

**Verified live, 2026-12-17** (`gate.sh --k8s` on the real, orchestrator-owned cluster, SHA
`63bb83a`, PASS in 76s, `k8s-pass` marker recorded): the F112 wait and the bucket-ensure move
were both exercised live and behaved exactly as designed — `k8s-chaos`'s own log shows
`stage_backup_bucket` running inside `deploy-local.sh` between `apply: FOUNDATION` and
`apply: CNPG`, finding `secrag-backups` already present and idempotently re-applying its Object
Lock policy; and `k8s_chaos_cnpg_failover()` logging `CNPG cluster healthy before the drill
(phase='Cluster in healthy state', readyInstances=2/2, waited 0s)` right before deleting the
primary. F105 was **not** reproduced live this session (the serverlb was never actually stale)
— it is proven only by the stubbed-tool test (`backend/tests/test_k8s_cluster_start.py`) and
the original incident report. All three fixes also fail on the pre-fix scripts (commit
`cc46bc4`) via the stubbed-tool/re-entrant-flag tests named above (proven without stashing: old
file contents read via `git show cc46bc4:<path>` / `git archive cc46bc4` into a throwaway tree,
new tests run against them).

## backup-net-docker (2026-12-18): DEC-147 A3, Docker-compose half (real isolation, not doc-only)

**Design.** `deploy/backup/compose.backup.yml`'s `backup-store` now sits on its own dedicated
`backup-net` compose network, named explicitly rather than relying on the implicit per-project
default — nobody else is a member of it today, by design: a future containerised consumer
(`16a-docker`, soft-dependency, not landed) would have to opt in on purpose. `internal: true`
was tried first and rejected on live evidence: Compose silently refuses to publish a host port
on an internal network at all (`docker port` showed nothing for the mapping that is in the
file), and a host-reachable port is genuinely needed — `push.sh`/`drill.sh`/`init_bucket.sh`
are plain HOST scripts (cron/Task Scheduler, per `docs/BACKUP_RESTORE.md` "Docker mode"), never
containers, so the published `127.0.0.1` port is their only path to `backup-store`. This mirrors
the k8s `seaweedfs-ingress` NetworkPolicy's own framing above ("even with auth enforced, nothing
should even open a TCP connection except the legitimate callers") as closely as Docker Compose's
primitives allow — Compose has no equivalent of a NetworkPolicy's per-source allow-list; a
dedicated network with explicit, deliberate membership is the nearest equivalent.

**Verification evidence (live, 2026-12-18, throwaway project/credentials/host port, pinned
`curlimages/curl@sha256:83a5…9dbb`, nothing kept — same proof now runs as
`backend/tests/test_compose_dev.py::test_backup_store_network_isolation_live` on every gate):**
a container explicitly joined to `backup-net` opened a TCP connection to `backup-store:8333` by
its Compose DNS name (got a `403` — S3 auth, a separate layer fixed by `16a-s3-auth`, still
refuses it); a container that was NOT a member of that network could not even resolve the name
(`curl: (28) Resolving timed out`). Two new static tests
(`test_backup_store_is_on_its_own_dedicated_non_internal_network`,
`test_backup_store_host_port_is_loopback_only`) assert the YAML shape; proved red on the
pre-fix file (`git show 66b7b41:deploy/backup/compose.backup.yml` into a throwaway tree,
without stashing, F80) — `KeyError: 'networks'`, confirming the old file had no network key at
all.

**Self-reported boundary — Docker Desktop's `host.docker.internal`, widened by DA review
(DA-backup-net-docker-1, live-proven).** On Docker Desktop for Windows/WSL2 — this project's dev
platform — `host.docker.internal` is proxied by vpnkit to the Windows host's network stack,
which DOES reach a `127.0.0.1`-published port from **any container on this host, with or
without `extra_hosts`/`--add-host` — no opt-in required.** Confirmed live with three throwaway
probe containers on the plain default `bridge` network, no `extra_hosts`, no shared network or
name with this compose project at all: every one resolved `host.docker.internal` with zero
configuration and got a `403` reply from `backup-store`'s published port despite the port being
loopback-only. (An earlier version of this section wrongly said the bypass needed a container to
carry `host.docker.internal:host-gateway` in its own `extra_hosts`, and wrongly singled out
`docker-compose.yml`'s `backend` service as *the* one exposed container — on this platform every
container is.) The `backup-net` network built by this block restricts only the Compose DNS name
`backup-store`'s resolution; it does nothing against this route. **Closing it fully is an open
user decision**, not done by this block — the only option that removes the host port entirely
is running push.sh/drill.sh/init_bucket.sh as containers on `backup-net` instead of host scripts
(a small follow-up, not built here). This is believed to be a
Docker-Desktop-only artefact — on a native Linux host, `host-gateway` resolves to the bridge
interface, which a process bound only to loopback never answers on — but that was **not verified
on Linux**; recorded as a belief, not a proven fact. The mitigation is layered, not single-point:
S3 auth (`16a-s3-auth`, DEC-147 A1) and the DEC-146 bucket-policy Deny still gate every actual
read/write/delete regardless of how the TCP connection was opened, so this boundary does not let
an attacker act as a legitimate identity even in the worst case on this platform.

**Not touched.** `docker-compose.yml` (the main app stack) — nothing in it references
`backup-store` or port 8333 today, confirmed by `git grep`; no change was needed there. The
push/drill/init-bucket scripts under `scripts/backup/local/` are unchanged — they still reach
`backup-store` via the same loopback endpoint as before, now documented as the deliberate
reason the host port stays published.

(Superseded by DEC-150/`backup-jobs-in-net` below: the host port described above no longer
exists.)

## backup-jobs-in-net (2026-12-18): DEC-150, close the host-port bypass fully

**Decision.** DA-backup-net-docker-1 found that `backup-net-docker`'s network boundary did
nothing against the `host.docker.internal` route: on Docker Desktop, ANY container on the host
reached `backup-store`'s loopback-only port, no opt-in required. The user decided (DEC-150 =
option 1, 2026-12-18 08:43) to close this fully: run `push.sh`/`drill.sh`/`init_bucket.sh` as
one-shot containers on `backup-net` instead of accepting the residual, adding a host firewall
rule, or trying another loopback alias.

**Design.** `backup-store`'s `ports:` mapping is removed entirely — nothing publishes anything
to the host any more. A new one-shot service, `objlock-job`, joins `backup-net` and runs
`scripts/backup/local/s3_objlock.py` (bind-mounted read-only; pure stdlib, no app code, no
second image to build/maintain) with the same pinned base image/digest as
`backend/Dockerfile.jobs`'s slim `jobs` image (X1 parity — one less image to version-track).
`push.sh`/`drill.sh`/`init_bucket.sh` keep their names, paths and cron/Task Scheduler
invocation unchanged (the brief's "host entry points must keep working" requirement); what
changed inside each is only the ONE line that used to run `python3 s3_objlock.py ...` directly
against the host port — it now `export`s the credential variable(s) and runs `docker compose -f
deploy/backup/compose.backup.yml run --rm -T -e ACCESS_KEY_ID -e SECRET_ACCESS_KEY objlock-job
<cmd> ...` instead (bare `-e NAME`, no `=value`). **DA-backup-jobs-in-net-1 (blocker, fixed
before this shipped):** the first version of this used `-e ACCESS_KEY_ID="$VAR" -e
SECRET_ACCESS_KEY="$VAR"` — DA live-proved that form puts the credential value in THIS
process's own argv, visible to any other user on the host via `ps`, a regression against the
pre-DEC-150 env-prefix form (`ACCESS_KEY_ID="$X" python3 ...`), which never put the value in
argv either. Fixed by exporting the two variables first and passing bare `-e NAME` instead:
`docker compose run` then forwards the value from the CALLING process's own environment into
the container, never from argv — DA confirmed this live with no `ps` exposure. A static test
(`test_backup_scripts_never_put_the_credential_value_on_the_docker_compose_run_argv`) asserts
none of the three scripts ever contains `-e ACCESS_KEY_ID=` / `-e SECRET_ACCESS_KEY=` again.
`push.sh` additionally bind-mounts the age-encrypted dump it just produced
(`-v $dump:/dump.age:ro`) so `objlock-job` can read it without the dump itself ever being baked
into an image or living inside the container's own filesystem.

**Design choice NOT made: containerising `scripts/db/backup.sh`/`backup_drill.sh` too.** The
DEC-150 title phrase "push.sh/drill.sh/init_bucket.sh as one-shot containers" could be read as
moving the WHOLE script into a container, including the DB-facing parts
(`scripts/db/backup.sh`'s `pg_dump`, `scripts/db/backup_drill.sh`'s full throwaway-database
restore drill). Rejected: those parts have nothing to do with `backup-store`'s network
boundary (the thing DEC-150 is about) and `backup_drill.sh` itself hard-refuses any
`DRILL_ADMIN_URL` host that is not `127.0.0.1`/`localhost`/`::1` — a safety check against
accidentally running its throwaway-database-creation logic against a remote server, unrelated
to this block, and not something this block should weaken to make a container's view of
"local" match. `backup.sh`/`backup_drill.sh` keep running as host processes exactly as before;
only the part that actually dials `backup-store` moved into a container. This is also the
smaller, touches-respecting change: it needed no change to `backend/Dockerfile.jobs`,
`scripts/db/backup.sh` or `scripts/db/backup_drill.sh` at all.

**`backup-net` stays NOT `internal: true` — checked live reasoning, not left unexamined.**
`compose.backup.yml`'s own header comment (unchanged by this block) already documents that
`BACKUP_OBJLOCK_ENDPOINT` may point at ANY S3-compatible endpoint, not only the bundled
`backup-store` (a NAS, a second host, a cloud bucket). `objlock-job` must be able to reach such
an external endpoint too, which an `internal: true` network would block (it disables all
outbound egress for every member). A non-internal Compose bridge network already gives every
member normal outbound internet access by default — only `internal: true` removes it — so
`objlock-job` keeps reaching both `backup-store` (Compose DNS name, over `backup-net`) and an
external endpoint (normal egress) with the same single network membership. `internal: true`
is therefore the wrong knob for this requirement, not merely untried.

**Verification evidence (live, 2026-12-18, throwaway projects/credentials, nothing kept):**
- `test_backup_store_has_no_host_port_and_host_docker_internal_cannot_reach_it_live`: with
  `backup-store` up and running, a container that EXPLICITLY opts in (`--add-host
  host.docker.internal:host-gateway` — the worst case, covering a native-Linux host too, where
  Docker Desktop's automatic vpnkit proxying does not exist) gets a connection refusal from
  `http://host.docker.internal:8333/`, not the `403` the predecessor block's probe got. Proved
  red on the pre-fix file (`git show 1f36a88:deploy/backup/compose.backup.yml` into a
  throwaway tree, without stashing, F80): the old file still had the `ports:` mapping, so the
  probe connected and got `403` instead of failing — this new test FAILED against it as
  expected, confirming it exercises the actual fix.
- `test_objlock_job_push_and_drill_work_end_to_end_via_compose_run`: `init-bucket` → `push` →
  `drill`, each invoked as `docker compose run --rm objlock-job ...` exactly like the scripts
  now do internally, complete the full WORM lifecycle (bucket created with Object Lock, a
  throwaway file uploaded, the drill's lock/retention checks pass) with no host port involved
  at all.
- Three static tests assert the YAML shape (`backup-net` membership of both services, no
  `ports:` key on `backup-store`, `objlock-job`'s pinned image/entrypoint/mount, and that its
  image digest literally matches `backend/Dockerfile.jobs`'s pin). All proved red the same way
  (old file: `KeyError`/missing-key assertions failed as expected; 5 of 6 selected tests red on
  the old file, the 6th — the pre-existing DNS-name isolation test, unchanged in substance —
  stayed green on both, as expected since nothing about it changed).

**X12 parity note vs. the Kubernetes NetworkPolicy (`16a-s3-auth`).** The Kubernetes
`seaweedfs-ingress` NetworkPolicy already achieves the equivalent end state by a different
mechanism: it allow-lists the legitimate callers (CNPG, the init Job, the drill CronJob) at the
kernel/CNI level, so nothing else in the namespace can even open a TCP connection to the S3
port — there was never an "ingress from outside the cluster" host-port-style route to begin
with on that side, so Kubernetes never had this specific bypass. Docker's own primitive (a
named bridge network with deliberate membership) could not fully replicate a NetworkPolicy's
allow-list semantics while a host port existed (DA-backup-net-docker-1's finding); removing the
host port entirely, rather than trying to emulate an allow-list on top of Compose, is what
brings the Docker target to the same practical end state as the Kubernetes one: nothing outside
the intended callers can reach the S3 port, on either target, through any route tested so far.

**Not touched.** `backend/Dockerfile.jobs`, `scripts/db/backup.sh`, `scripts/db/backup_drill.sh`
— see "Design choice NOT made" above. `deploy/k8s/base/backup/*.yaml` and the Kubernetes
`seaweedfs-ingress` NetworkPolicy — unrelated to this Docker-only block, already closed by
`16a-s3-auth`. The gate's own `step_backup-drill`/`backup_drill_objlock` (a standalone `weed`
binary on the host, never through `compose.backup.yml`) — untouched and unaffected, since it
never used `backup-store`'s host port to begin with.

## Docker single-server production mode (2026-12-24)

**Decision.** `compose.prod.yml` is a brand-new, **standalone** compose file at the repo root
(never `-f docker-compose.yml -f compose.prod.yml`): the dev file's own assumptions (native
Ollama via `host.docker.internal`, loopback-only published ports, no TLS, one backend/frontend
pair) do not hold for a self-hosted production box, so overlaying it risked leaking a dev-only
bind mount or port into production; re-declaring the service topology was the smaller, safer
change. It reuses, not re-derives, the non-root image convention already adopted for the
backend and frontend images (`backend` uid 10001, `frontend` the image's own `node` user, both
read-only root FS + a `/tmp` tmpfs).

**Blue/green design.** One compose project, `backend-<color>`/`frontend-<color>` service pairs
gated by compose profiles `blue`/`green` (a YAML merge-key template, `x-backend`/`x-frontend`,
keeps both colors' service bodies identical except `profiles:`/`container_name:` — `x`-prefixed
top-level keys are ignored by the Compose Specification, so the template itself is never
started). `db`/`migrate` are shared by both colors — one database, only the app code differs
between colors, matching the project's own expand-only migration guard. Caddy is the only
service with a published port and only ever reverse-proxies to the LIVE color's
`frontend-<color>` (the frontend's own BFF routes already proxy to `backend-<color>`
server-side, same pattern as `docker-compose.yml`) — nothing else needs a published/exposed
path. `scripts/docker/blue_green_switch.sh <blue|green>` is the one script that drives a
switch: start the idle color, poll Docker's own `healthcheck` status (never an app-specific
check — this is what makes the script reusable against both the real compose file and a tiny
test fixture), rewrite Caddy's upstream snippet and `caddy reload` (a **graceful** reload, never
a restart — an already-accepted connection to the old color is never interrupted by the
reload itself), update the on-disk active-color state file, then stop the old color only after
a drain window. Exit codes are the script's stable interface for whatever release/upgrade
tooling ends up driving it: 0 = switched (or already live, no-op), 1 = the target never became
healthy within the timeout (rolled back: the half-started target is stopped, Caddy's upstream
is left untouched, the previous color keeps serving throughout), 2 = usage error.

**TLS.** Caddy's own internal CA (`tls internal`), the same "local CA for dev" shape already
used for the Kubernetes target's TLS — no company CA/ACME wiring in this stack, and the same
directive is the documented extension point for a real certificate later. The Caddyfile's site
address is `{$SECRAG_DOMAIN:localhost}:8443`, a NAMED host, not a bare `:8443` catch-all: Caddy
can only pre-issue a certificate for a domain it knows ahead of time, and a client that sends no
SNI at all (e.g. connecting straight to a bare IP) has nothing to present — found live, the
first attempt at a bare-port site address produced a `tlsv1 alert internal error` on every
connection with no cert ever issued. `SECRAG_DOMAIN` defaults to `localhost` for a single local
operator; a real install sets it to the server's own hostname. Caddy listens on container port
8443 (unprivileged) and only the HOST side of the port mapping is privileged
(`${PROD_HTTPS_PORT:-443}:8443`), so this container never needs root/`NET_BIND_SERVICE` for
that reason — it still runs as the official image's own default root user for other reasons,
see "Known boundary" below.

**Readiness probes.** Docker `healthcheck:` blocks hit the exact same endpoints the Kubernetes
probes already use (cross-target parity): `backend-<color>` polls `GET /health/ready` with
`python -c ...` (already in the image, no new binary), `frontend-<color>` polls
`GET /api/health` with `node -e ...`. Found live: Next's standalone `server.js` binds to
`$HOSTNAME`, and Docker sets that variable to the container's own short id by default — bound
to the container's real network interface, not loopback — so the in-container healthcheck
(which connects via `localhost`) got `ECONNREFUSED` even though Caddy, a *different*
container, reached the exact same service fine over the compose network the whole time. Fixed
with an explicit `HOSTNAME: "0.0.0.0"` in the frontend environment (listen on every interface,
loopback included) rather than rewriting the healthcheck to use the container's own IP, which
the healthcheck command has no portable way to discover from inside the container anyway.

**Tests.** `scripts/docker/tests/test_blue_green.sh` proves the switch script's own mechanics
against a tiny, deterministic fixture (`fixture-compose.yml` + `slow_server.py`, stdlib-only
stand-in services, never the slow-to-build real app images) — a drain scenario (an in-flight
request on `blue`, started before a concurrent switch to `green`, still completes and is
answered by `blue`; a new request right after the switch lands on `green`; `blue` is stopped
only after the drain window) and a rollback scenario (`green`'s healthcheck is broken, the
switch returns 1, every request during and after the attempt still answers `blue`, the
never-promoted `green` container ends up stopped). `scripts/docker/verify_prod_boot.sh` proves
the one thing the fixture cannot: a fresh `compose.prod.yml` boots the REAL images to a page
served over TLS through Caddy, with `backend-blue`/`frontend-blue` confirmed non-root
(`id -u` inside each container: 10001 / 1000) — found both real bugs above. Both scripts use a
throwaway Compose project name, a random high host port and fresh random secrets, and tear
down everything they start on exit.

**Recovery.** `db`, `caddy` and both `backend-<color>`/`frontend-<color>` pairs (via the
`x-backend`/`x-frontend` templates) carry `restart: unless-stopped` — a crash, OOM-kill, or a
host reboot brings the stack back up on its own, matching the recovery a Kubernetes Deployment
gives for free (Compose's own default, `restart: "no"`, does not). `db-roles`/`migrate` stay
`restart: "no"`: they are one-shot jobs that must run to completion exactly once per boot/
upgrade, not be restarted. This never fights `blue_green_switch.sh`: compose profiles still
gate which color's containers exist at all, and the script's own `compose stop` on the drained
color is an *explicit* stop, which Docker's restart manager honors (it does not auto-restart a
container someone/something just told it to stop) — proven by
`scripts/docker/tests/test_blue_green.sh`'s drain scenario, which now also re-checks the
stopped color a few seconds later to rule out a delayed auto-restart, against a fixture whose
own `restart: unless-stopped` mirrors this file's policy on purpose.
`scripts/docker/tests/test_restart_policy.py` is a static check (PyYAML, resolves the merge-key
templates) that every long-running service has a restart policy and every one-shot service
stays `"no"` — it fails loud if a future service is ever added to this file without one.

**Known boundary (self-reported).** Caddy's own container runs as the official image's default
root user. The non-root hardening this stack reuses covers exactly `backend`, `frontend` and
the jobs image; Caddy and the other third-party infra images in this stack (`db`) are used
as-is, matching the existing `docker-compose.yml` precedent for
`prometheus`/`mailpit`/`alertmanager`/`node-exporter` (no `user:` override forced onto an
upstream image this project does not control, either). Not re-derived here; a later ASVS pass
that wants every container non-root, including third-party ones, would need to revisit this.
On top of that still-root boundary, Caddy's Linux capabilities are reduced to the minimum: every
capability is dropped (`cap_drop: [ALL]`) and only `NET_BIND_SERVICE` is added back (Caddy itself
never actually needs it here — it listens on the unprivileged container port 8443; the host-side
`ports:` mapping does the privileged `:443` binding, not the process inside the container — the
capability is kept only in case the Caddyfile is ever pointed at a privileged port directly), plus
`security_opt: ["no-new-privileges:true"]` (the process and its children can never gain more
privileges than they start with, e.g. via a setuid binary). Verified live with
`scripts/docker/verify_prod_boot.sh` on the hardened container: the TLS-served page through Caddy
still comes back unaffected.

**Not touched.** `backend/Dockerfile`, `frontend/Dockerfile`, `Dockerfile.jobs` — the non-root
convention they already carry is reused, not re-derived. `docker-compose.yml` (the dev stack)
and `compose.gate.yml` (the gate stack) — unrelated, standalone files by design (see "Decision"
above). Whatever future release/upgrade tooling ends up calling `blue_green_switch.sh` — out of
scope here; it is the only other caller, by name and exit code only, not built in this change.
