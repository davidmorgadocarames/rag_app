#!/usr/bin/env bash
# Bring up the local k3d cluster for Phase 16 (T16.0.3): 1 server + 2 agents, Traefik disabled
# (Envoy Gateway takes over in T16.1.1), a local image registry, Docker memory limits per node
# (T16.2.2, 2026-11-25, self-reported fix: the original 2g server / 1g-per-agent split (16-A)
# left only 1Gi allocatable per agent node -- too small to schedule even ONE backend pod at this
# block's own MEASURED `requests.memory: 2Gi`, confirmed live: `0/3 nodes are available: 3
# Insufficient memory` with the old caps. Raised to 2g/3g/3g = 8GB total, matching the
# internal planning docs' own already-stated "Resource budget (local)" figure for Phase 16 --
# that figure was never actually realised by 16-A's k3d flags until now),
#
# k3d-reboot (2026-12-06, root-cause fix): the per-node memory CAP is no longer applied via k3d's
# own --servers-memory/--agents-memory flags. Those flags make k3d write a fake /proc/meminfo
# file in the k3d CLI's own WSL distro home dir and bind-mount it (read-only) into the node
# container (see k3d's pkg/util/infofaker.go + pkg/client/node.go: MakeFakeMeminfo, called only
# from NodeCreate, never refreshed on NodeStart). Under Docker Desktop's WSL2 backend, that bind
# is proxied CROSS-DISTRO through an ephemeral path under
# /run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/<Distro>/<hash> inside Docker Desktop's
# own internal VM (confirmed: `/run` there is `tmpfs`, i.e. wiped on every Docker Desktop VM
# boot -- which happens on every Windows/Docker Desktop restart). A node container's bind config
# is frozen at creation time; `k3d cluster start` only calls `docker start` on the EXISTING
# container, so after a restart it tries to re-resolve that now-stale proxy entry and fails with
# exactly the reported two-stage error ("Failed executing preStartAction 'WriteFileAction' ...
# mkdirat proc/meminfo: file exists" then "... not a directory") -- this exact signature is a
# known class of bug, matching k3d-io/k3d#1087. `docker inspect` on every node container showed
# this bind mount is the ONLY cross-distro host bind mount among all of its mounts -- everything
# else (the k3s data dir, kubelet dir, cni dir, var/log, the registry's images volume) is a
# Docker-managed NAMED VOLUME, which lives entirely inside Docker Desktop's own VM storage and is
# immune to this proxy-staleness class of bug (confirmed empirically: a cluster created WITHOUT
# the memory flags survives `k3d cluster stop` + `k3d cluster start` with no bind mount at all).
#
# Fix: never create that bind mount. The REAL memory ceiling is applied below via `docker
# update --memory`/`--memory-swap` (a cgroup-level limit on the already-created container,
# stored in the container's own persisted config -- survives any number of Docker Desktop
# restarts, same OOM-kill protection k3d's own flag gave via HostConfig.Memory). The
# kubelet-reported node Allocatable (which the fake-meminfo file existed ONLY to shrink, so the
# scheduler would not over-commit -- see the 16-A->T16.2.2 history above) is restored to the same
# budget via the standard Kubernetes `--kubelet-arg=system-reserved=memory=<reserve>` mechanism
# instead (computed below from the REAL host memory the containers see, so Capacity reports the
# true host total and Allocatable reports the intended per-node budget -- verified on a throwaway
# k3d cluster: Allocatable came back at exactly 2Gi/3Gi, matching the old fake-meminfo values).
#
# Caution for an existing `secrag` cluster created BEFORE this fix: its node containers still
# carry the old fake-meminfo bind mount baked into their frozen config. This script's own
# "already exists" branch below detects that failure signature on `k3d cluster start` and tells
# the operator to do a ONE-TIME migration (cluster-down.sh then cluster-up.sh, restoring the
# Sealed Secrets key as usual) -- after that one migration, scripts/k8s/cluster-start.sh survives
# every future reboot without recreating the cluster or touching the key again.
#
# k3d-reboot-fix (2026-12-06, DA-k3d-reboot-1): do that one-time migration while the cluster is
# HEALTHY (take a fresh Sealed Secrets key backup first, e.g. `cluster-down.sh` on its own run
# while the cluster is up and reachable) -- never reactively, right after a FAILED `k3d cluster
# start`, without first checking the date of the newest on-disk backup. At that point the API may
# be unreachable, `cluster-down.sh` would then refuse to delete (see sealed-secrets-key.sh /
# cluster-down.sh's own DA-k3d-reboot-1 comments) unless overridden with
# --i-have-a-current-backup -- only pass that override once you have actually looked at the
# printed backup path/date and judged it acceptable.
#
# the `secrag` namespace, the hand-managed Ollama Service/EndpointSlice/NetworkPolicy
# (T16.0.4, reusing the T11.0.12 compose pattern for reaching the host's native Ollama), and
# (T16.1.3/T16.1.4, 16-B living-graph deviation -- see the 16-B block review) three pinned Helm
# controller installs: Envoy Gateway, Sealed Secrets, CloudNativePG. These are cluster-level
# infrastructure (same category as the registry/Traefik-disable above), not application
# manifests -- kept OUT of deploy/k8s/base so `kustomize build` stays deterministic and
# network-free (no Helm chart fetch at build time). deploy/k8s/base's own Gateway/SealedSecret/
# Cluster CRs are applied separately by scripts/k8s/deploy-local.sh (T16.1.4+), after these
# controllers + their CRDs exist.
# Idempotent: re-running against an already-up cluster only re-applies the manifests/charts +
# restores the Sealed Secrets key, it does not recreate the cluster.
#
#   scripts/k8s/cluster-up.sh
#
# Env (both optional):
#   SEALED_SECRETS_AGE_IDENTITY   private key file used to decrypt the backed-up key (restore)
#   SEALED_SECRETS_AGE_BACKUP     backup file path (default: ~/.secrag-k8s/sealed-secrets-key.age)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CLUSTER="secrag"
REGISTRY="secrag-registry:0.0.0.0:5050"
NAMESPACE="secrag"
AGENTS=2
SERVER_MEM_MIB=2048   # 2g, same budget as the old --servers-memory 2g
AGENT_MEM_MIB=3072    # 3g, same budget as the old --agents-memory 3g

log() { echo "[cluster-up] $*"; }
die() { echo "[cluster-up] ERROR: $*" >&2; exit 1; }

# k3d-reboot-fix (2026-12-06, DA-k3d-reboot-4): the stale-bind-mount-after-a-restart hint
# (previously an inline `start_cluster_with_hint` function here, textually duplicated in
# cluster-start.sh) and the DA-k3d-reboot-2 tools-helper cleanup now live in one shared, sourced
# file -- see its own header comment for both findings' full rationale.
# shellcheck source=scripts/k8s/cluster-start-common.sh
source "$SCRIPT_DIR/cluster-start-common.sh"

command -v k3d >/dev/null || die "k3d not found — run scripts/k8s/install-tools.sh first"
command -v kubectl >/dev/null || die "kubectl not found — run scripts/k8s/install-tools.sh first"
docker info >/dev/null 2>&1 || die "Docker is not reachable — start Docker Desktop first"

if k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  log "cluster '$CLUSTER' already exists — starting it (no recreate)"
  k3d_start_cluster_with_hint "$CLUSTER"
else
  log "creating cluster '$CLUSTER' (1 server + $AGENTS agents, Traefik disabled, registry, memory limits)"
  # Size kubelet's --system-reserved from the REAL host memory the containers see (not a
  # hardcoded guess — this adapts to whatever RAM Docker Desktop's VM actually has), so
  # Allocatable == the intended per-node budget (SERVER_MEM_MIB / AGENT_MEM_MIB) while Capacity
  # correctly reports the real host total. See the header comment for why this replaces the old
  # --servers-memory/--agents-memory fake-meminfo-file approach.
  host_mem_kb="$(docker run --rm alpine cat /proc/meminfo | awk '/^MemTotal:/ {print $2}')"
  [ -n "$host_mem_kb" ] || die "could not read the host's MemTotal (needed to size --system-reserved)"
  server_reserved_mib=$(( host_mem_kb / 1024 - SERVER_MEM_MIB ))
  agent_reserved_mib=$(( host_mem_kb / 1024 - AGENT_MEM_MIB ))
  [ "$server_reserved_mib" -gt 0 ] || die "host memory is smaller than the server's ${SERVER_MEM_MIB}Mi budget"
  [ "$agent_reserved_mib" -gt 0 ] || die "host memory is smaller than the agent's ${AGENT_MEM_MIB}Mi budget"
  agent_filter="agent:0"
  for ((i = 1; i < AGENTS; i++)); do agent_filter="${agent_filter},${i}"; done
  k3d cluster create "$CLUSTER" \
    --servers 1 --agents "$AGENTS" \
    --k3s-arg '--disable=traefik@server:0' \
    --k3s-arg "--kubelet-arg=system-reserved=memory=${server_reserved_mib}Mi@server:0" \
    --k3s-arg "--kubelet-arg=system-reserved=memory=${agent_reserved_mib}Mi@${agent_filter}" \
    --registry-create "$REGISTRY" \
    --wait --timeout 180s
  # DA-k3d-reboot-3: --memory-swap == --memory is INTENTIONAL -- it disables swap entirely for
  # these node containers (Docker's own convention for "no swap" is memory-swap == memory, not
  # memory-swap=0). This differs from the old k3d --servers-memory/--agents-memory flags' own
  # implicit memory-swap (roughly 2x memory, i.e. some swap allowed) -- a deliberate behaviour
  # change, not just an Allocatable-matching side effect: Kubernetes' own guidance is that
  # kubelet nodes should run with swap disabled (the scheduler's memory accounting assumes it).
  log "applying real (cgroup) memory caps via docker update — server ${SERVER_MEM_MIB}Mi, each agent ${AGENT_MEM_MIB}Mi (swap disabled: memory-swap == memory)"
  docker update --memory="${SERVER_MEM_MIB}m" --memory-swap="${SERVER_MEM_MIB}m" "k3d-$CLUSTER-server-0" >/dev/null
  for ((i = 0; i < AGENTS; i++)); do
    docker update --memory="${AGENT_MEM_MIB}m" --memory-swap="${AGENT_MEM_MIB}m" "k3d-$CLUSTER-agent-$i" >/dev/null
  done
fi

# DEBT-093 (2026-12-10 19:55, F67/F84 knock-on): build + push the CNPG pgvector image
# (deploy/k8s/images/cnpg-postgres-pgvector) into the local registry here, idempotently.
# Previously this was done BY HAND after every cluster re-create: a fresh/recreated cluster's
# registry starts empty while deploy/k8s/base/cnpg/cluster.yaml already references the image,
# so CNPG's initdb hits ImagePullBackOff until someone notices and pushes it manually (F67, and
# again at F84 after an unrelated cluster recreate). Skipped entirely when the tag is already
# present in the registry (a plain `k3d cluster start` on an existing cluster keeps the
# registry's own data volume, so this is a fast no-op there; only a true recreate needs the
# real build+push again).
pgvector_image_ref="$(sed -n 's#.*imageName: secrag-registry:5050/\(.*\)#\1#p' \
  "$REPO_ROOT/deploy/k8s/base/cnpg/cluster.yaml" | head -n 1)"
[ -n "$pgvector_image_ref" ] \
  || die "could not read the CNPG pgvector imageName from deploy/k8s/base/cnpg/cluster.yaml"
pgvector_repo="${pgvector_image_ref%:*}"
pgvector_tag="${pgvector_image_ref##*:}"
log "checking the local registry for ${pgvector_image_ref}"
if curl -fsS "http://localhost:5050/v2/${pgvector_repo}/tags/list" 2>/dev/null \
    | grep -q "\"${pgvector_tag}\""; then
  log "${pgvector_image_ref} already in the local registry — skipping build+push"
else
  log "building + pushing ${pgvector_image_ref} into the local registry"
  docker build -t "localhost:5050/${pgvector_image_ref}" \
    "$REPO_ROOT/deploy/k8s/images/cnpg-postgres-pgvector"
  docker push "localhost:5050/${pgvector_image_ref}"
fi

log "waiting for all nodes to be Ready"
kubectl wait --for=condition=Ready nodes --all --timeout=180s

command -v helm >/dev/null || die "helm not found — run scripts/k8s/install-tools.sh first"

# Envoy Gateway (P16-D2). OCI chart, pinned by version (the chart artifact's own digest at pin
# time, recorded for auditability: sha256:62fe8cca72a8770bb33900dd5c0990011ab98f2d6f4420c449ce44b1ca4eebe6).
log "installing/upgrading the Envoy Gateway controller (chart 1.10.0)"
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version 1.10.0 \
  -n envoy-gateway-system --create-namespace --wait --timeout 180s >/dev/null
kubectl wait --for=condition=Available deployment/envoy-gateway -n envoy-gateway-system --timeout=180s

# Sealed Secrets (T16.1.3). Chart 2.22.0 / controller app version 0.41.2 (image digest at pin
# time: sha256:e63ec6ec2b12a471bf781081bd370a93ca7b7b3999e5b9243341379aeb801d0b).
log "installing/upgrading the Sealed Secrets controller (chart 2.22.0)"
helm repo add sealed-secrets https://bitnami.github.io/sealed-secrets --force-update >/dev/null
helm repo update sealed-secrets >/dev/null
helm upgrade --install sealed-secrets sealed-secrets/sealed-secrets --version 2.22.0 \
  -n kube-system --wait --timeout 120s >/dev/null

# CloudNativePG operator (T16.1.4). Chart 0.29.2 / operator app version 1.30.1 (image digest at
# pin time: sha256:923c267ec29636db3bee20f993d0ec4973fa22998e1adad37da79e4d32b5bc07).
log "installing/upgrading the CloudNativePG operator (chart 0.29.2)"
helm repo add cnpg https://cloudnative-pg.github.io/charts --force-update >/dev/null
helm repo update cnpg >/dev/null
helm upgrade --install cnpg cnpg/cloudnative-pg --version 0.29.2 \
  -n cnpg-system --create-namespace --wait --timeout 180s >/dev/null

log "applying the $NAMESPACE namespace"
kubectl apply -f "$REPO_ROOT/deploy/k8s/base/namespace.yaml"

log "applying the ollama-host Service (static part)"
kubectl apply -k "$REPO_ROOT/deploy/k8s/base/ollama"

# Resolve the host's Ollama IP exactly as the k3d server node container itself resolves it —
# that container's /etc/resolv.conf is the upstream CoreDNS forwards to, so this is the same
# answer a pod gets when it looks up `host.docker.internal` from inside the cluster. The k3s
# node image has no `getent`, only busybox's `nslookup`; take the first plain IPv4
# "Address: a.b.c.d" line under the answer section (skips the "Server:"/":53" line and any
# IPv6 answer).
server_container="k3d-$CLUSTER-server-0"
host_ip="$(docker exec "$server_container" nslookup host.docker.internal 2>/dev/null \
  | awk '/^Address: [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $2; exit}')"
[ -n "$host_ip" ] || die "could not resolve host.docker.internal from inside $server_container"
log "resolved host.docker.internal -> $host_ip (from inside $server_container)"

log "rendering + applying the ollama-host EndpointSlice and the backend-egress NetworkPolicy"
# shellcheck disable=SC2016  # envsubst's own var-list argument, not shell expansion
OLLAMA_HOST_IP="$host_ip" envsubst '${OLLAMA_HOST_IP}' \
  < "$REPO_ROOT/deploy/k8s/base/ollama/endpointslice.yaml.tmpl" | kubectl apply -f -
# shellcheck disable=SC2016  # envsubst's own var-list argument, not shell expansion
OLLAMA_HOST_IP="$host_ip" envsubst '${OLLAMA_HOST_IP}' \
  < "$REPO_ROOT/deploy/k8s/base/ollama/networkpolicy.yaml.tmpl" | kubectl apply -f -

if [ -n "${SEALED_SECRETS_AGE_IDENTITY:-}" ]; then
  log "restoring the Sealed Secrets key (if a backup exists)"
  args=(restore --identity "$SEALED_SECRETS_AGE_IDENTITY")
  [ -n "${SEALED_SECRETS_AGE_BACKUP:-}" ] && args+=(--in "$SEALED_SECRETS_AGE_BACKUP")
  "$SCRIPT_DIR/sealed-secrets-key.sh" "${args[@]}"
else
  log "SEALED_SECRETS_AGE_IDENTITY not set — skipping the Sealed Secrets key restore (fine before T16.1.3)"
fi

log "cluster ready:"
kubectl get nodes -o wide
