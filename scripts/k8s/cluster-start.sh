#!/usr/bin/env bash
# Start the existing local k3d cluster after a Docker Desktop / Windows / WSL restart (the
# "morning after a shutdown" flow, k3d-reboot block, 2026-12-06). Lean and fast on purpose:
# unlike cluster-up.sh it never touches Helm charts or re-applies manifests — it only brings the
# already-created cluster back up and waits for its nodes. If the cluster does not exist yet it
# delegates straight to cluster-up.sh (the full idempotent create-or-start + provision script).
#
# Root cause of the bug this script exists to no longer hit (full detail in cluster-up.sh's own
# header comment): a cluster created with k3d's --servers-memory/--agents-memory flags bind-
# mounts a fake /proc/meminfo file from the k3d CLI's own WSL distro into each node container;
# under Docker Desktop's WSL2 backend that bind is proxied through an ephemeral, VM-boot-scoped
# path, so it breaks on `k3d cluster start` after any Docker Desktop restart
# ("mkdirat proc/meminfo: file exists" / "... not a directory", matching k3d-io/k3d#1087). A
# cluster created by the CURRENT cluster-up.sh has no such bind mount at all (real memory caps
# via `docker update`, correct kubelet Allocatable via `--kubelet-arg=system-reserved`), so
# `k3d cluster start` on it is a plain container start — exactly as reliable as any other
# Docker container surviving a reboot.
#
# k3d-reboot-fix (2026-12-06, DA-k3d-reboot-1): if a migration (cluster-down.sh then
# cluster-up.sh) is ever needed because this script's own hint below fires, do it while the
# cluster is HEALTHY -- take a fresh Sealed Secrets key backup first, never reactively right
# after a failed start without checking the newest on-disk backup's date (cluster-down.sh
# itself now refuses to delete when its backup step fails because the API is unreachable,
# unless overridden).
#
#   scripts/k8s/cluster-start.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER="secrag"

log() { echo "[cluster-start] $*"; }
die() { echo "[cluster-start] ERROR: $*" >&2; exit 1; }

# DA-k3d-reboot-2/-4: shared with cluster-up.sh -- see its own header comment.
# shellcheck source=scripts/k8s/cluster-start-common.sh
source "$SCRIPT_DIR/cluster-start-common.sh"

command -v k3d >/dev/null || die "k3d not found — run scripts/k8s/install-tools.sh first"
command -v kubectl >/dev/null || die "kubectl not found — run scripts/k8s/install-tools.sh first"
docker info >/dev/null 2>&1 || die "Docker is not reachable — start Docker Desktop first"

if ! k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  log "cluster '$CLUSTER' does not exist yet — delegating to cluster-up.sh (full create + provision)"
  exec "$SCRIPT_DIR/cluster-up.sh"
fi

log "starting existing cluster '$CLUSTER'"
start_out="$(k3d_start_cluster_with_hint "$CLUSTER")"
echo "$start_out"

log "waiting for all nodes to be Ready"
kubectl wait --for=condition=Ready nodes --all --timeout=180s

log "cluster ready:"
kubectl get nodes -o wide
