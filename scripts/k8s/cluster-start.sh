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
#   scripts/k8s/cluster-start.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER="secrag"

log() { echo "[cluster-start] $*"; }
die() { echo "[cluster-start] ERROR: $*" >&2; exit 1; }

command -v k3d >/dev/null || die "k3d not found — run scripts/k8s/install-tools.sh first"
command -v kubectl >/dev/null || die "kubectl not found — run scripts/k8s/install-tools.sh first"
docker info >/dev/null 2>&1 || die "Docker is not reachable — start Docker Desktop first"

if ! k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  log "cluster '$CLUSTER' does not exist yet — delegating to cluster-up.sh (full create + provision)"
  exec "$SCRIPT_DIR/cluster-up.sh"
fi

log "starting existing cluster '$CLUSTER'"
if ! start_out="$(k3d cluster start "$CLUSTER" 2>&1)"; then
  echo "$start_out" >&2
  if grep -qi "proc/meminfo\|WriteFileAction" <<<"$start_out"; then
    die "cluster '$CLUSTER' failed to start — this matches the stale Docker-Desktop WSL2 bind-mount-after-reboot bug (see cluster-up.sh's header comment) on a cluster created BEFORE that fix. One-time migration: scripts/k8s/cluster-down.sh (backs up the Sealed Secrets key) then scripts/k8s/cluster-up.sh (restores it, recreates the nodes without the fragile bind mount) — after that, this script survives every future reboot."
  fi
  die "k3d cluster start failed (see output above)"
fi
echo "$start_out"

log "waiting for all nodes to be Ready"
kubectl wait --for=condition=Ready nodes --all --timeout=180s

log "cluster ready:"
kubectl get nodes -o wide
