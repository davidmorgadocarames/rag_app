#!/usr/bin/env bash
# Shared by cluster-up.sh (its "cluster already exists -> start" branch) and cluster-start.sh
# (k3d-reboot-fix, 2026-12-06, DA-k3d-reboot-2 and DA-k3d-reboot-4). Sourced, never executed
# directly -- it defines functions only and relies on the sourcing script's own `log`/`die`
# (same `log(){ echo "[prefix] $*"; }` / `die(){ echo "[prefix] ERROR: $*" >&2; exit 1; }` shape
# in both callers) so messages keep each script's own log prefix.
#
# DA-k3d-reboot-4: this used to be two independent, textually-identical copies of the stale-
# bind-mount-after-a-Docker-Desktop-restart detection/hint (one in cluster-up.sh, one in
# cluster-start.sh) -- cosmetic drift risk, no functional bug, but dedup'd here on request.
#
# DA-k3d-reboot-2: the k3d-<cluster>-tools sidecar container (used only by `k3d image import` /
# load-balancer config push) carries the SAME class of cross-distro bind mount as the server/
# agent nodes did before this block's main fix -- confirmed live via `docker inspect`:
# `.../docker-desktop-bind-mounts/<Distro>/docker.sock -> /var/run/docker.sock`,
# `RestartPolicy=no`. k3d's own `ClusterStart` (k3d-io/k3d `pkg/client/cluster.go`) starts this
# "aux/helper" node alongside the server/agent nodes and ABORTS the whole `k3d cluster start`
# if starting it fails ("Failed to add one or more helper nodes") -- so a stale bind on JUST
# this container could still break `k3d cluster start` after a Docker Desktop restart, even
# though server/agent nodes are now immune. It is stateless (its real data lives in the
# k3d-managed NAMED volume `k3d-<cluster>-images`, never in the container's own layer) and k3d
# recreates it on demand (`EnsureToolsNode`, called by `k3d image import` and similar) whenever
# anything actually needs it -- so remove it, if present and not already running, before
# starting the cluster: a fresh one (created AFTER this Docker Desktop boot, so its bind
# resolves to a current, non-stale proxy entry) is created automatically the next time anything
# needs it.

# k3d_remove_stale_tools_helper <cluster>
k3d_remove_stale_tools_helper() {
  local cluster="$1" tools_container
  tools_container="k3d-${cluster}-tools"
  if docker inspect "$tools_container" >/dev/null 2>&1; then
    if [ "$(docker inspect -f '{{.State.Running}}' "$tools_container")" != "true" ]; then
      log "removing the stopped '$tools_container' helper container (stateless; k3d recreates it on demand) -- avoids the same stale cross-distro bind-mount class of bug (DA-k3d-reboot-2)"
      docker rm -f "$tools_container" >/dev/null
    fi
  fi
}

# k3d_start_cluster_with_hint <cluster>: `k3d cluster start`, but on the specific stale
# fake-meminfo-bind-mount failure signature (a pre-k3d-reboot-fix cluster after a Docker Desktop
# restart) prints an actionable one-time-migration hint instead of a bare docker mount error.
# Also removes the stopped tools helper first (DA-k3d-reboot-2, above). Echoes the started
# cluster's own stdout+stderr on success; calls the caller's `die` (never returns) on failure.
k3d_start_cluster_with_hint() {
  local cluster="$1" out
  k3d_remove_stale_tools_helper "$cluster"
  if ! out="$(k3d cluster start "$cluster" 2>&1)"; then
    echo "$out" >&2
    if grep -qi "proc/meminfo\|WriteFileAction" <<<"$out"; then
      die "cluster '$cluster' failed to start — this matches the stale Docker-Desktop WSL2 bind-mount-after-reboot bug (see cluster-up.sh's header comment) on a cluster created BEFORE that fix. One-time migration: scripts/k8s/cluster-down.sh (backs up the Sealed Secrets key) then scripts/k8s/cluster-up.sh (restores it, recreates the nodes without the fragile bind mount) — after that, scripts/k8s/cluster-start.sh survives every future reboot. Before running cluster-down.sh, make sure it actually completes the backup (if it refuses to delete because the API is unreachable, check the newest on-disk backup's date before overriding — DA-k3d-reboot-1) and do the migration while the cluster is otherwise HEALTHY, not reactively right after a failure like this one."
    fi
    die "k3d cluster start failed (see output above)"
  fi
  echo "$out"
}
