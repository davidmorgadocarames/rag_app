#!/usr/bin/env bash
# Tear down the local k3d cluster for Phase 16 (T16.0.3). Backs up the Sealed Secrets key first
# (a no-op if the controller is not installed, e.g. on a pre-T16.1.3 checkout) so a later
# cluster-up.sh can restore it. Leaves nothing behind: the cluster, its nodes, its k3d-managed
# registry and every Helm release installed by cluster-up.sh (Envoy Gateway, Sealed Secrets,
# CloudNativePG -- T16.1.3/T16.1.4) are all deleted with the cluster itself (k3d ties the
# registry's lifecycle to the cluster that created it with --registry-create; `k3d registry
# list` after this should be empty).
#
# k3d-reboot-fix (2026-12-06, DA-k3d-reboot-1): if the backup step fails specifically because the
# Kubernetes API is unreachable (sealed-secrets-key.sh's own $RC_API_UNREACHABLE=3 -- e.g. the
# cluster's server node never started, exactly the state a user following this block's own
# migration hint lands in right after a failed `k3d cluster start`), this script now REFUSES to
# run `k3d cluster delete` unless --i-have-a-current-backup is passed. Without that, a key
# rotated since the last successful backup would otherwise be lost with no warning -- the one
# invariant this whole daily workflow protects. Any OTHER backup failure (a real script bug, a
# bad --recipient, etc.) also stops before delete, unconditionally -- the override flag only
# covers the specific "API unreachable, but I already checked the on-disk backup is current"
# case.
#
#   scripts/k8s/cluster-down.sh [--i-have-a-current-backup]
#
# Env (optional, see cluster-up.sh — only meaningful once the Sealed Secrets controller is up):
#   SEALED_SECRETS_AGE_RECIPIENT   public key used to encrypt the backup
#   SEALED_SECRETS_AGE_BACKUP      backup file path (default: ~/.secrag-k8s/sealed-secrets-key.age)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLUSTER="secrag"
# Must match sealed-secrets-key.sh's own RC_API_UNREACHABLE.
RC_API_UNREACHABLE=3

log() { echo "[cluster-down] $*"; }
die() { echo "[cluster-down] ERROR: $*" >&2; exit 1; }

override=0
for arg in "$@"; do
  case "$arg" in
    --i-have-a-current-backup) override=1 ;;
    *) die "unknown argument: $arg (usage: cluster-down.sh [--i-have-a-current-backup])" ;;
  esac
done

if ! k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  log "cluster '$CLUSTER' does not exist — nothing to do"
  exit 0
fi

if [ -n "${SEALED_SECRETS_AGE_RECIPIENT:-}" ]; then
  log "backing up the Sealed Secrets key (if it exists)"
  args=(backup --recipient "$SEALED_SECRETS_AGE_RECIPIENT")
  [ -n "${SEALED_SECRETS_AGE_BACKUP:-}" ] && args+=(--out "$SEALED_SECRETS_AGE_BACKUP")
  backup_rc=0
  "$SCRIPT_DIR/sealed-secrets-key.sh" "${args[@]}" || backup_rc=$?
  if [ "$backup_rc" -eq "$RC_API_UNREACHABLE" ]; then
    backup_file="${SEALED_SECRETS_AGE_BACKUP:-$HOME/.secrag-k8s/sealed-secrets-key.age}"
    if [ "$override" -eq 1 ]; then
      log "Sealed Secrets key backup failed because the API was unreachable, but --i-have-a-current-backup was given — proceeding with the delete anyway"
    else
      log "REFUSING to delete cluster '$CLUSTER': the Sealed Secrets key backup failed because the Kubernetes API was unreachable (NOT because the controller isn't installed)."
      if [ -e "$backup_file" ]; then
        log "newest on-disk backup: $backup_file (modified $(date -r "$backup_file" '+%Y-%m-%d %H:%M:%S %z'))"
      else
        log "no on-disk backup file found at $backup_file either -- there may be NO backup of the current active key"
      fi
      die "re-run with --i-have-a-current-backup only after checking that backup's date is acceptable, or fix API connectivity and retry without the flag"
    fi
  elif [ "$backup_rc" -ne 0 ]; then
    die "the Sealed Secrets key backup step failed (exit $backup_rc) for a reason other than API-unreachable -- stopping before delete"
  fi
else
  log "SEALED_SECRETS_AGE_RECIPIENT not set — skipping the Sealed Secrets key backup (fine before T16.1.3)"
fi

log "deleting cluster '$CLUSTER' (and its k3d-managed registry)"
k3d cluster delete "$CLUSTER"

# k3d cluster delete does not always remove the docker network it created (observed: a network
# left with no containers attached after a reused/recreated cluster) — remove it ourselves so
# "clean teardown" is actually true, but only when it is provably empty (never force-remove a
# network something else might still be using).
network="k3d-$CLUSTER"
if docker network inspect "$network" >/dev/null 2>&1; then
  containers="$(docker network inspect "$network" --format '{{len .Containers}}')"
  if [ "$containers" = "0" ]; then
    log "removing leftover empty docker network '$network'"
    docker network rm "$network" >/dev/null
  else
    log "docker network '$network' still has $containers container(s) attached — leaving it"
  fi
fi

log "teardown complete"
k3d cluster list
k3d registry list
