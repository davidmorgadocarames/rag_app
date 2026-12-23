#!/usr/bin/env bash
# Idempotent repair for the k3d cluster's roles ownership gap (DEC-184 option A: no network
# superuser). CNPG's `rag` owner gets `CREATEROLE` declaratively (cluster.yaml's
# `spec.managed.roles`), but PG16 only self-grants ADMIN OPTION to the role that itself ran
# `CREATE ROLE` -- so if a `secrag_*` role ever ends up existing WITHOUT rag's ADMIN (created by
# someone/something else, or lost across a cluster event), `rag` can never repair it afterwards,
# even with CREATEROLE (PG16 raises insufficient_privilege; no SQL-level fix exists). This runs
# on every deploy, right before the `roles` Job (scripts/k8s/deploy-local.sh), and re-asserts
# rag's ADMIN on every secrag_* role that already exists -- skipping roles that do not exist yet
# (a fresh cluster has none).
#
# Connects as the CNPG superuser (`postgres`) via `kubectl exec` into the primary pod's own
# local socket (CNPG's instance manager trusts `postgres` locally, same precedent as
# scripts/gate.sh's CNPG failover drill) -- never over the network, never with a password: no
# new credential is introduced, nothing here ever prints DATABASE_URL or secret data.
#
# Usage: scripts/k8s/roles-admin-repair.sh
# Env (optional): NS (default: secrag), CLUSTER (default: secrag-pg)
set -euo pipefail

NS="${NS:-secrag}"
CLUSTER="${CLUSTER:-secrag-pg}"
OWNER="rag"
ROLES=(secrag_purger secrag_backup secrag_app secrag_retention)

log() { echo "[roles-admin-repair] $*"; }

command -v kubectl >/dev/null || { log "kubectl not found (scripts/k8s/install-tools.sh kubectl)"; exit 1; }

primary="$(kubectl -n "$NS" get cluster "$CLUSTER" -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
if [ -z "$primary" ]; then
  log "no current primary for cluster/$CLUSTER in namespace $NS -- nothing to repair yet"
  exit 0
fi

log "repairing $OWNER's ADMIN membership on existing secrag_* roles via pod/$primary (local socket, no network superuser)"
for role in "${ROLES[@]}"; do
  exists="$(kubectl -n "$NS" exec "$primary" -c postgres -- \
    psql -X -q -tA -U postgres -d rag -c "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '$role'" 2>/dev/null || true)"
  if [ "$exists" != "1" ]; then
    log "  $role: does not exist yet -- skip"
    continue
  fi
  kubectl -n "$NS" exec "$primary" -c postgres -- \
    psql -X -q -v ON_ERROR_STOP=1 -U postgres -d rag -c \
    "GRANT \"$role\" TO \"$OWNER\" WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;" >/dev/null
  log "  $role: $OWNER re-granted ADMIN (idempotent)"
done
log "done"
