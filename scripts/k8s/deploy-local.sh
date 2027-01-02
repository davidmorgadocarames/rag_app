#!/usr/bin/env bash
# The apply-ordering script the manifests' own comments already promised (T16.1.1/T16.1.6,
# DA-16-B-1 fix): deploy/k8s/base/jobs/migrate-job.yaml, roles-job.yaml,
# deploy/k8s/base/backend/deployment.yaml and scripts/k8s/cluster-up.sh all say this script
# enforces "CNPG healthy -> roles Job -> migrate Job -> apps" -- before this file existed, that
# was a false claim (DA-16-B.md's blocker). This script IS that enforcement, nothing else: it
# does NOT build or push any image (the backend/frontend/jobs image tags are still the X1
# PLACEHOLDER convention until a later block/CI writes the real build+push step) and it does NOT
# install the Envoy Gateway/Sealed Secrets/CloudNativePG controllers (cluster-up.sh's job, via
# pinned Helm charts, before this script ever runs).
#
# Order enforced (real mode, cluster required):
#   1. apply the `secrag` Namespace
#   2. wait for the 3 controllers' CRDs to be Established + the controllers' Deployments to be
#      Available (pre-installed by cluster-up.sh -- this is a readiness check, not an install)
#   3. apply every other non-order-critical resource (SealedSecrets, ConfigMaps, RBAC, Services,
#      CronJobs, the Gateway/HTTPRoute stack) -- none of these has a correctness dependency on
#      the stages below, so they are applied together right after the controllers are confirmed
#      ready
#   3b. ensure the real `secrag-backups` bucket exists (admin identity, idempotent) -- see
#      k8s_ensure_backup_bucket() below (k8s-tooling-fix, 2026-12-17: moved here from
#      scripts/gate.sh so every bring-up re-creates it, not only a `gate.sh --k8s` run; must run
#      before step 4 applies the CNPG Cluster, which starts archiving WAL into it immediately)
#   4. apply the CNPG `Cluster` + `ScheduledBackup`; wait for the Cluster to be Ready, THEN wait
#      for CNPG to report its declaratively-managed `rag` role as reconciled (DEBT-078: closes
#      the race where the roles Job below could otherwise run before `rag` actually has
#      CREATEROLE, which PG16 cannot repair afterwards -- see check_cnpg_roles_reconciled())
#   5. apply the `roles` Job; wait for it to Complete (fail-closed: exits non-zero, never
#      reaches the stages below, if it does not complete in time)
#   6. apply the `migrate` Job; wait for it to Complete (fail-closed, same as above -- this is
#      the exact gap DA-16-B-1 found: nothing used to stop the backend from rolling out before
#      this finished)
#   7. apply the backend/frontend Deployments; `kubectl rollout status` both
#
# X1 placeholder-image note: today the backend/frontend/jobs images are all still
# `:placeholder` (ErrImagePull/ImagePullBackOff), so step 6 above will legitimately time out and
# fail-closed on a real cluster run until a later block builds+pushes real images -- that is the
# CORRECT behaviour this script exists to provide (it must refuse to roll out the backend before
# migrate completes, not "usually" refuse). scripts/k8s/smoke-16-1-cluster.sh calls this script
# with a short MIGRATE_TIMEOUT and treats exit code 6 (EXIT_MIGRATE_JOB_FAILED) as the expected,
# documented X1 outcome today, not a smoke failure.
#
# Idempotent: safe to re-run against an already-deployed cluster (every `kubectl apply` and
# `kubectl wait`/`kubectl rollout status` call is itself idempotent, and so is
# k8s_ensure_backup_bucket()'s own `s3_objlock.py init-bucket`).
#
# Usage:
#   scripts/k8s/deploy-local.sh                 # real run against the current kube context
#   scripts/k8s/deploy-local.sh --dry-run [--trace FILE]
#       Proves the apply/wait ORDER without touching a cluster or running kustomize at all (no
#       cluster, no kustomize binary needed) -- every stage function below still runs, in the
#       same order a real run would use, it just skips the actual kubectl call. --trace FILE
#       appends one keyword per stage to FILE, in order, for a test to assert on
#       (backend/tests/test_k8s_deploy_order.py). Always exits 0.
#
# Env (all optional, defaults shown):
#   CONTROLLER_TIMEOUT=60s   CNPG_TIMEOUT=180s   CNPG_ROLES_TIMEOUT=60s   ROLES_TIMEOUT=120s
#   MIGRATE_TIMEOUT=120s     ROLLOUT_TIMEOUT=180s   CNPG_HEAL_MIN_RESTARTS=5
#   CNPG_HEAL_DETECT_ATTEMPTS=3   CNPG_HEAL_DETECT_POLL=2
set -euo pipefail
shopt -s nullglob

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OVERLAY_DIR="$REPO_ROOT/deploy/k8s/overlays/local"
NS="secrag"

CONTROLLER_TIMEOUT="${CONTROLLER_TIMEOUT:-60s}"
CNPG_TIMEOUT="${CNPG_TIMEOUT:-180s}"
CNPG_ROLES_TIMEOUT="${CNPG_ROLES_TIMEOUT:-60s}"
ROLES_TIMEOUT="${ROLES_TIMEOUT:-120s}"
MIGRATE_TIMEOUT="${MIGRATE_TIMEOUT:-120s}"
ROLLOUT_TIMEOUT="${ROLLOUT_TIMEOUT:-180s}"
CNPG_HEAL_MIN_RESTARTS="${CNPG_HEAL_MIN_RESTARTS:-5}"

EXIT_USAGE=1
EXIT_NO_CLUSTER=2
EXIT_CONTROLLERS_NOT_READY=3
EXIT_CNPG_NOT_HEALTHY=4
EXIT_ROLES_JOB_FAILED=5
EXIT_MIGRATE_JOB_FAILED=6
EXIT_ROLLOUT_FAILED=7
EXIT_BACKUP_BUCKET_FAILED=8

DRY_RUN=0
TRACE_FILE=""
render_dir=""

log() { echo "[deploy-local] $*"; }
die() { echo "[deploy-local] ERROR: $*" >&2; exit "$EXIT_USAGE"; }

usage() {
  cat <<'EOF' >&2
usage: scripts/k8s/deploy-local.sh [--dry-run] [--trace FILE]
       scripts/k8s/deploy-local.sh --check-cnpg-healthy
EOF
}

trace() {  # $1 = keyword, appended in order if --trace FILE was given
  # NOTE: must always return 0 -- under `set -e`, a bare `[ -n "$TRACE_FILE" ] && …` as the last
  # statement returns the test's own (non-zero) status when TRACE_FILE is unset, which aborted
  # the whole script the instant any stage called trace() without --trace (caught by the real
  # cluster run below, not by the --dry-run --trace test, which always set TRACE_FILE).
  if [ -n "$TRACE_FILE" ]; then
    printf '%s\n' "$1" >>"$TRACE_FILE"
  fi
  return 0
}

fail_closed() {  # $1 = exit code, $2.. = message
  local code="$1"
  shift
  log "FAIL-CLOSED: $*"
  exit "$code"
}

# do_apply KEYWORD [FILE...] -- applies FILEs (if any) unless --dry-run.
do_apply() {
  local kw="$1"
  shift
  log "apply: $kw"
  trace "APPLY_$kw"
  [ "$DRY_RUN" -eq 1 ] && return 0
  if [ "$#" -eq 0 ]; then
    log "nothing to apply for $kw (0 matching documents in this render)"
    return 0
  fi
  local args=()
  local f
  for f in "$@"; do
    args+=(-f "$f")
  done
  kubectl apply "${args[@]}" >/dev/null
}

# do_check KEYWORD EXIT_CODE KUBECTL_SUBCOMMAND... -- runs `kubectl $@`; fail-closed on error.
do_check() {
  local kw="$1" code="$2"
  shift 2
  log "check: $kw"
  trace "CHECK_$kw"
  [ "$DRY_RUN" -eq 1 ] && return 0
  kubectl "$@" >/dev/null || fail_closed "$code" "$kw did not reach the expected state in time"
}

require_cluster() {
  kubectl get namespace >/dev/null 2>&1 \
    || { echo "[deploy-local] no cluster reachable -- run cluster-up.sh first" >&2; exit "$EXIT_NO_CLUSTER"; }
}

# build_index SRC_FILE DEST_DIR -- splits a multi-document kustomize-build render (SRC_FILE)
# into one file per document under DEST_DIR, and writes DEST_DIR/index.txt with one
# "path:kind:name" line per document (no yq in this environment -- awk/grep only, same as the
# rest of this repo's k8s scripts).
build_index() {
  local src="$1" dir="$2"
  awk -v dir="$dir" '
    BEGIN { n = 0; out = sprintf("%s/doc-%04d.yaml", dir, n) }
    /^---[[:space:]]*$/ { n++; out = sprintf("%s/doc-%04d.yaml", dir, n); next }
    { print > out }
  ' "$src"
  local f kind name
  {
    for f in "$dir"/doc-*.yaml; do
      [ -s "$f" ] || continue
      kind=$(awk -F': *' '/^kind:/ {print $2; exit}' "$f")
      name=$(awk -F': *' '/^  name:/ {print $2; exit}' "$f")
      printf '%s:%s:%s\n' "$f" "$kind" "$name"
    done
  } >"$dir/index.txt"
}

stage_namespace() {
  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '$2 == "Namespace" {print $1}' "$render_dir/index.txt")
  fi
  do_apply NAMESPACE "${files[@]}"
}

stage_controllers_ready() {
  log "check: CONTROLLERS_READY"
  trace "CHECK_CONTROLLERS_READY"
  [ "$DRY_RUN" -eq 1 ] && return 0
  local crd
  for crd in sealedsecrets.bitnami.com clusters.postgresql.cnpg.io scheduledbackups.postgresql.cnpg.io \
    gatewayclasses.gateway.networking.k8s.io gateways.gateway.networking.k8s.io httproutes.gateway.networking.k8s.io; do
    kubectl wait --for=condition=Established "crd/$crd" --timeout="$CONTROLLER_TIMEOUT" >/dev/null \
      || fail_closed "$EXIT_CONTROLLERS_NOT_READY" "CRD $crd is not Established -- run cluster-up.sh first"
  done
  kubectl wait --for=condition=Available deployment/envoy-gateway -n envoy-gateway-system --timeout="$CONTROLLER_TIMEOUT" >/dev/null \
    || fail_closed "$EXIT_CONTROLLERS_NOT_READY" "envoy-gateway controller is not Available"
  kubectl wait --for=condition=Available deployment/sealed-secrets -n kube-system --timeout="$CONTROLLER_TIMEOUT" >/dev/null \
    || fail_closed "$EXIT_CONTROLLERS_NOT_READY" "sealed-secrets controller is not Available"
  kubectl wait --for=condition=Available deployment/cnpg-cloudnative-pg -n cnpg-system --timeout="$CONTROLLER_TIMEOUT" >/dev/null \
    || fail_closed "$EXIT_CONTROLLERS_NOT_READY" "cnpg-cloudnative-pg controller is not Available"
}

# Every resource below has no correctness dependency on the CNPG/roles/migrate/apps stages --
# applied together right after the controllers are confirmed ready.
# PodDisruptionBudget added here T16.2.3 (self-reported gap found by this block's own node-drain
# chaos drill: `deploy-local.sh` never applied the backend/frontend PDBs at all because this
# regex predates them, which let a real `kubectl drain` evict the backend pod despite the
# committed manifest declaring a PDB that should have blocked it -- the PDB existed in git but
# was never actually live on a cluster deployed via this script).
stage_foundation() {
  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '
      $2 ~ /^(ServiceAccount|ClusterRole|ClusterRoleBinding|ConfigMap|Service|SealedSecret|CronJob|Gateway|GatewayClass|HTTPRoute|PodDisruptionBudget)$/ { print $1; next }
      $2 == "Deployment" && $3 != "backend" && $3 != "frontend" { print $1 }
    ' "$render_dir/index.txt")
  fi
  do_apply FOUNDATION "${files[@]}"
}

# k8s-tooling-fix (2026-12-17), moved here from scripts/gate.sh's `k8s_ensure_backup_bucket()`
# (16a-s3-auth fix round 2) so every real bring-up -- not only a `gate.sh --k8s` run -- re-
# creates the bucket, avoiding the duplication flagged as DA-16a-s3-auth-r2-1. Ensures the REAL
# backup bucket (`secrag-backups`, CNPG's own Barman Cloud target -- cnpg/cluster.yaml's
# `destinationPath`) exists with Object Lock enabled, using the ADMIN identity, before CNPG's
# Cluster (stage_cnpg, right after this) ever tries to archive a WAL into it.
# `deploy/k8s/base/services/seaweedfs.yaml`'s SeaweedFS pod has only `emptyDir` storage (by
# design, see that manifest's own comment -- losing backup history, never live app data): a pod
# restart wipes every bucket, and CNPG's Barman Cloud client only has the WRITE identity
# (`seaweedfs-credentials`), which SeaweedFS refuses CreateBucket to (DEC-146: only the ADMIN
# identity can -- confirmed live, 403 AccessDenied) -- without this, Barman's WAL archiving gets
# stuck in a permanent retry loop, which left a real primary switchover stuck >30min waiting for
# the old primary to finish archiving its last WAL segment (reproduced live, 2026-12-17). Same
# host-side port-forward + `s3_objlock.py` workaround `step_k8s-backup-objlock` (scripts/gate.sh)
# already uses, for the same reason: `objlock-init-job.yaml` (the REAL in-cluster Job that
# should do this once, at install time) cannot run yet -- its `jobs` image is still
# `:placeholder`/`ImagePullBackOff` (16a-k8s-prep/16-D boundary, unchanged by this fix). Runs the
# EXACT same arguments (`--bucket=secrag-backups --retention-days=7
# --write-identity-name=backup-writer`) that Job's manifest hard-codes, against the SAME
# `seaweedfs-admin-credentials` Secret -- once a real `jobs` image lands and that Job starts
# completing on its own, this becomes a no-op (init-bucket is idempotent), not a conflicting
# second writer. Never touches the write identity's own policy/credentials. The Secret and the
# `seaweedfs` Service/Deployment were both just applied moments earlier in THIS SAME run
# (stage_foundation, above) -- unlike the old gate.sh call site (which ran long after a previous
# deploy had already finished), the SealedSecrets controller may not have decrypted the Secret
# yet, so this polls for it instead of checking once.
k8s_ensure_backup_bucket() {
  local waited=0
  while ! kubectl -n "$NS" get secret seaweedfs-admin-credentials >/dev/null 2>&1; do
    waited=$((waited + 2))
    [ "$waited" -ge 20 ] \
      && { log "FAIL: seaweedfs-admin-credentials Secret not found after ${waited}s -- run scripts/k8s/seal-seaweedfs-identities.sh"; return 1; }
    sleep 2
  done
  kubectl -n "$NS" wait --for=condition=Available deployment/seaweedfs --timeout=60s \
    || { log "FAIL: seaweedfs Deployment never became Available"; return 1; }
  local admin_key admin_secret
  admin_key="$(kubectl -n "$NS" get secret seaweedfs-admin-credentials -o jsonpath='{.data.ACCESS_KEY_ID}' | base64 -d)"
  admin_secret="$(kubectl -n "$NS" get secret seaweedfs-admin-credentials -o jsonpath='{.data.SECRET_ACCESS_KEY}' | base64 -d)"
  [ -n "$admin_key" ] && [ -n "$admin_secret" ] \
    || { log "FAIL: seaweedfs-admin-credentials Secret has no ACCESS_KEY_ID/SECRET_ACCESS_KEY"; return 1; }
  (
    local port=18338 pf_pid rc=0 elapsed=0
    kubectl -n "$NS" port-forward svc/seaweedfs "$port:8333" >/dev/null 2>&1 &
    pf_pid=$!
    # shellcheck disable=SC2329 # invoked indirectly via `trap cleanup EXIT` below
    cleanup() { kill "$pf_pid" >/dev/null 2>&1 || true; wait "$pf_pid" 2>/dev/null || true; }
    trap cleanup EXIT
    while [ "$elapsed" -lt 15 ] && ! kill -0 "$pf_pid" 2>/dev/null; do sleep 1; elapsed=$((elapsed + 1)); done
    sleep 2   # port-forward needs a moment after the process starts before it accepts connections
    ACCESS_KEY_ID="$admin_key" SECRET_ACCESS_KEY="$admin_secret" \
      python3 "$REPO_ROOT/scripts/backup/local/s3_objlock.py" init-bucket \
      --endpoint "http://127.0.0.1:$port" --bucket secrag-backups --retention-days 7 \
      --write-identity-name backup-writer \
      2>&1 | sed 's/^/[deploy-local]   /'
    rc="${PIPESTATUS[0]}"
    [ "$rc" = 0 ] || { echo "[deploy-local] FAIL: init-bucket (admin identity) on secrag-backups (rc $rc)"; exit 1; }
    echo "[deploy-local]   secrag-backups bucket ready (admin identity, idempotent) -- Barman Cloud can archive WAL"
  )
}

stage_backup_bucket() {
  log "ensure: BACKUP_BUCKET"
  trace "ENSURE_BACKUP_BUCKET"
  [ "$DRY_RUN" -eq 1 ] && return 0
  k8s_ensure_backup_bucket \
    || fail_closed "$EXIT_BACKUP_BUCKET_FAILED" "BACKUP_BUCKET could not ensure the secrag-backups bucket (admin identity) -- CNPG's Barman Cloud WAL archiving would get stuck"
}

stage_cnpg() {
  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '$2 == "Cluster" || $2 == "ScheduledBackup" {print $1}' "$render_dir/index.txt")
  fi
  do_apply CNPG "${files[@]}"
  check_cnpg_healthy_with_heal
  check_cnpg_roles_reconciled
}

# cnpg_find_unhealable_replica NS CLUSTER [MIN_RESTARTS] -- prints the name of a non-primary
# pod that looks permanently unrecoverable (its postgres container has restarted at least
# MIN_RESTARTS times AND its logs contain pg_rewind's own "could not find common ancestor"
# failure, the exact signature a diverged replica leaves after repeated failover drills) and
# returns 0. The primary -- read from the Cluster's own `status.currentPrimary`, never guessed
# from a pod-name pattern -- is NEVER a candidate, even if it happens to be the pod with the
# most restarts. Prints nothing and returns 1 if no such pod exists, or if any kubectl read
# fails (fail-closed: a read we could not trust never triggers a heal attempt).
#
# A pod can be caught transiently Running between two restarts, right after its postgres
# container started again and before it has failed a second time -- its CURRENT logs are then
# empty/too fresh to show the signature, even though the restart count already crossed
# MIN_RESTARTS. Current logs are checked first (the common case: the signature is already
# there); if not, `--previous` (the just-crashed attempt's own logs) is checked too, since that
# attempt's failure is what actually produced the current restart count. A short, bounded
# retry (CNPG_HEAL_DETECT_ATTEMPTS, default 3, CNPG_HEAL_DETECT_POLL seconds apart) covers the
# remaining gap where neither log is populated yet.
cnpg_find_unhealable_replica() {
  local ns="$1" cluster="$2" min_restarts="${3:-$CNPG_HEAL_MIN_RESTARTS}"
  local attempts="${CNPG_HEAL_DETECT_ATTEMPTS:-3}" poll="${CNPG_HEAL_DETECT_POLL:-2}"
  local primary pods pod restarts logs attempt
  primary="$(kubectl -n "$ns" get cluster "$cluster" -o jsonpath='{.status.currentPrimary}' 2>/dev/null)" || return 1
  [ -n "$primary" ] || return 1
  pods="$(kubectl -n "$ns" get pods -l "cnpg.io/cluster=$cluster" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)" || return 1
  for pod in $pods; do
    [ "$pod" = "$primary" ] && continue
    restarts="$(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="postgres")].restartCount}' 2>/dev/null)" || continue
    [ -n "$restarts" ] && [ "$restarts" -ge "$min_restarts" ] 2>/dev/null || continue
    for attempt in $(seq 1 "$attempts"); do
      logs="$(kubectl -n "$ns" logs "$pod" -c postgres --tail=200 2>/dev/null)" || logs=""
      if printf '%s' "$logs" | grep -q "could not find common ancestor"; then
        printf '%s\n' "$pod"
        return 0
      fi
      logs="$(kubectl -n "$ns" logs "$pod" -c postgres --previous --tail=200 2>/dev/null)" || logs=""
      if printf '%s' "$logs" | grep -q "could not find common ancestor"; then
        printf '%s\n' "$pod"
        return 0
      fi
      [ "$attempt" -lt "$attempts" ] && sleep "$poll"
    done
  done
  return 1
}

# cnpg_heal_replica NS CLUSTER POD -- deletes POD and its PVC (CNPG names the main data PVC
# after the pod, so this forces a full re-clone from the primary instead of the ordinary
# pg_rewind resync CNPG would otherwise retry forever). Re-checks, right here, that POD is not
# the cluster's current primary before deleting anything -- never trusts the caller alone.
cnpg_heal_replica() {
  local ns="$1" cluster="$2" pod="$3" primary
  primary="$(kubectl -n "$ns" get cluster "$cluster" -o jsonpath='{.status.currentPrimary}' 2>/dev/null)" || return 1
  [ -n "$primary" ] && [ "$pod" != "$primary" ] || return 1
  kubectl -n "$ns" delete pod "$pod" --wait=true >/dev/null 2>&1 || return 1
  kubectl -n "$ns" delete pvc "$pod" --wait=true --ignore-not-found >/dev/null 2>&1 \
    || { log "pod $pod was deleted but its PVC could not be deleted -- PVC $pod still exists; delete it by hand before relying on this cluster, or CNPG may recreate the pod bound to the SAME stale data"; return 1; }
}

# CNPG_HEALTHY must also handle a replica pg_rewind can never resync on its own: once that
# happens, the ordinary `kubectl wait --for=condition=Ready` keeps timing out on every later
# run (confirmed live: a repeated-failover drill left secrag-pg-1 diverged, requiring a
# by-hand PVC+pod delete to recover -- see the ADR). One bounded heal attempt -- never the
# primary -- then a single retry of the same wait; anything else (no diverged replica found,
# or the heal/retry itself fails) fail-closes exactly as before.
check_cnpg_healthy_with_heal() {
  log "check: CNPG_HEALTHY"
  trace "CHECK_CNPG_HEALTHY"
  [ "$DRY_RUN" -eq 1 ] && return 0
  kubectl wait -n "$NS" --for=condition=Ready cluster/secrag-pg --timeout="$CNPG_TIMEOUT" >/dev/null 2>&1 && return 0
  local bad_pod
  if bad_pod="$(cnpg_find_unhealable_replica "$NS" secrag-pg)"; then
    log "replica $bad_pod looks unrecoverable (pg_rewind could not find a common ancestor) -- re-cloning it (one bounded attempt)"
    cnpg_heal_replica "$NS" secrag-pg "$bad_pod" \
      || fail_closed "$EXIT_CNPG_NOT_HEALTHY" "could not re-clone replica $bad_pod"
    kubectl wait -n "$NS" --for=condition=Ready cluster/secrag-pg --timeout="$CNPG_TIMEOUT" >/dev/null \
      || fail_closed "$EXIT_CNPG_NOT_HEALTHY" "CNPG_HEALTHY did not reach the expected state in time even after re-cloning replica $bad_pod"
    return 0
  fi
  fail_closed "$EXIT_CNPG_NOT_HEALTHY" "CNPG_HEALTHY did not reach the expected state in time"
}

# DEBT-078: the Cluster's `Ready` condition (pods up, replication caught up) reconciles on a
# separate CNPG controller loop from `spec.managed.roles` (cluster.yaml grants `rag`
# CREATEROLE declaratively). If the roles Job below ran before CNPG finished applying
# CREATEROLE to `rag`, `rag` would either fail to CREATE ROLE outright, or -- confirmed live
# against a real cluster -- create secrag_purger/secrag_backup a moment too early relative to
# some other stale state and end up without the ADMIN OPTION PG16 self-grants only to the
# actual creator of a role. Once that happens there is no SQL-level repair: a CREATEROLE
# holder cannot GRANT/ALTER/DROP a role it did not itself create and was never granted admin
# on, even with CREATEROLE (verified live: PG16 raises insufficient_privilege). So this closes
# the race at its root -- wait for CNPG to report `rag` as a reconciled managed role before the
# roles Job ever applies -- instead of trying to repair the damage after the fact.
check_cnpg_roles_reconciled() {
  log "check: CNPG_ROLES_RECONCILED"
  trace "CHECK_CNPG_ROLES_RECONCILED"
  [ "$DRY_RUN" -eq 1 ] && return 0
  local step=2 waited=0
  local timeout_s="${CNPG_ROLES_TIMEOUT%s}"
  while true; do
    if kubectl -n "$NS" get cluster secrag-pg \
         -o jsonpath='{.status.managedRolesStatus.byStatus.reconciled}' 2>/dev/null \
         | grep -q '"rag"'; then
      return 0
    fi
    [ "$waited" -ge "$timeout_s" ] && fail_closed "$EXIT_CNPG_NOT_HEALTHY" \
      "CNPG_ROLES_RECONCILED did not reach the expected state in time (rag never reconciled)"
    sleep "$step"
    waited=$((waited + step))
  done
}

# No network superuser (user decision): rag can never repair a secrag_* role it did not
# itself create (see cluster.yaml's comment / the ADR), so this repairs rag's ADMIN on every
# secrag_* role that already exists -- via a local-socket `kubectl exec` into the CNPG
# primary, not the network -- before every roles Job run, not just the first one. Also
# deletes a leftover finished/failed `roles` Job first: `ttlSecondsAfterFinished` eventually
# cleans one up, but a concurrent block/train on the shared k3d cluster can leave one behind
# with a different spec, which `kubectl apply` then rejects ("field is immutable").
stage_roles_job() {
  log "repair: ROLES_ADMIN"
  if [ "$DRY_RUN" -eq 0 ]; then
    "$SCRIPT_DIR/roles-admin-repair.sh" \
      || fail_closed "$EXIT_ROLES_JOB_FAILED" "ROLES_ADMIN repair failed (see output above)"
  fi

  log "delete: STALE_ROLES_JOB"
  if [ "$DRY_RUN" -eq 0 ]; then
    kubectl -n "$NS" delete job roles --ignore-not-found --wait=true >/dev/null \
      || fail_closed "$EXIT_ROLES_JOB_FAILED" "could not delete the stale roles Job (see kubectl output above)"
  fi

  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '$2 == "Job" && $3 == "roles" {print $1}' "$render_dir/index.txt")
  fi
  do_apply ROLES_JOB "${files[@]}"
  do_check ROLES_JOB_COMPLETE "$EXIT_ROLES_JOB_FAILED" wait -n "$NS" --for=condition=Complete job/roles --timeout="$ROLES_TIMEOUT"
}

# Deletes a leftover `migrate` Job first, same pattern and same reason as stage_roles_job()'s
# STALE_ROLES_JOB delete just above: Job specs are immutable, so `kubectl apply` rejects a
# re-apply the moment a Job object is already there with a different spec. Unlike `roles`
# (whose pod normally finishes in seconds), a `migrate` Job whose pod can never start (e.g. the
# X1 placeholder image on a local cluster, ImagePullBackOff) never reaches a terminal
# Complete/Failed condition, so `ttlSecondsAfterFinished` never fires and nothing else ever
# removes it -- every later deploy-local.sh run against the shared k3d cluster then just waits
# out MIGRATE_TIMEOUT against the SAME stuck object instead of applying its own. Confirmed
# live: a stale `migrate` Job sat ImagePullBackOff for 95 minutes and fail-closed two unrelated
# runs before a human deleted it by hand.
stage_migrate_job() {
  log "delete: STALE_MIGRATE_JOB"
  if [ "$DRY_RUN" -eq 0 ]; then
    kubectl -n "$NS" delete job migrate --ignore-not-found --wait=true >/dev/null \
      || fail_closed "$EXIT_MIGRATE_JOB_FAILED" "could not delete the stale migrate Job (see kubectl output above)"
  fi

  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '$2 == "Job" && $3 == "migrate" {print $1}' "$render_dir/index.txt")
  fi
  do_apply MIGRATE_JOB "${files[@]}"
  do_check MIGRATE_JOB_COMPLETE "$EXIT_MIGRATE_JOB_FAILED" wait -n "$NS" --for=condition=Complete job/migrate --timeout="$MIGRATE_TIMEOUT"
}

stage_apps() {
  local files=()
  if [ "$DRY_RUN" -eq 0 ]; then
    mapfile -t files < <(awk -F: '$2 == "Deployment" && ($3 == "backend" || $3 == "frontend") {print $1}' "$render_dir/index.txt")
  fi
  do_apply APPS "${files[@]}"
  do_check ROLLOUT_BACKEND "$EXIT_ROLLOUT_FAILED" rollout status -n "$NS" deployment/backend --timeout="$ROLLOUT_TIMEOUT"
  do_check ROLLOUT_FRONTEND "$EXIT_ROLLOUT_FAILED" rollout status -n "$NS" deployment/frontend --timeout="$ROLLOUT_TIMEOUT"
}

main() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --trace)
        [ -n "${2:-}" ] || die "--trace needs a FILE argument"
        TRACE_FILE="$2"
        : >"$TRACE_FILE"
        shift 2
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      --check-cnpg-healthy)
        # Test-only re-entrant entry point: exercises check_cnpg_healthy_with_heal() directly
        # against a stubbed `kubectl` on PATH, no cluster/kustomize/render_dir needed. DRY_RUN
        # stays 0 so the real (stubbed) kubectl path runs.
        check_cnpg_healthy_with_heal
        exit $?
        ;;
      *)
        usage
        die "unknown argument: $1"
        ;;
    esac
  done

  if [ "$DRY_RUN" -eq 0 ]; then
    require_cluster
    render_dir="$(mktemp -d)"
    trap 'rm -rf "$render_dir"' EXIT
    kustomize build --load-restrictor LoadRestrictionsNone "$OVERLAY_DIR" >"$render_dir/all.yaml"
    build_index "$render_dir/all.yaml" "$render_dir"
  fi

  stage_namespace
  stage_controllers_ready
  stage_foundation
  stage_backup_bucket
  stage_cnpg
  stage_roles_job
  stage_migrate_job
  stage_apps
  log "done"
}

main "$@"
