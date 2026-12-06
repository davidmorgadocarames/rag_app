#!/usr/bin/env bash
# Back up / restore the Bitnami Sealed Secrets controller's active key (T16.0.3), age-encrypted,
# outside git. The controller itself is installed later (T16.1.3) — this script only moves the
# `kubernetes.io/tls` Secret it owns in `kube-system`, so a cluster recreated with `cluster-up.sh`
# keeps unsealing secrets that were sealed against the previous instance.
#
# Usage:
#   scripts/k8s/sealed-secrets-key.sh backup  --recipient <age1…public key> [--out FILE]
#   scripts/k8s/sealed-secrets-key.sh restore --identity  <private key file> [--in FILE]
#
# backup is a no-op (exit 0, logged) when the controller/secret does not exist yet — the normal
# case before T16.1.3. restore is a no-op (exit 0, logged) when no backup file exists yet.
#
# k3d-reboot-fix (2026-12-06, DA-k3d-reboot-1): `backup` must NOT treat "the Kubernetes API is
# unreachable" (e.g. a cluster whose server node just failed to start, the exact post-reboot
# scenario this block's own migration hint sends the user into) the same as "the controller
# isn't installed yet / no key rotated yet" (the normal, pre-T16.1.3 or fresh-cluster case). Both
# used to fall through the same `kubectl ... 2>/dev/null || true` and print an identical
# "skipping backup" message — if the active key had rotated since the last successful backup,
# the caller (cluster-down.sh) would silently proceed to `k3d cluster delete` and lose it with no
# warning. `backup` now checks API reachability FIRST (`kubectl get namespace "$NS"`, which
# exists on any healthy cluster) and exits with $RC_API_UNREACHABLE (distinct from the generic
# die()'s exit 1) if that fails, so a caller can tell the two cases apart and decide whether it
# is safe to proceed. The identity file goes through the same safety checks as
# scripts/db/restore.sh's --identity: a regular file (no symlink), owned by you, mode 600/400,
# never inside a git work tree. The key NEVER enters git or any command's argv/stdout — only
# `age`'s own file-based en/decryption.
set -euo pipefail

NS="kube-system"
LABEL="sealedsecrets.bitnami.com/sealed-secrets-key=active"
DEFAULT_FILE="$HOME/.secrag-k8s/sealed-secrets-key.age"
# Distinct exit code for "kubectl cannot reach the API" (vs. the generic die()'s exit 1), so a
# caller (cluster-down.sh) can tell it apart from "controller not installed, skip quietly".
RC_API_UNREACHABLE=3

die() { echo "sealed-secrets-key.sh: $*" >&2; exit 1; }
log() { echo "[sealed-secrets-key] $*"; }

die_api_unreachable() {
  echo "sealed-secrets-key.sh: $*" >&2
  exit "$RC_API_UNREACHABLE"
}

inside_git_work_tree() {
  git -C "$(dirname "$1")" rev-parse --is-inside-work-tree >/dev/null 2>&1
}

usage() {
  echo "usage: sealed-secrets-key.sh backup --recipient <age1…> [--out FILE]" >&2
  echo "       sealed-secrets-key.sh restore --identity <file> [--in FILE]" >&2
  exit 2
}

cmd="${1:-}"
[ -n "$cmd" ] || usage
shift

case "$cmd" in
  backup)
    recipient="" file="$DEFAULT_FILE"
    while [ $# -gt 0 ]; do
      case "$1" in
        --recipient) shift; recipient="${1:-}" ;;
        --out) shift; file="${1:-}" ;;
        *) usage ;;
      esac
      shift
    done
    [ -n "$recipient" ] || die "no age recipient: pass --recipient <age1…public key>"
    # API reachability FIRST, distinct from "no matching Secret" -- see the DA-k3d-reboot-1
    # comment above. kube-system always exists on any healthy cluster, so this fails only when
    # the API itself is unreachable (server node down, context pointing nowhere, etc.), never
    # because the Sealed Secrets controller specifically isn't installed.
    if ! kubectl get --request-timeout=5s namespace "$NS" >/dev/null 2>&1; then
      die_api_unreachable "kubectl cannot reach the Kubernetes API (checked via 'kubectl get namespace $NS') -- refusing to silently skip the Sealed Secrets key backup. This is NOT the same as \"controller not installed yet\": fix cluster/API connectivity (or confirm you have an acceptably recent backup already) before deleting anything."
    fi
    secret_name="$(kubectl -n "$NS" get secret -l "$LABEL" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
    if [ -z "$secret_name" ]; then
      log "no active sealed-secrets key Secret in $NS yet (controller not installed) — skipping backup"
      exit 0
    fi
    mkdir -p "$(dirname "$file")"
    chmod 700 "$(dirname "$file")"
    tmp="$(mktemp)"
    trap 'rm -f "$tmp"' EXIT
    kubectl -n "$NS" get secret "$secret_name" -o yaml > "$tmp"
    age -r "$recipient" -o "$file.tmp" "$tmp"
    mv -f "$file.tmp" "$file"
    chmod 600 "$file"
    log "backed up Secret $NS/$secret_name -> $file"
    ;;

  restore)
    identity="" file="$DEFAULT_FILE"
    while [ $# -gt 0 ]; do
      case "$1" in
        --identity) shift; identity="${1:-}" ;;
        --in) shift; file="${1:-}" ;;
        *) usage ;;
      esac
      shift
    done
    [ -n "$identity" ] || die "no identity: pass --identity <private key file>"
    if [ ! -f "$file" ]; then
      log "no backup at $file yet — skipping restore"
      exit 0
    fi
    [ -f "$identity" ] && [ ! -L "$identity" ] || die "the identity must be a regular file (no symlink)"
    [ "$(stat -c %u "$identity")" = "$(id -u)" ] || die "the identity file is not owned by you"
    case "$(stat -c %a "$identity")" in
      600 | 400) ;;
      *) die "the identity file must be mode 600 or 400 (it is the PRIVATE key)" ;;
    esac
    if inside_git_work_tree "$identity"; then
      die "refusing an identity inside a git work tree — the private key never goes near a repository"
    fi
    kubectl get namespace "$NS" >/dev/null 2>&1 || die "namespace $NS not found — is the cluster up?"
    age -d -i "$identity" -- "$file" | kubectl apply -f -
    log "restored sealed-secrets key Secret from $file into $NS"
    ;;

  *) usage ;;
esac
