#!/usr/bin/env bash
# T16.7.5 (16a-backup): run ONCE at install time (Docker mode: after `docker compose -f
# deploy/backup/compose.backup.yml up -d backup-store`; Kubernetes: the same logic runs as
# deploy/k8s/base/backup/objlock-init-job.yaml, mounting the SAME scripts/backup/local/
# s3_objlock.py from a ConfigMap -- one implementation, X12). Creates the bucket WITH Object
# Lock enabled and a bucket-wide default retention, so every later backup is protected
# automatically (scripts/backup/local/push.sh needs no retention flag). Idempotent and safe to
# re-run: never touches an existing bucket's lock state (see s3_objlock.py's own docstring for
# why that is impossible by design, not a shortcut).
#
# 16a-s3-auth fix round 1 (DA-16a-s3-auth-3): runs with the ADMIN identity's credentials, NOT
# the write identity push.sh/drill.sh use -- the Deny policy this applies targets the write
# identity by name (BACKUP_OBJLOCK_WRITE_IDENTITY_NAME), and only the admin identity can
# apply/heal it (a write-identity credential would be denied PutBucketPolicy by the very policy
# it is trying to write).
#
#   BACKUP_OBJLOCK_ENDPOINT=http://backup-store:8333 BACKUP_OBJLOCK_BUCKET=secrag-backups \
#   BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID=... BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY=... \
#   BACKUP_OBJLOCK_RETENTION_DAYS=7 scripts/backup/local/init_bucket.sh
#
# DEC-150 (backup-jobs-in-net): this still runs AS a host script (cron/Task Scheduler entry
# point unchanged) but the init-bucket call itself now runs as a one-shot `objlock-job`
# container on `backup-net` (`docker compose run --rm`, see deploy/backup/compose.backup.yml)
# instead of a bare `python3` process reaching a host-published port -- there is no such port
# any more. BACKUP_OBJLOCK_ENDPOINT for the local target is now `http://backup-store:8333`
# (the Compose DNS name), not `http://127.0.0.1:8333`; an endpoint pointing at a real external
# S3-compatible service is unaffected.
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
repo_root="$(cd "$here/../../.." && pwd)"

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

[ -n "${BACKUP_OBJLOCK_ENDPOINT:-}" ] || die "BACKUP_OBJLOCK_ENDPOINT is not set"
[ -n "${BACKUP_OBJLOCK_BUCKET:-}" ] || die "BACKUP_OBJLOCK_BUCKET is not set"
[ -n "${BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID:-}" ] || die "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID is not set"
[ -n "${BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY:-}" ] || die "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY is not set"
days="${BACKUP_OBJLOCK_RETENTION_DAYS:-7}"
write_identity_name="${BACKUP_OBJLOCK_WRITE_IDENTITY_NAME:-backup-writer}"

# DA-backup-jobs-in-net-1: `-e NAME=value` would put the secret in THIS process's own argv,
# visible to any other user via `ps` -- export the two vars instead and pass bare `-e NAME`
# (docker compose run then forwards the value from this process's environment, never argv;
# DA confirmed live this works with no ps exposure).
export ACCESS_KEY_ID="$BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID"
export SECRET_ACCESS_KEY="$BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY"
docker compose -f "$repo_root/deploy/backup/compose.backup.yml" run --rm -T \
  -e ACCESS_KEY_ID -e SECRET_ACCESS_KEY \
  objlock-job init-bucket \
  --endpoint "$BACKUP_OBJLOCK_ENDPOINT" --bucket "$BACKUP_OBJLOCK_BUCKET" --retention-days "$days" \
  --write-identity-name "$write_identity_name"
