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
#   BACKUP_OBJLOCK_ENDPOINT=http://127.0.0.1:8333 BACKUP_OBJLOCK_BUCKET=secrag-backups \
#   BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID=... BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY=... \
#   BACKUP_OBJLOCK_RETENTION_DAYS=7 scripts/backup/local/init_bucket.sh
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

[ -n "${BACKUP_OBJLOCK_ENDPOINT:-}" ] || die "BACKUP_OBJLOCK_ENDPOINT is not set"
[ -n "${BACKUP_OBJLOCK_BUCKET:-}" ] || die "BACKUP_OBJLOCK_BUCKET is not set"
[ -n "${BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID:-}" ] || die "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID is not set"
[ -n "${BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY:-}" ] || die "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY is not set"
days="${BACKUP_OBJLOCK_RETENTION_DAYS:-7}"
write_identity_name="${BACKUP_OBJLOCK_WRITE_IDENTITY_NAME:-backup-writer}"

ACCESS_KEY_ID="$BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID" SECRET_ACCESS_KEY="$BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY" \
  python3 "$here/s3_objlock.py" init-bucket \
  --endpoint "$BACKUP_OBJLOCK_ENDPOINT" --bucket "$BACKUP_OBJLOCK_BUCKET" --retention-days "$days" \
  --write-identity-name "$write_identity_name"
