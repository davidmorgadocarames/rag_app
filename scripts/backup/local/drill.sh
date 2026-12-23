#!/usr/bin/env bash
# T16.7.5 (16a-backup), Docker mode periodic drill: runs the EXISTING, unchanged
# scripts/db/backup_drill.sh (full DB-level proof: backup -> erase -> restore -> still erased,
# T11.2.10), proves the WORM layer end to end with its OWN disposable test object
# (scripts/backup/local/s3_objlock.py drill: a locked object refuses a real delete and
# survives a real overwrite), and checks that a REAL backup
# (backups/secrag-<ts>.dump.age) actually exists, is recent, locked and age-encrypted
# (s3_objlock.py check-latest-backup) -- the drill above never looked at a real backup at
# all, so it could stay green with none off-site. All three must pass. Meant to run on a
# schedule (cron / Task Scheduler, DEBT-022) -- its exit code and the presence of a final
# "backup-drill: PASS (object lock verified)" line are the "backup/drill failed or overdue"
# signal for the app notifier (16a-alerting); see docs/BACKUP_RESTORE.md.
#
# DRILL_ADMIN_URL / SECRAG_BACKUP_PASSWORD / SECRAG_PURGER_PASSWORD: as backup_drill.sh.
# BACKUP_OBJLOCK_ENDPOINT / BACKUP_OBJLOCK_BUCKET / BACKUP_OBJLOCK_ACCESS_KEY_ID /
# BACKUP_OBJLOCK_SECRET_ACCESS_KEY: as push.sh -- the bucket must already be lock-enabled
# (scripts/backup/local/init_bucket.sh).
#
# DEC-150 (backup-jobs-in-net): step 1/2 (backup_drill.sh) still runs AS a host script,
# unrelated to backup-store's network. Step 2/2 (the Object Lock proof) now runs as a one-shot
# `objlock-job` container on `backup-net` (`docker compose run --rm`, see
# deploy/backup/compose.backup.yml) instead of a bare `python3` process reaching a
# host-published port -- there is no such port any more. BACKUP_OBJLOCK_ENDPOINT for the local
# target is now `http://backup-store:8333` (the Compose DNS name), not `http://127.0.0.1:8333`;
# an endpoint pointing at a real external S3-compatible service is unaffected.
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
repo_root="$(cd "$here/../../.." && pwd)"

# DEC-145 = A: records this run's outcome as a node-exporter textfile metric no matter how
# the script exits (an early `die`, a failing backup_drill.sh/s3_objlock.py drill, or the
# normal end) -- see metrics.sh's own header.
# shellcheck source=scripts/backup/local/metrics.sh
source "$here/metrics.sh"
_secrag_backup_drill_on_exit() {
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    secrag_backup_write_metric drill success
  else
    secrag_backup_write_metric drill failure
  fi
  exit "$rc"
}
trap _secrag_backup_drill_on_exit EXIT

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

[ -n "${BACKUP_OBJLOCK_ENDPOINT:-}" ] || die "BACKUP_OBJLOCK_ENDPOINT is not set"
[ -n "${BACKUP_OBJLOCK_BUCKET:-}" ] || die "BACKUP_OBJLOCK_BUCKET is not set"
[ -n "${BACKUP_OBJLOCK_ACCESS_KEY_ID:-}" ] || die "BACKUP_OBJLOCK_ACCESS_KEY_ID is not set"
[ -n "${BACKUP_OBJLOCK_SECRET_ACCESS_KEY:-}" ] || die "BACKUP_OBJLOCK_SECRET_ACCESS_KEY is not set"

echo "drill: 1/3 full DB restore drill (scripts/db/backup_drill.sh, unchanged)"
bash "$repo_root/scripts/db/backup_drill.sh"

echo "drill: 2/3 Object Lock proof (scripts/backup/local/s3_objlock.py drill)"
# 16a-backup-iam (DEC-146 option C): --expected-retention-days makes the drill also a detective
# control for a changed bucket default retention (DA-16a-backup-2's attack-a) -- same value
# init_bucket.sh used (BACKUP_OBJLOCK_RETENTION_DAYS, default 7). The drill's own exit status
# + this "RETENTION DRIFT" line in the log, AND the real
# secrag_backup_last_{success,failure}_timestamp_seconds{backup_job="drill"} textfile metric
# this trap writes on exit, are both signals now.
# DA-backup-jobs-in-net-1: `-e NAME=value` would put the secret in THIS process's own argv,
# visible to any other user via `ps` -- export the two vars instead and pass bare `-e NAME`
# (docker compose run then forwards the value from this process's environment, never argv;
# DA confirmed live this works with no ps exposure).
export ACCESS_KEY_ID="$BACKUP_OBJLOCK_ACCESS_KEY_ID"
export SECRET_ACCESS_KEY="$BACKUP_OBJLOCK_SECRET_ACCESS_KEY"
docker compose -f "$repo_root/deploy/backup/compose.backup.yml" run --rm -T \
  -e ACCESS_KEY_ID -e SECRET_ACCESS_KEY \
  objlock-job drill \
  --endpoint "$BACKUP_OBJLOCK_ENDPOINT" --bucket "$BACKUP_OBJLOCK_BUCKET" \
  --expected-retention-days "${BACKUP_OBJLOCK_RETENTION_DAYS:-7}"

echo "drill: 3/3 real backup check (scripts/backup/local/s3_objlock.py check-latest-backup)"
# The two steps above never look at a real backup -- step 1 uses its
# own synthetic DB+dump, step 2 writes a disposable test object. This is the check that would
# have caught a broken off-site push even while this drill kept reporting PASS: the newest real
# backups/secrag-<ts>.dump.age object exists, is less than 26h old, has a non-zero size, is
# still locked for at least the configured retention, and starts with the age encryption
# header. Same write identity, no admin needed.
docker compose -f "$repo_root/deploy/backup/compose.backup.yml" run --rm -T \
  -e ACCESS_KEY_ID -e SECRET_ACCESS_KEY \
  objlock-job check-latest-backup \
  --endpoint "$BACKUP_OBJLOCK_ENDPOINT" --bucket "$BACKUP_OBJLOCK_BUCKET" \
  --expected-retention-days "${BACKUP_OBJLOCK_RETENTION_DAYS:-7}"

echo "backup-drill: PASS (object lock verified)"
