#!/usr/bin/env bash
# T16.7.5 (16a-backup), Docker mode: produce an age-encrypted dump exactly as before
# (scripts/db/backup.sh --file, unchanged -- DEC-082's "Docker mode reuses backup.sh/
# backup_drill.sh where possible") and ALSO push a copy of it into the undeletable S3 Object
# Lock bucket (scripts/backup/local/s3_objlock.py), so a compromised or malicious host that can
# delete the local dump cannot also remove the off-site copy within its retention window. The
# local age-encrypted file is unchanged and kept too (unrelated to this script; its own
# retention/pruning is still backup.sh's).
#
#   BACKUP_OBJLOCK_ENDPOINT=http://backup-store:8333 BACKUP_OBJLOCK_BUCKET=secrag-backups \
#   BACKUP_OBJLOCK_ACCESS_KEY_ID=... BACKUP_OBJLOCK_SECRET_ACCESS_KEY=... \
#   DATABASE_URL=postgresql://secrag_backup@... BACKUP_AGE_RECIPIENT=age1... \
#   scripts/backup/local/push.sh [--dir DIR]
#
# The bucket must already be lock-enabled (scripts/backup/local/init_bucket.sh, run once at
# install time) -- this script never creates or reconfigures the bucket.
#
# DEC-150 (backup-jobs-in-net): this still runs AS a host script (cron/Task Scheduler entry
# point unchanged; scripts/db/backup.sh still runs on the host, unrelated to backup-store) but
# the upload itself now runs as a one-shot `objlock-job` container on `backup-net` (`docker
# compose run --rm`, see deploy/backup/compose.backup.yml) instead of a bare `python3` process
# reaching a host-published port -- there is no such port any more. BACKUP_OBJLOCK_ENDPOINT for
# the local target is now `http://backup-store:8333` (the Compose DNS name), not
# `http://127.0.0.1:8333`; an endpoint pointing at a real external S3-compatible service is
# unaffected.
set -euo pipefail

here="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
repo_root="$(cd "$here/../../.." && pwd)"

# DEC-145 = A: records this run's outcome as a node-exporter textfile metric no matter how
# the script exits (an early `die`, a failing `backup.sh`/s3_objlock.py, or the normal end) --
# see metrics.sh's own header.
# shellcheck source=scripts/backup/local/metrics.sh
source "$here/metrics.sh"
_secrag_backup_push_on_exit() {
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    secrag_backup_write_metric push success
  else
    secrag_backup_write_metric push failure
  fi
  exit "$rc"
}
trap _secrag_backup_push_on_exit EXIT

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

[ -n "${BACKUP_OBJLOCK_ENDPOINT:-}" ] || die "BACKUP_OBJLOCK_ENDPOINT is not set"
[ -n "${BACKUP_OBJLOCK_BUCKET:-}" ] || die "BACKUP_OBJLOCK_BUCKET is not set"
[ -n "${BACKUP_OBJLOCK_ACCESS_KEY_ID:-}" ] || die "BACKUP_OBJLOCK_ACCESS_KEY_ID is not set"
[ -n "${BACKUP_OBJLOCK_SECRET_ACCESS_KEY:-}" ] || die "BACKUP_OBJLOCK_SECRET_ACCESS_KEY is not set"

dir="${BACKUP_DIR:-$HOME/secrag-db-backups}"
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) shift; dir="${1:?--dir needs a directory}" ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

echo "push: scripts/db/backup.sh --file --dir $dir"
backup_out="$(bash "$repo_root/scripts/db/backup.sh" --file --dir "$dir")"
echo "$backup_out"
dump="$(sed -n 's#^backup: wrote \(.*\) (.*#\1#p' <<<"$backup_out" | head -n 1)"
[ -n "$dump" ] && [ -f "$dump" ] || die "could not find the dump path in backup.sh's own output"
dump="$(readlink -f "$dump")"  # absolute path: needed as a `docker compose run -v` bind mount

echo "push: uploading $(basename "$dump") to the Object Lock bucket $BACKUP_OBJLOCK_BUCKET"
# DA-backup-jobs-in-net-1: `-e NAME=value` would put the secret in THIS process's own argv,
# visible to any other user via `ps` -- export the two vars instead and pass bare `-e NAME`
# (docker compose run then forwards the value from this process's environment, never argv;
# DA confirmed live this works with no ps exposure).
export ACCESS_KEY_ID="$BACKUP_OBJLOCK_ACCESS_KEY_ID"
export SECRET_ACCESS_KEY="$BACKUP_OBJLOCK_SECRET_ACCESS_KEY"
version_id="$(
  docker compose -f "$repo_root/deploy/backup/compose.backup.yml" run --rm -T \
    -e ACCESS_KEY_ID -e SECRET_ACCESS_KEY \
    -v "$dump:/dump.age:ro" \
    objlock-job push \
    --endpoint "$BACKUP_OBJLOCK_ENDPOINT" --bucket "$BACKUP_OBJLOCK_BUCKET" \
    --file /dump.age --key "backups/$(basename "$dump")"
)"
# `docker compose run` can exit 0 with empty stdout (e.g. the
# container started but `s3_objlock.py push` printed nothing before some unexpected early
# return) -- that used to be logged as "uploaded as version " and treated as a success.
[ -n "$version_id" ] || die "objlock-job push printed no version id -- nothing was confirmed uploaded"
echo "push: uploaded as version $version_id (locked by the bucket's own default retention)"
