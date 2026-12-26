#!/usr/bin/env bash
# Backup inclusion: the lakehouse bucket is included in the encrypted 14-day local
# backup routine -- a NEW mechanism (mirror the bucket -> tar -> age), not a config line on top
# of scripts/db/backup.sh (that one is Postgres-only, dump-specific). Same retention constant
# (BACKUP_RETENTION_DAYS, backend/src/rag_app/retention.py, read via backup_lib.sh) and the same
# age-encryption discipline (public key only; is_age_file/AGE_RECIPIENT_RE reused).
#
#   LAKEHOUSE_ENDPOINT=http://127.0.0.1:18339 LAKEHOUSE_BUCKET=lakehouse \
#   LAKEHOUSE_ACCESS_KEY_ID=... LAKEHOUSE_SECRET_ACCESS_KEY=... \
#   BACKUP_AGE_RECIPIENT=age1... scripts/backup/local/lakehouse_backup.sh [--dir DIR]
#
# --source-dir DIR: test/offline seam -- tars DIR instead of mirroring the bucket (skips every
# LAKEHOUSE_* requirement). Used by the test suite; a real run never passes it.
set -euo pipefail

# shellcheck source=scripts/db/backup_lib.sh
. "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../../db/backup_lib.sh"

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }

dir="${BACKUP_DIR:-$HOME/secrag-db-backups}"
source_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) shift; dir="${1:?--dir needs a directory}" ;;
    --source-dir) shift; source_dir="${1:?--source-dir needs a directory}" ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
days="$(retention_days)"

# --- recipient (public key only) -----------------------------------------------------------
[ -n "${BACKUP_AGE_RECIPIENT:-}" ] || die "BACKUP_AGE_RECIPIENT (the age PUBLIC key) is not set"
[[ "$BACKUP_AGE_RECIPIENT" =~ $AGE_RECIPIENT_RE ]] \
  || die "BACKUP_AGE_RECIPIENT is not an age public key (age1…) — never give this script a private key"

# --- configuration first, tools second (same order as scripts/db/backup.sh: DATABASE_URL is
# checked before pg_dump/age) -- a missing env var is the far more common mistake than a
# missing binary, and should not be masked by a "tool not found" error. --source-dir skips
# every LAKEHOUSE_* requirement (test/offline seam).
if [ -z "$source_dir" ]; then
  [ -n "${LAKEHOUSE_ENDPOINT:-}" ] || die "LAKEHOUSE_ENDPOINT is not set"
  [ -n "${LAKEHOUSE_ACCESS_KEY_ID:-}" ] || die "LAKEHOUSE_ACCESS_KEY_ID is not set"
  [ -n "${LAKEHOUSE_SECRET_ACCESS_KEY:-}" ] || die "LAKEHOUSE_SECRET_ACCESS_KEY is not set"
fi
command -v age >/dev/null || die "age not found"
command -v tar >/dev/null || die "tar not found"

if inside_git_work_tree "$dir"; then
  die "refusing $dir: backups never go inside a git work tree"
fi
mkdir -p -- "$dir"
chmod 700 -- "$dir"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
name="secrag-lakehouse-$ts.tar.age"
partial="$dir/.$name.partial"
trap 'rm -f -- "$partial"' EXIT

staging="$(mktemp -d "${TMPDIR:-/tmp}/.secrag-lakehouse-backup.XXXXXXXX")"
trap 'rm -rf -- "$staging"; rm -f -- "$partial"' EXIT

if [ -n "$source_dir" ]; then
  echo "lakehouse-backup: using --source-dir $source_dir (test/offline seam, no S3 call)"
  cp -a -- "$source_dir/." "$staging/"
else
  bucket="${LAKEHOUSE_BUCKET:-lakehouse}"
  py="$(secrag_python)"
  echo "lakehouse-backup: mirroring bucket $bucket from $LAKEHOUSE_ENDPOINT"
  ACCESS_KEY_ID="$LAKEHOUSE_ACCESS_KEY_ID" SECRET_ACCESS_KEY="$LAKEHOUSE_SECRET_ACCESS_KEY" \
    "$py" "$SECRAG_REPO_ROOT/scripts/backup/local/s3_objlock.py" mirror-bucket \
    --endpoint "$LAKEHOUSE_ENDPOINT" --bucket "$bucket" --dest-dir "$staging"
fi

umask 077
set +e
tar -C "$staging" -cf - . | age -r "$BACKUP_AGE_RECIPIENT" >"$partial"
st=("${PIPESTATUS[@]}")
set -e
if [ "${st[0]}" != 0 ] || [ "${st[1]}" != 0 ]; then
  die "tar (rc ${st[0]}) or age (rc ${st[1]}) failed — no backup kept"
fi
if ! is_age_file "$partial"; then
  die "the output is not an age file — no backup kept"
fi
chmod 600 -- "$partial"
mv -f -- "$partial" "$dir/$name"
trap 'rm -rf -- "$staging"' EXIT
echo "lakehouse-backup: wrote $dir/$name ($(stat -c %s "$dir/$name") bytes, age-encrypted)"
echo "lakehouse-backup: retention $days days (X9) in $dir"
prune_by_name "$dir" '^secrag-lakehouse-([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})([0-9]{2})Z\.tar\.age$' "$days" \
  || die "the new archive was written, but retention found names it cannot judge (WARNING above)"
echo "lakehouse-backup: $(find "$dir" -maxdepth 1 -type f -name 'secrag-lakehouse-*.tar.age' | wc -l) archive(s) kept"
