#!/usr/bin/env bash
# DEC-145 = A (user 2026-12-16, block gaps-ops): shared by push.sh/drill.sh (sourced, never
# executed directly). Docker-mode backup/drill signals only via exit status + the last log
# line (X12 parity gap vs Kubernetes' real CNPG/kube-state-metrics gauges) -- this writes a
# node-exporter textfile-collector metric instead, so docker-compose.yml's Prometheus has
# something real to alert on (deploy/prometheus/alerts/backup.yml's `secrag-backup-docker`
# group).
#
# Atomic: writes a temp file in the SAME directory as the final one, then `mv`s it into
# place -- node-exporter's --collector.textfile scrape (interval 15s, prometheus.yml) can
# never observe a half-written file. Best-effort: a metrics-write failure (e.g. the directory
# is not writable) never fails the backup/drill itself -- `secrag_backup_write_metric` always
# returns 0 -- but it is never SILENT either: every failure to create/write/move the file
# prints a WARNING to stderr naming the directory, so a misconfigured (e.g. wrong-owner)
# textfile-collector directory shows up in push.sh/drill.sh's own log output, not just as a
# metric that never appears.
#
# BACKUP_METRICS_DIR (optional): defaults to the directory docker-compose.yml's
# `node-exporter` service mounts read-only (./deploy/prometheus/textfile-collector, relative
# to the repo root).
#
# The label is `backup_job`, never `job`: `job`/`instance` are RESERVED target labels --
# Prometheus overwrites them from the scrape config and renames a clashing scraped label to
# `exported_job` (default `honor_labels: false`, prometheus.yml). A metric written here with
# `job="push"` is stored as `{job="secrag-backup-node-exporter", exported_job="push"}`, so a
# rule selecting `{job="push"}` matches nothing -- confirmed the four backup.yml alerts never
# fired because of exactly this (never fix it with `honor_labels: true`, which would let any
# textfile overwrite the real target `job`/`instance` for every metric on this scrape, not
# just this one).
#
#   secrag_backup_write_metric <job> <success|failure>
secrag_backup_write_metric() {
  local job="$1" outcome="$2"
  local dir="${BACKUP_METRICS_DIR:-$repo_root/deploy/prometheus/textfile-collector}"
  if ! mkdir -p "$dir" 2>/dev/null; then
    echo "metrics.sh: WARNING: cannot create the metrics directory $dir -- the $job $outcome metric was NOT recorded; check its ownership/permissions" >&2
    return 0
  fi
  local file="$dir/secrag_backup_${job}.prom"
  local old_success="0" old_failure="0"
  if [ -f "$file" ]; then
    old_success="$(sed -n "s/^secrag_backup_last_success_timestamp_seconds{backup_job=\"${job}\"} \\([0-9]*\\)\$/\\1/p" "$file" | head -n 1)"
    old_failure="$(sed -n "s/^secrag_backup_last_failure_timestamp_seconds{backup_job=\"${job}\"} \\([0-9]*\\)\$/\\1/p" "$file" | head -n 1)"
    [ -n "$old_success" ] || old_success="0"
    [ -n "$old_failure" ] || old_failure="0"
  fi
  local now; now="$(date +%s)"
  local success="$old_success" failure="$old_failure"
  [ "$outcome" = success ] && success="$now"
  [ "$outcome" = failure ] && failure="$now"
  local tmp
  tmp="$(mktemp "$dir/.secrag_backup_${job}.XXXXXX" 2>/dev/null)" || {
    echo "metrics.sh: WARNING: cannot write into the metrics directory $dir -- the $job $outcome metric was NOT recorded; check its ownership/permissions" >&2
    return 0
  }
  {
    printf '# HELP secrag_backup_last_success_timestamp_seconds Unix time of the last successful Docker-mode backup/drill/purge run.\n'
    printf '# TYPE secrag_backup_last_success_timestamp_seconds gauge\n'
    printf 'secrag_backup_last_success_timestamp_seconds{backup_job="%s"} %s\n' "$job" "$success"
    printf '# HELP secrag_backup_last_failure_timestamp_seconds Unix time of the last failed Docker-mode backup/drill/purge run.\n'
    printf '# TYPE secrag_backup_last_failure_timestamp_seconds gauge\n'
    printf 'secrag_backup_last_failure_timestamp_seconds{backup_job="%s"} %s\n' "$job" "$failure"
  } >"$tmp" 2>/dev/null
  chmod 644 "$tmp" 2>/dev/null || true
  if ! mv -f "$tmp" "$file" 2>/dev/null; then
    echo "metrics.sh: WARNING: cannot move the metric file into place at $file -- the $job $outcome metric was NOT recorded; check its ownership/permissions" >&2
    rm -f "$tmp" 2>/dev/null
  fi
  return 0
}
