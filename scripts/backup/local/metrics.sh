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
# returns 0.
#
# BACKUP_METRICS_DIR (optional): defaults to the directory docker-compose.yml's
# `node-exporter` service mounts read-only (./deploy/prometheus/textfile-collector, relative
# to the repo root).
#
#   secrag_backup_write_metric <job> <success|failure>
secrag_backup_write_metric() {
  local job="$1" outcome="$2"
  local dir="${BACKUP_METRICS_DIR:-$repo_root/deploy/prometheus/textfile-collector}"
  mkdir -p "$dir" 2>/dev/null || return 0
  local file="$dir/secrag_backup_${job}.prom"
  local old_success="0" old_failure="0"
  if [ -f "$file" ]; then
    old_success="$(sed -n "s/^secrag_backup_last_success_timestamp_seconds{job=\"${job}\"} \\([0-9]*\\)\$/\\1/p" "$file" | head -n 1)"
    old_failure="$(sed -n "s/^secrag_backup_last_failure_timestamp_seconds{job=\"${job}\"} \\([0-9]*\\)\$/\\1/p" "$file" | head -n 1)"
    [ -n "$old_success" ] || old_success="0"
    [ -n "$old_failure" ] || old_failure="0"
  fi
  local now; now="$(date +%s)"
  local success="$old_success" failure="$old_failure"
  [ "$outcome" = success ] && success="$now"
  [ "$outcome" = failure ] && failure="$now"
  local tmp
  tmp="$(mktemp "$dir/.secrag_backup_${job}.XXXXXX" 2>/dev/null)" || return 0
  {
    printf '# HELP secrag_backup_last_success_timestamp_seconds Unix time of the last successful Docker-mode backup/drill run.\n'
    printf '# TYPE secrag_backup_last_success_timestamp_seconds gauge\n'
    printf 'secrag_backup_last_success_timestamp_seconds{job="%s"} %s\n' "$job" "$success"
    printf '# HELP secrag_backup_last_failure_timestamp_seconds Unix time of the last failed Docker-mode backup/drill run.\n'
    printf '# TYPE secrag_backup_last_failure_timestamp_seconds gauge\n'
    printf 'secrag_backup_last_failure_timestamp_seconds{job="%s"} %s\n' "$job" "$failure"
  } >"$tmp" 2>/dev/null
  chmod 644 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$file" 2>/dev/null || rm -f "$tmp" 2>/dev/null
  return 0
}
