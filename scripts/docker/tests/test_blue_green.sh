#!/usr/bin/env bash
# Proves scripts/docker/blue_green_switch.sh's own mechanics, against the
# deterministic fixture in this directory (never the slow-to-build real app images -- see
# slow_server.py / fixture-compose.yml's own headers). Two scenarios:
#
#   [1] drain: blue serves a slow in-flight request; a switch to green runs concurrently; the
#       in-flight request still completes (answered by blue, the color it started on), a NEW
#       request right after the switch lands on green, and blue is stopped only after the
#       drain window.
#   [2] rollback: green's healthcheck is broken; a switch to green times out (rc=1), Caddy's
#       upstream is left on blue (every request during and after the attempt still answers
#       "blue"), and the never-promoted green container ends up stopped.
#
# Each scenario runs in its own subshell (own EXIT trap, own throwaway Compose project + a
# random high host port -- never the dev stack, never the gate stack, never k3d); everything a
# scenario starts is torn down when that subshell exits, success or failure.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
FIXTURE_DIR="$ROOT/scripts/docker/tests"
SWITCH="$ROOT/scripts/docker/blue_green_switch.sh"
COMPOSE_FILE="$FIXTURE_DIR/fixture-compose.yml"

wait_healthy() {
  # $1: compose project. $2: service. $3: timeout seconds.
  local project="$1" svc="$2" timeout="$3" waited=0 cid status
  while [ "$waited" -lt "$timeout" ]; do
    cid="$(docker compose -f "$COMPOSE_FILE" -p "$project" --profile blue --profile green ps -q "$svc" 2>/dev/null || true)"
    if [ -n "$cid" ]; then
      status="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo "")"
      [ "$status" = healthy ] && return 0
    fi
    sleep 1
    waited=$((waited + 1))
  done
  return 1
}

compose_state() {
  # $1: compose project. $2: service. Prints the container's running state (running/exited/...).
  # `--all`: a stopped container is invisible to a plain `ps` (same default as `docker ps`).
  local project="$1" svc="$2" cid
  cid="$(docker compose -f "$COMPOSE_FILE" -p "$project" --profile blue --profile green ps --all -q "$svc" 2>/dev/null || true)"
  [ -z "$cid" ] && echo "absent" && return 0
  docker inspect --format '{{.State.Status}}' "$cid" 2>/dev/null || echo "absent"
}

scenario_drain() (
  set -euo pipefail
  project="secrag-bgtest-drain-$$-$RANDOM"
  port=$((20000 + RANDOM % 9000))
  active_dir="$(mktemp -d)"
  trap 'docker compose -f "'"$COMPOSE_FILE"'" -p "'"$project"'" --profile blue --profile green down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "'"$active_dir"'"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP

  cp "$FIXTURE_DIR/upstreams/blue.caddy" "$active_dir/upstream.caddy"
  echo blue >"$active_dir/color"

  # shellcheck disable=SC2030,SC2031 # intentional: each scenario subshell gets its own env
  export FIXTURE_ACTIVE_DIR="$active_dir" FIXTURE_HTTPS_PORT="$port" \
    BLUE_DELAY_SECONDS=6 BLUE_BROKEN=0 GREEN_DELAY_SECONDS=0 GREEN_BROKEN=0

  echo "--- scenario: drain (project=$project port=$port) ---"
  docker compose -f "$COMPOSE_FILE" -p "$project" --profile blue up -d --quiet-pull caddy app-blue
  wait_healthy "$project" app-blue 20 || { echo "FAIL: app-blue never became healthy" >&2; exit 1; }

  # A request that takes 6s on blue, started before the switch below.
  curl -sk --max-time 15 "https://localhost:$port/slow" >/tmp/bg-drain-response.$$ &
  slow_pid=$!
  sleep 1 # make sure the slow request is actually in flight at caddy before we switch

  BG_COMPOSE_FILE="$COMPOSE_FILE" BG_PROJECT="$project" BG_SERVICES="app" \
    BG_CADDY_SERVICE="caddy" BG_UPSTREAM_DIR="$FIXTURE_DIR/upstreams" \
    BG_ACTIVE_DIR="$active_dir" BG_STATE_FILE="$active_dir/color" \
    BG_UPSTREAM_FILE="$active_dir/upstream.caddy" \
    BG_HEALTH_TIMEOUT=20 BG_HEALTH_POLL_INTERVAL=1 BG_DRAIN_SECONDS=8 \
    "$SWITCH" green
  switch_rc=$?
  [ "$switch_rc" -eq 0 ] || { echo "FAIL: switch to green returned $switch_rc" >&2; exit 1; }

  new_response="$(curl -sk --max-time 10 "https://localhost:$port/slow")"
  [ "$new_response" = green ] || { echo "FAIL: a request right after the switch got '$new_response', expected green" >&2; exit 1; }

  wait "$slow_pid"
  in_flight_response="$(cat /tmp/bg-drain-response.$$)"
  rm -f /tmp/bg-drain-response.$$
  [ "$in_flight_response" = blue ] || { echo "FAIL: the in-flight request got '$in_flight_response', expected blue (no dropped connection)" >&2; exit 1; }

  blue_state="$(compose_state "$project" app-blue)"
  [ "$blue_state" = exited ] || { echo "FAIL: blue should be stopped after the drain window, is '$blue_state'" >&2; exit 1; }

  # The fixture's `restart: unless-stopped` (mirroring compose.prod.yml's own policy) must
  # never fight this explicit stop: give Docker's restart manager a few seconds, then recheck
  # that blue is still exited, not auto-restarted.
  sleep 3
  blue_state_after_wait="$(compose_state "$project" app-blue)"
  [ "$blue_state_after_wait" = exited ] || { echo "FAIL: blue was auto-restarted after an explicit stop (restart: unless-stopped should honor it), is '$blue_state_after_wait'" >&2; exit 1; }

  echo "PASS: drain scenario"
)

scenario_rollback() (
  set -euo pipefail
  project="secrag-bgtest-rollback-$$-$RANDOM"
  port=$((20000 + RANDOM % 9000))
  active_dir="$(mktemp -d)"
  trap 'docker compose -f "'"$COMPOSE_FILE"'" -p "'"$project"'" --profile blue --profile green down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "'"$active_dir"'"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP

  cp "$FIXTURE_DIR/upstreams/blue.caddy" "$active_dir/upstream.caddy"
  echo blue >"$active_dir/color"

  # shellcheck disable=SC2030,SC2031 # intentional: each scenario subshell gets its own env
  export FIXTURE_ACTIVE_DIR="$active_dir" FIXTURE_HTTPS_PORT="$port" \
    BLUE_DELAY_SECONDS=0 BLUE_BROKEN=0 GREEN_DELAY_SECONDS=0 GREEN_BROKEN=1

  echo "--- scenario: rollback (project=$project port=$port) ---"
  docker compose -f "$COMPOSE_FILE" -p "$project" --profile blue up -d --quiet-pull caddy app-blue
  wait_healthy "$project" app-blue 20 || { echo "FAIL: app-blue never became healthy" >&2; exit 1; }

  set +e
  BG_COMPOSE_FILE="$COMPOSE_FILE" BG_PROJECT="$project" BG_SERVICES="app" \
    BG_CADDY_SERVICE="caddy" BG_UPSTREAM_DIR="$FIXTURE_DIR/upstreams" \
    BG_ACTIVE_DIR="$active_dir" BG_STATE_FILE="$active_dir/color" \
    BG_UPSTREAM_FILE="$active_dir/upstream.caddy" \
    BG_HEALTH_TIMEOUT=8 BG_HEALTH_POLL_INTERVAL=1 BG_DRAIN_SECONDS=1 \
    "$SWITCH" green
  switch_rc=$?
  set -e
  [ "$switch_rc" -eq 1 ] || { echo "FAIL: switch to a broken green returned $switch_rc, expected 1" >&2; exit 1; }

  response="$(curl -sk --max-time 10 "https://localhost:$port/slow")"
  [ "$response" = blue ] || { echo "FAIL: after a refused switch the request got '$response', expected blue (rollback)" >&2; exit 1; }

  state_file_color="$(cat "$active_dir/color")"
  [ "$state_file_color" = blue ] || { echo "FAIL: the active-color state file changed to '$state_file_color' on a refused switch" >&2; exit 1; }

  green_state="$(compose_state "$project" app-green)"
  [ "$green_state" = exited ] || { echo "FAIL: the never-promoted green should be stopped, is '$green_state'" >&2; exit 1; }

  echo "PASS: rollback scenario"
)

scenario_drain
scenario_rollback
echo "ALL PASS"
