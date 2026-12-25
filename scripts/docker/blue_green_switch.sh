#!/usr/bin/env bash
# Blue/green zero-downtime switch for the Docker single-server production stack.
#
#   scripts/docker/blue_green_switch.sh <blue|green>
#
# App-agnostic by design (every knob below is an env var) so the EXACT same script is proven
# against a tiny deterministic fixture (scripts/docker/tests/test_blue_green.sh) as well as the
# real compose.prod.yml -- there is no app-specific logic here, only: start the idle color,
# poll Docker's own healthcheck status, flip Caddy's upstream (reload, never restart -- a
# reload never drops an already-accepted connection), then stop the old color after a drain
# window. Any future release/upgrade tooling is expected to be the only other caller; the
# stable interface it relies on is exactly this script's name, argument and the three exit
# codes below -- nothing else.
#
#   rc 0 -- switched (or already live: no-op). New connections go to <target>; the previous
#           color is stopped only after the drain window (an in-flight request on it keeps
#           running until it finishes or the drain window ends, whichever is first).
#   rc 1 -- <target> never reported healthy within the timeout: ROLLED BACK (the half-started
#           <target> containers are stopped, Caddy's upstream is left untouched, the previous
#           color keeps serving every request throughout).
#   rc 2 -- usage error.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

target="${1:-}"
case "$target" in
  blue | green) ;;
  *)
    echo "usage: $0 <blue|green>" >&2
    exit 2
    ;;
esac

COMPOSE_FILE="${BG_COMPOSE_FILE:-$ROOT/compose.prod.yml}"
PROJECT="${BG_PROJECT:-secrag-prod}"
SERVICES="${BG_SERVICES:-backend frontend}" # base names; the real services are "<base>-<color>"
CADDY_SERVICE="${BG_CADDY_SERVICE:-caddy}"
UPSTREAM_DIR="${BG_UPSTREAM_DIR:-$ROOT/deploy/docker/upstreams}"
ACTIVE_DIR="${BG_ACTIVE_DIR:-$ROOT/deploy/docker/active}"
STATE_FILE="${BG_STATE_FILE:-$ACTIVE_DIR/color}"
UPSTREAM_FILE="${BG_UPSTREAM_FILE:-$ACTIVE_DIR/upstream.caddy}"
HEALTH_TIMEOUT="${BG_HEALTH_TIMEOUT:-90}"
HEALTH_POLL_INTERVAL="${BG_HEALTH_POLL_INTERVAL:-2}"
DRAIN_SECONDS="${BG_DRAIN_SECONDS:-15}"

compose() {
  docker compose -f "$COMPOSE_FILE" -p "$PROJECT" --profile blue --profile green "$@"
}

current="$(cat "$STATE_FILE" 2>/dev/null || echo blue)"

if [ "$current" = "$target" ]; then
  echo "blue_green_switch: $target is already live, nothing to do"
  exit 0
fi

idle="$target"
idle_services=()
# shellcheck disable=SC2086 # SERVICES is a deliberately space-separated list of base names
for base in $SERVICES; do idle_services+=("$base-$idle"); done

echo "blue_green_switch: starting ${idle_services[*]}"
compose up -d --no-deps "${idle_services[@]}"

echo "blue_green_switch: waiting up to ${HEALTH_TIMEOUT}s for ${idle_services[*]} to report healthy"
deadline=$(($(date +%s) + HEALTH_TIMEOUT))
healthy=0
while [ "$(date +%s)" -lt "$deadline" ]; do
  all_healthy=1
  for svc in "${idle_services[@]}"; do
    cid="$(compose ps -q "$svc" || true)"
    if [ -z "$cid" ]; then
      all_healthy=0
      break
    fi
    status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}healthy{{end}}' "$cid" 2>/dev/null || echo "")"
    if [ "$status" != healthy ]; then
      all_healthy=0
      break
    fi
  done
  if [ "$all_healthy" = 1 ]; then
    healthy=1
    break
  fi
  sleep "$HEALTH_POLL_INTERVAL"
done

if [ "$healthy" != 1 ]; then
  echo "blue_green_switch: ${idle_services[*]} never became healthy -- rolling back ($current stays live)" >&2
  compose stop "${idle_services[@]}" || true
  exit 1
fi

echo "blue_green_switch: $idle healthy -- flipping Caddy's upstream"
cp "$UPSTREAM_DIR/$idle.caddy" "$UPSTREAM_FILE"
compose exec -T "$CADDY_SERVICE" caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile
echo "$idle" >"$STATE_FILE"

echo "blue_green_switch: draining $current for ${DRAIN_SECONDS}s before stopping it"
sleep "$DRAIN_SECONDS"
old_services=()
# shellcheck disable=SC2086
for base in $SERVICES; do old_services+=("$base-$current"); done
compose stop "${old_services[@]}"

echo "blue_green_switch: $idle is now live, $current stopped"
