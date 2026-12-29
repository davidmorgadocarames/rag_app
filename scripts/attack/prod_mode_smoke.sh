#!/usr/bin/env bash
# scripts/attack/prod_mode_smoke.sh
#
# T22 ("Docker prod mode" target, X12): proves BOTH attack-lab targets are reachable and that
# the prod-mode one really has no interactive API docs (ENV=prod). Heavy (builds images, needs
# the throwaway secrets below) -- scheduled by the orchestrator, not run as part of adding this
# script (security-lab/README.md "Bringing the lab up" has the same deferral for every other
# heavy step in this lab).
#
#   cd security-lab
#   CSRF_SECRET=... LOCKOUT_HMAC_SECRET=... CLIENT_IP_HMAC_KEYS=... DATA_MASTER_KEY=... \
#     SECRAG_APP_PASSWORD=... ATTACK_PROD_DB_PASSWORD=... ATTACK_DB_PASSWORD=... \
#     ATTACK_CSRF_SECRET=... ATTACK_LOCKOUT_HMAC_SECRET=... ATTACK_CLIENT_IP_HMAC_KEYS=... \
#     ATTACK_DATA_MASTER_KEY=... ../scripts/attack/prod_mode_smoke.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../security-lab"

DEV_PORT="${ATTACK_BACKEND_PORT:-18000}"
PROD_PORT="${ATTACK_PROD_BACKEND_PORT:-18100}"

echo "bringing up the dev target (compose.attack.yml, project secrag-attack)..."
docker compose -p secrag-attack -f compose.attack.yml up -d backend

echo "bringing up the prod-mode target (docker-compose.yml + override, project secrag-attack-prod)..."
docker compose -p secrag-attack-prod -f ../docker-compose.yml -f compose.prod-mode.override.yml \
  up -d backend

fail=0
check_reachable() {
  local name="$1" port="$2"
  if curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/healthz" | grep -q '^2'; then
    echo "ok: $name reachable on 127.0.0.1:$port"
  else
    echo "FAIL: $name NOT reachable on 127.0.0.1:$port" >&2
    fail=1
  fi
}
check_reachable "dev target" "$DEV_PORT"
check_reachable "prod-mode target" "$PROD_PORT"

echo "checking docs_url/openapi_url are absent on the prod-mode target..."
for path in docs openapi.json redoc; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PROD_PORT/$path")"
  if [[ "$code" == "404" ]]; then
    echo "ok: /$path absent on the prod-mode target (404)"
  else
    echo "FAIL: /$path returned $code on the prod-mode target (expected 404 -- ENV=prod)" >&2
    fail=1
  fi
done

if [[ "$fail" -eq 0 ]]; then
  echo "prod_mode_smoke: all checks passed"
else
  echo "prod_mode_smoke: FAILURES ABOVE"
  exit 1
fi
