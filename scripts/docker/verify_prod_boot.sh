#!/usr/bin/env bash
# Proves compose.prod.yml's own basic promise: a fresh prod stack boots
# to a healthy, TLS-served page with non-root backend/frontend containers -- the one thing
# scripts/docker/tests/test_blue_green.sh's fixture never exercises (the real images).
#
#   scripts/docker/verify_prod_boot.sh
#
# Throwaway Compose project + random secrets + a random high host port (never 443, never the
# dev stack, never the gate stack, never k3d); everything this script starts is removed on
# exit, success or failure. No native Ollama is assumed on this host: readiness only checks
# Postgres (``rag_app.api.app.health_ready``) and the embed warm-up is a non-blocking
# background thread (``rag_app.warmup``) -- an unreachable OLLAMA_HOST never blocks boot or
# fails a probe.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_FILE="$ROOT/compose.prod.yml"
PROJECT="secrag-prodboot-$$-$RANDOM"
PORT=$((30000 + RANDOM % 9000))

compose() {
  docker compose -f "$COMPOSE_FILE" -p "$PROJECT" --profile blue "$@"
}

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

export PROD_HTTPS_PORT="$PORT"
export SECRAG_DOMAIN=localhost
export POSTGRES_PASSWORD
POSTGRES_PASSWORD="$(openssl rand -hex 16)"
export SECRAG_APP_PASSWORD
SECRAG_APP_PASSWORD="$(openssl rand -hex 16)"
export CSRF_SECRET
CSRF_SECRET="$(openssl rand -hex 32)"
export LOCKOUT_HMAC_SECRET
LOCKOUT_HMAC_SECRET="$(openssl rand -hex 32)"
export CLIENT_IP_HMAC_KEYS
CLIENT_IP_HMAC_KEYS="$(openssl rand -hex 32)"
export DATA_MASTER_KEY
# A Fernet key specifically (32 url-safe base64 bytes), not any random string -- same
# generator as scripts/restart_check.sh's own `new_master_key`.
DATA_MASTER_KEY="$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')"
export AUTH_MODE=enterprise
export PUBLIC_APP_URL="https://localhost:$PORT"
export OLLAMA_HOST="http://127.0.0.1:1"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

echo "=== booting compose.prod.yml (project=$PROJECT, https port=$PORT) ==="
compose up -d --build

echo "=== waiting for the one-shot migrate to finish ==="
deadline=$(($(date +%s) + 180))
migrate_state=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  cid="$(compose ps -a -q migrate)"
  migrate_state="$(docker inspect --format '{{.State.Status}}' "$cid" 2>/dev/null || echo "")"
  [ "$migrate_state" = exited ] && break
  sleep 2
done
[ "$migrate_state" = exited ] || fail "migrate never finished"
migrate_rc="$(docker inspect --format '{{.State.ExitCode}}' "$(compose ps -a -q migrate)")"
[ "$migrate_rc" = 0 ] || fail "migrate exited $migrate_rc"

echo "=== waiting for backend-blue / frontend-blue to report healthy ==="
for svc in backend-blue frontend-blue; do
  deadline=$(($(date +%s) + 180))
  healthy=""
  while [ "$(date +%s)" -lt "$deadline" ]; do
    cid="$(compose ps -q "$svc")"
    status="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo "")"
    if [ "$status" = healthy ]; then
      healthy=1
      break
    fi
    sleep 2
  done
  [ -n "$healthy" ] || fail "$svc never became healthy"
done

echo "=== TLS: a page answers over HTTPS through Caddy ==="
body="$(curl -sk --max-time 10 "https://localhost:$PORT/")"
echo "$body" | grep -qi "<html" || fail "no HTML page served over TLS"

echo "=== non-root: backend-blue runs as uid 10001 (secrag), frontend-blue as uid 1000 (node) ==="
backend_uid="$(compose exec -T backend-blue id -u)"
[ "$(echo "$backend_uid" | tr -d '\r')" = 10001 ] || fail "backend-blue runs as uid $backend_uid, expected 10001"
frontend_uid="$(compose exec -T frontend-blue id -u)"
[ "$(echo "$frontend_uid" | tr -d '\r')" = 1000 ] || fail "frontend-blue runs as uid $frontend_uid, expected 1000"

echo "PASS: compose.prod.yml boots to a TLS-served page with non-root backend/frontend containers"
