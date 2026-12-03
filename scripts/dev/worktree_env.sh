#!/usr/bin/env bash
# scripts/dev/worktree_env.sh
#
# Prints `export …` lines that give a LINKED git worktree its own docker-compose identity
# for the DEV stack (T13.20.8/Par-C-app, Concurrency C4): a derived COMPOSE_PROJECT_NAME,
# its own DEV_PGDATA_VOLUME (never the shared `rag_ia_pgdata` the MAIN checkout's real dev
# data lives in -- T11.2.1), and a deterministic block of host ports (DEV_DB_PORT,
# DEV_BACKEND_PORT, DEV_FRONTEND_PORT, DEV_MAILPIT_WEB_PORT, DEV_MAILPIT_SMTP_PORT,
# DEV_PROMETHEUS_PORT) so two worktrees' dev stacks can come up side by side without
# colliding on a volume or a host port.
#
# The MAIN checkout (not a linked worktree) prints NOTHING: docker-compose.yml's own
# defaults (`rag_ia_pgdata`, the fixed 5432/8000/3000/8025/1025/9090 ports, the directory's
# own default compose project name) keep working exactly as before -- this script never
# changes the main checkout's behaviour.
#
# A port collision between two worktrees' derived blocks is a visible, harmless
# "address already in use" on `docker compose up` (pick a different DEV_*_PORT by hand, or
# re-run after the other stack is down) -- never silent data sharing. The volume name is
# exact (not hashed), which is what actually prevents the dangerous case (two different
# migration chains writing to the SAME real dev data).
#
# Usage (from a linked worktree, before create_dev_volume.sh / docker compose up):
#   eval "$(scripts/dev/worktree_env.sh)"
set -euo pipefail

SELF="$(readlink -f "${BASH_SOURCE[0]}")"
REPO_ROOT="$(cd "$(dirname "$SELF")/../.." && pwd)"
cd "$REPO_ROOT"

GIT_DIR="$(git rev-parse --git-dir 2>/dev/null)" || {
  echo "# worktree_env.sh: not a git checkout -- nothing to derive" >&2
  exit 0
}
GIT_COMMON_DIR="$(git rev-parse --git-common-dir 2>/dev/null)"

if [ "$(readlink -f "$GIT_DIR")" = "$(readlink -f "$GIT_COMMON_DIR")" ]; then
  # Main checkout (git-dir == git-common-dir): nothing to derive, defaults already work.
  exit 0
fi

slug="$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
[ -n "$slug" ] || slug="worktree"

# Deterministic port block: a hash of the slug picks a 10-wide offset in 25000-28990 (kept
# clear of the dev stack's own real ports 1025/3000/5432/8000/8025/9090 and the gate's own
# fixed GATE_DB_PORT=15432), so two different worktree names almost always land on
# different blocks.
hash_hex="$(printf '%s' "$slug" | sha256sum | cut -c1-8)"
hash_mod="$(( 0x$hash_hex % 400 ))"
base=$(( 25000 + hash_mod * 10 ))

echo "export COMPOSE_PROJECT_NAME=rag_ia_${slug}"
echo "export DEV_PGDATA_VOLUME=rag_ia_pgdata_${slug}"
echo "export DEV_DB_PORT=$(( base + 0 ))"
echo "export DEV_BACKEND_PORT=$(( base + 1 ))"
echo "export DEV_FRONTEND_PORT=$(( base + 2 ))"
echo "export DEV_MAILPIT_WEB_PORT=$(( base + 3 ))"
echo "export DEV_MAILPIT_SMTP_PORT=$(( base + 4 ))"
echo "export DEV_PROMETHEUS_PORT=$(( base + 5 ))"
