#!/usr/bin/env bash
# scripts/dev/worktree_env.sh
#
# Prints `export …` lines that give a LINKED git worktree its own docker-compose identity
# for the DEV stack (T13.20.8/Par-C-app, Concurrency C4): a derived COMPOSE_PROJECT_NAME,
# its own DEV_PGDATA_VOLUME (never the shared `rag_ia_pgdata` the MAIN checkout's real dev
# data lives in -- T11.2.1), and a 10-wide block of host ports (DEV_DB_PORT,
# DEV_BACKEND_PORT, DEV_FRONTEND_PORT, DEV_MAILPIT_WEB_PORT, DEV_MAILPIT_SMTP_PORT,
# DEV_PROMETHEUS_PORT) so two worktrees' dev stacks can come up side by side without
# colliding on a volume or a host port.
#
# The port block is chosen ONCE per worktree and then PERSISTED in this worktree's own git
# dir ($GIT_DIR/secrag-dev-port-base, untracked, never shared across worktrees): the first
# run probes (`ss -ltn`) from a hashed starting block until it finds one with all 6 ports
# free (wrapping the 25000-28990 range, 400 tries max -- A4, flaky-test review 2026-12-22),
# saves it, and every later run in the SAME worktree reuses the saved block WITHOUT
# re-probing -- so `eval "$(scripts/dev/worktree_env.sh)"` in a second shell of a worktree
# whose own stack is already up (holding exactly those 6 ports) still gets the SAME block,
# not a different one (DA-1, fix round 1 2026-12-22: re-probing while busy used to hand out
# a new block to every new shell). If every block in the range is occupied by something else
# on a first run (not expected in practice), the script warns on stderr and exits non-zero
# instead of printing a busy block silently (DA-3).
#
# The MAIN checkout (not a linked worktree) prints NOTHING: docker-compose.yml's own
# defaults (`rag_ia_pgdata`, the fixed 5432/8000/3000/8025/1025/9090 ports, the directory's
# own default compose project name) keep working exactly as before -- this script never
# changes the main checkout's behaviour.
#
# A port collision with a DIFFERENT worktree's saved block is still a visible, harmless
# "address already in use" on `docker compose up` (bring the other stack down, or remove
# this worktree's saved-block file to force a fresh probe) -- never silent data sharing.
# The volume name is exact (not hashed), which is what actually prevents the dangerous case
# (two different migration chains writing to the SAME real dev data).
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

# Persisted once per worktree (untracked, lives under this worktree's own git dir) so every
# later run in THIS worktree reuses the same block instead of re-probing while it is busy
# with its own stack (DA-1, fix round 1 2026-12-22).
save_file="$GIT_DIR/secrag-dev-port-base"

if saved="$(cat "$save_file" 2>/dev/null)" \
  && [[ "$saved" =~ ^[0-9]+$ ]] \
  && [ "$saved" -ge 25000 ] && [ "$saved" -le 28990 ] \
  && [ $(( (saved - 25000) % 10 )) -eq 0 ]; then
  base="$saved"
else
  # Starting point: a hash of the slug picks a 10-wide offset in 25000-28990 (kept clear of
  # the dev stack's own real ports 1025/3000/5432/8000/8025/9090 and the gate's own fixed
  # GATE_DB_PORT=15432). With ~100 worktrees spread over only 400 hash blocks, two different
  # worktree names collide often enough in practice (A4, flaky-test review 2026-12-22) --
  # below, we PROBE from this starting block instead of trusting the hash alone.
  hash_hex="$(printf '%s' "$slug" | sha256sum | cut -c1-8)"
  hash_mod="$(( 0x$hash_hex % 400 ))"

  # One `ss -ltn` read for the whole probe (DA-4, fix round 1 2026-12-22): calling it once
  # per candidate port (up to 400 blocks x 6 ports) would spawn up to 2400 `ss` processes for
  # a snapshot that does not change while this script runs. Same `ss -ltn` pattern gate.sh
  # already uses to probe a single port (gate.sh:2197).
  listening_ports="$(ss -ltn 2>/dev/null | awk '{print $4}')"

  # block_is_free <base>: true only if none of its 6 ports has a listener in the snapshot
  # above.
  block_is_free() {
    local block_base="$1" offset port
    for offset in 0 1 2 3 4 5; do
      port=$(( block_base + offset ))
      if printf '%s\n' "$listening_ports" | grep -q ":${port}\$"; then
        return 1
      fi
    done
    return 0
  }

  base=$(( 25000 + hash_mod * 10 ))
  tries=0
  while ! block_is_free "$base" && [ "$tries" -lt 400 ]; do
    base=$(( base + 10 ))
    if [ "$base" -gt 28990 ]; then
      base=25000  # wrap around the 400-block range instead of walking past it
    fi
    tries=$(( tries + 1 ))
  done

  if ! block_is_free "$base"; then
    echo "worktree_env.sh: all 400 port blocks in 25000-28990 are busy -- cannot derive a free DEV_*_PORT block for worktree '${slug}' (bring another worktree's stack down and re-run)" >&2
    exit 1
  fi

  printf '%s' "$base" > "$save_file"
fi

echo "export COMPOSE_PROJECT_NAME=rag_ia_${slug}"
echo "export DEV_PGDATA_VOLUME=rag_ia_pgdata_${slug}"
echo "export DEV_DB_PORT=$(( base + 0 ))"
echo "export DEV_BACKEND_PORT=$(( base + 1 ))"
echo "export DEV_FRONTEND_PORT=$(( base + 2 ))"
echo "export DEV_MAILPIT_WEB_PORT=$(( base + 3 ))"
echo "export DEV_MAILPIT_SMTP_PORT=$(( base + 4 ))"
echo "export DEV_PROMETHEUS_PORT=$(( base + 5 ))"
