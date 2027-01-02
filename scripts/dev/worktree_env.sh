#!/usr/bin/env bash
# scripts/dev/worktree_env.sh
#
# Prints `export …` lines that give a LINKED git worktree its own docker-compose identity
# for the DEV stack: a derived COMPOSE_PROJECT_NAME, its own DEV_PGDATA_VOLUME (never the
# shared `rag_ia_pgdata` the MAIN checkout's real dev data lives in), and a 10-wide block of
# host ports (DEV_DB_PORT, DEV_BACKEND_PORT, DEV_FRONTEND_PORT, DEV_MAILPIT_WEB_PORT,
# DEV_MAILPIT_SMTP_PORT, DEV_PROMETHEUS_PORT) so two worktrees' dev stacks can come up side
# by side without colliding on a volume or a host port.
#
# COMPOSE_PROJECT_NAME and DEV_PGDATA_VOLUME are printed FIRST, before anything below that
# can fail or exit non-zero. `eval "$(scripts/dev/worktree_env.sh)"` runs whatever this
# script printed on stdout regardless of its own exit code (and a non-zero exit is otherwise
# invisible to the caller once wrapped in `eval`), so even if the port-block step below fails
# or warns, the calling shell is already pointed at this worktree's own volume name -- never
# left defaulting to the main checkout's real `rag_ia_pgdata`, which is the one thing that
# must never happen silently.
#
# The port block is chosen ONCE per worktree and then PERSISTED in this worktree's own git
# dir ($GIT_DIR/secrag-dev-port-base, untracked, never shared across worktrees): the first
# run probes (`ss -ltn`) from a hashed starting block until it finds one with all 6 ports
# free AND not already claimed by another worktree's saved block (even while that other
# worktree's own stack is down -- otherwise two worktrees that hash to the same block would
# permanently keep colliding once either one persists it), wrapping the 25000-28990 range
# (400 tries max). It then saves the chosen block, and every later run in the SAME worktree
# reuses the saved block WITHOUT re-probing -- so a second shell of a worktree whose own
# stack is already up (holding exactly those 6 ports) still gets the SAME block, not a
# different one. A saved value that is missing, not a plain number, out of the 25000-28990
# range or not a multiple of 10 is treated as stale and a fresh block is probed and saved in
# its place.
#
# If every block in the range is occupied on a first run (not expected in practice), the
# script warns on stderr and exits non-zero, printing no DEV_*_PORT lines -- never a busy
# block silently. If the chosen block cannot be persisted (for example a read-only
# filesystem), the script only warns on stderr and still prints that block's DEV_*_PORT
# lines for this run; it will simply be probed again next time instead of reused.
#
# The MAIN checkout (not a linked worktree) prints NOTHING: docker-compose.yml's own
# defaults (`rag_ia_pgdata`, the fixed 5432/8000/3000/8025/1025/9090 ports, the directory's
# own default compose project name) keep working exactly as before -- this script never
# changes the main checkout's behaviour.
#
# A port collision with a DIFFERENT worktree's block that nobody has saved yet is still a
# visible, harmless "address already in use" on `docker compose up` (bring the other stack
# down, or remove this worktree's saved-block file to force a fresh probe) -- never silent
# data sharing. The volume name is exact (not hashed), which is what actually prevents the
# dangerous case (two different migration chains writing to the SAME real dev data).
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

# Printed before any step below that can fail or exit non-zero -- see the header comment on
# why this order matters.
echo "export COMPOSE_PROJECT_NAME=rag_ia_${slug}"
echo "export DEV_PGDATA_VOLUME=rag_ia_pgdata_${slug}"

# Persisted once per worktree (untracked, lives under this worktree's own git dir) so every
# later run in THIS worktree reuses the same block instead of re-probing while it is busy
# with its own stack.
save_file="$GIT_DIR/secrag-dev-port-base"

# is_valid_base <value>: true only for a plain number inside the probed range, on a 10-port
# boundary -- a missing, corrupt or stale saved value fails this and triggers a fresh probe.
is_valid_base() {
  local v="$1"
  [[ "$v" =~ ^[0-9]+$ ]] || return 1
  [ "$v" -ge 25000 ] && [ "$v" -le 28990 ] && [ $(( (v - 25000) % 10 )) -eq 0 ]
}

if saved="$(cat "$save_file" 2>/dev/null)" && is_valid_base "$saved"; then
  base="$saved"
else
  # Starting point: a hash of the slug picks a 10-wide offset in 25000-28990 (kept clear of
  # the dev stack's own real ports 1025/3000/5432/8000/8025/9090 and the gate's own fixed DB
  # port). With many more worktrees in practice than hash blocks, two different worktree
  # names collide often enough that the hash alone is not safe to trust -- below, we PROBE
  # from this starting block instead.
  hash_hex="$(printf '%s' "$slug" | sha256sum | cut -c1-8)"
  hash_mod="$(( 0x$hash_hex % 400 ))"

  # One `ss -ltn` read for the whole probe: calling it once per candidate port (up to 400
  # blocks x 6 ports) would spawn up to 2400 `ss` processes for a snapshot that does not
  # change while this script runs.
  listening_ports="$(ss -ltn 2>/dev/null | awk '{print $4}')"

  # Index the snapshot into a pure-bash lookup table ONCE, rather than re-spawning
  # `printf | grep` (two more processes) for every candidate port below. Besides the
  # avoidable overhead, a probe that re-forks per port is not fail-safe: on a loaded
  # machine a transient failure of either subprocess (killed, refused to fork) makes that
  # one grep look like "no match" -- i.e. "free" -- for a port that is actually busy. A
  # pure in-memory lookup has no such failure mode.
  declare -A busy_ports=()
  while IFS= read -r addr; do
    [ -n "$addr" ] || continue
    busy_ports["${addr##*:}"]=1
  done <<<"$listening_ports"

  # Every OTHER worktree's own saved block counts as busy too, even while that worktree's
  # stack is currently down: nothing is listening yet, but picking the same block would
  # collide the moment both stacks come up, and -- once this run persists its own choice --
  # neither side would ever re-probe past it again on its own.
  other_saved_bases=""
  shopt -s nullglob
  for f in "$GIT_COMMON_DIR"/secrag-dev-port-base "$GIT_COMMON_DIR"/worktrees/*/secrag-dev-port-base; do
    [ -f "$f" ] || continue
    [ "$(readlink -f "$f")" = "$(readlink -f "$save_file")" ] && continue
    v="$(cat "$f" 2>/dev/null)" || continue
    is_valid_base "$v" || continue
    other_saved_bases="$other_saved_bases $v"
  done
  shopt -u nullglob

  # block_is_free <base>: true only if the block has no listener in the snapshot above AND
  # no other worktree has already saved this exact base.
  block_is_free() {
    local block_base="$1" offset port b
    for b in $other_saved_bases; do
      [ "$b" = "$block_base" ] && return 1
    done
    for offset in 0 1 2 3 4 5; do
      port=$(( block_base + offset ))
      [ -n "${busy_ports[$port]:-}" ] && return 1
    done
    return 0
  }

  base=$(( 25000 + hash_mod * 10 ))
  tries=0
  while ! block_is_free "$base" && [ "$tries" -lt 400 ]; do
    base=$(( base + 10 ))
    if [ "$base" -gt 28990 ]; then
      base=25000  # wrap around the range instead of walking past it
    fi
    tries=$(( tries + 1 ))
  done

  if ! block_is_free "$base"; then
    echo "worktree_env.sh: all 400 port blocks in 25000-28990 are busy or already claimed by another worktree -- cannot derive a free DEV_*_PORT block for worktree '${slug}' (bring another worktree's stack down, or remove its saved block, and re-run)" >&2
    exit 1
  fi

  if ! printf '%s' "$base" > "$save_file" 2>/dev/null; then
    echo "worktree_env.sh: could not persist the chosen port block to $save_file -- it will be re-probed on the next run" >&2
  fi
fi

echo "export DEV_DB_PORT=$(( base + 0 ))"
echo "export DEV_BACKEND_PORT=$(( base + 1 ))"
echo "export DEV_FRONTEND_PORT=$(( base + 2 ))"
echo "export DEV_MAILPIT_WEB_PORT=$(( base + 3 ))"
echo "export DEV_MAILPIT_SMTP_PORT=$(( base + 4 ))"
echo "export DEV_PROMETHEUS_PORT=$(( base + 5 ))"
