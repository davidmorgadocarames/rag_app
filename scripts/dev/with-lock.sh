#!/usr/bin/env bash
# scripts/dev/with-lock.sh <cmd> [args...]
#
# Takes the SAME global gate lock scripts/gate.sh uses (T13.14.4, Paralelo-B problem #4:
# "agents' own Docker/e2e/servers collide on ports") before running <cmd>: an agent's own
# dev stack, e2e run or server shares the native Ollama and, if it reuses gate.sh's fixed
# ports/compose project by mistake, the same resources a concurrent `scripts/gate.sh` run
# needs -- this serializes the two instead of letting them collide. Plain unit tests (no
# Docker, no Ollama) never need this wrapper -- they stay lock-free.
#
# Usage: scripts/dev/with-lock.sh <cmd> [args...]
#
# Env (same defaults/semantics as scripts/gate.sh):
#   GATE_LOCK_FILE     lock file path (must match gate.sh's own for the two to serialize
#                       against each other; default: $HOME/.cache/secrag/gate.lock)
#   GATE_LOCK_TIMEOUT   seconds without queue progress before failing (default 3600 = 60 min;
#                       FIFO queue, DEC-169 -- see gate_fifo_lock below)
#   GATE_LOCK_LABEL     name recorded in the holder info (default: this shell's cwd)
set -uo pipefail

if [ $# -eq 0 ]; then
  echo "usage: $(basename "$0") <cmd> [args...]" >&2
  exit 2
fi

# Only GATE_LOCK_FILE's own directory is ever created (never a separately-defaulted
# GATE_LOCK_DIR), so an explicit override never touches $HOME -- same as gate.sh's own lock.
# Fixed to $HOME/.cache/secrag/gate.lock -- no XDG_RUNTIME_DIR fallback (T13.20.8): see
# gate.sh's own lock-default comment for why an ambient, per-session value is unsafe here.
GATE_LOCK_FILE="${GATE_LOCK_FILE:-$HOME/.cache/secrag/gate.lock}"
GATE_LOCK_HOLDER_FILE="$GATE_LOCK_FILE.holder"
GATE_LOCK_TIMEOUT="${GATE_LOCK_TIMEOUT:-3600}"

# >>> gate_fifo_lock (DEC-169) -- this block is byte-identical in scripts/gate.sh and
# scripts/dev/with-lock.sh (backend/tests/test_gate_lock_fifo.py enforces it; a sourced
# helper would break every test that copies gate.sh alone into a throwaway repo).
# gate_fifo_lock <prefix>: takes the global gate lock in FIFO order and leaves it held on
# GATE_LOCK_FD (an fd of THIS process: released on exit or kill -9, no trap needed).
# A bare `flock -w` wakes every waiter at release and lets an arbitrary one win, so a short
# --fast could starve for hours behind chained --full runs. Each run instead takes a ticket
# $GATE_LOCK_FILE.q/<12-digit number>.<pid>.<starttime> (number from a counter updated under
# its own flock) and only the oldest LIVE ticket may try the real flock. A ticket whose pid
# is dead or a zombie (state Z/X: killed but not yet reaped by its parent), or whose /proc
# starttime differs (pid reused), is deleted by whichever waiter sees it, so a crashed or kill -9'd waiter never blocks the queue; a crashed holder
# releases the flock itself. GATE_LOCK_TIMEOUT keeps its meaning for a single stuck holder
# but counts from the LAST QUEUE PROGRESS (the holder line changed, i.e. the lock changed
# hands), not from enqueue time, so a run that is still moving forward in a long queue never
# times out -- and a waiter ahead that timed out or died is NOT progress, so every waiter
# behind one stuck holder fails after ~GATE_LOCK_TIMEOUT, not after k x the timeout.
# GATE_LOCK_TIMEOUT must be a positive integer; anything else fails at once.
# Old-style bare-flock runs (worktrees branched before DEC-169) still exclude correctly;
# they just do not queue fairly until they pick this up.
gate_fifo_lock() {
  local prefix="$1" q="$GATE_LOCK_FILE.q" cfd n me head t base pid holder="" key="<none>" new_key
  local ahead last_progress
  _gfl_start() { # prints the starttime of pid $1, empty when it is not running
    local s f
    if [ -r "/proc/$1/stat" ]; then
      s="$(cat "/proc/$1/stat" 2>/dev/null)" || return 0
      read -r -a f <<<"${s##*) }"
      case "${f[0]:-}" in Z | X) return 0 ;; esac # zombie/dead: it will never take the lock
      printf '%s' "${f[19]:-}"
    elif kill -0 "$1" 2>/dev/null; then
      printf '0'
    fi
  }
  if ! [[ "$GATE_LOCK_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
    echo "FAIL: GATE_LOCK_TIMEOUT must be a positive integer number of seconds (got '$GATE_LOCK_TIMEOUT')" >&2
    return 1
  fi
  mkdir -p "$q" 2>/dev/null
  exec {GATE_LOCK_FD}>"$GATE_LOCK_FILE" \
    || { echo "FAIL: cannot open gate lock file $GATE_LOCK_FILE" >&2; return 1; }
  exec {cfd}>"$q/.counter.lock" \
    || { echo "FAIL: cannot open gate lock queue $q" >&2; return 1; }
  if ! flock -w 30 "$cfd"; then # no flock support on this filesystem, or a wedged counter
    exec {cfd}>&-
    echo "FAIL: cannot lock the gate lock queue counter $q/.counter.lock (flock unsupported on this filesystem?)" >&2
    return 1
  fi
  n="$(cat "$q/.counter" 2>/dev/null)"
  [[ "$n" =~ ^[0-9]+$ ]] || n="$(date +%s)" # unreadable counter: queue behind everyone
  printf '%s\n' "$((10#$n + 1))" >"$q/.counter"
  me="$q/$(printf '%012d' "$((10#$n))").$$.$(_gfl_start $$)"
  : >"$me"
  exec {cfd}>&-
  last_progress=$SECONDS
  while :; do
    head="" ahead=0
    for t in "$q"/[0-9]*; do # glob order == numeric order (zero-padded)
      [ -e "$t" ] || continue
      base="${t##*/}" pid="${base#*.}" pid="${pid%%.*}"
      if [ "$t" != "$me" ] && [ "$(_gfl_start "$pid")" != "${base##*.}" ]; then
        rm -f "$t" # dead or reused pid: skip it for good
        continue
      fi
      [ "$t" = "$me" ] && break
      [ -n "$head" ] || head="$t"
      ahead=$((ahead + 1))
    done
    [ -e "$me" ] || : >"$me" # wiped by hand: re-enter at the same place
    if [ -z "$head" ] && flock -w 1 "$GATE_LOCK_FD"; then
      rm -f "$me"
      return 0
    fi
    [ -n "$head" ] && sleep 1
    new_key="$(cat "$GATE_LOCK_HOLDER_FILE" 2>/dev/null)"
    if [ "$new_key" != "$key" ]; then
      [ "$key" != "<none>" ] && last_progress=$SECONDS
      key="$new_key" holder="$new_key"
      echo "$prefix: waiting for the gate lock held by ${holder:-another run} ($ahead ahead in the queue; timeout ${GATE_LOCK_TIMEOUT}s without queue progress; set GATE_LOCK_TIMEOUT to change)" >&2
    fi
    if [ $((SECONDS - last_progress)) -ge "$GATE_LOCK_TIMEOUT" ]; then
      rm -f "$me"
      echo "FAIL: timed out after ${GATE_LOCK_TIMEOUT}s waiting for the gate lock held by ${holder:-another run} (no queue progress)" >&2
      return 1
    fi
  done
}
# <<< gate_fifo_lock

gate_fifo_lock with-lock || exit 1

printf 'block=%s branch=%s pid=%s mode=%s start=%s\n' \
  "${GATE_LOCK_LABEL:-$(basename "$PWD")}" \
  "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)" \
  "$$" "with-lock:$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  >"$GATE_LOCK_HOLDER_FILE" 2>/dev/null

"$@"
