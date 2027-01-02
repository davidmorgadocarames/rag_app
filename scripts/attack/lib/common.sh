#!/usr/bin/env bash
# scripts/attack/lib/common.sh — shared helpers for every scripts/attack/*.sh wrapper.
# Sourced, never executed directly:
#   source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
#
# Every wrapper follows the same shape: resolve a per-run results directory, refuse to touch
# anything outside docs/security/PENTEST_ROE.md §1's target allow-list, honour the kill switch
# (RoE §4), then either print the command it would run (the DEFAULT — DRY_RUN unset or
# anything but "0") or run it for real (only the EXPLICIT `DRY_RUN=0`, never an
# implicit/forgotten unset variable, ever runs it live).
set -euo pipefail

# ROE §1 allow-list: hostnames/URLs a wrapper may ever point at. Local targets only — Azure
# passive scans are a separate, user-agreed window and are never driven by these wrappers.
# `localhost`/`127.0.0.1` is restricted to the lab's OWN published ports (fix round: a bare
# `(:[0-9]+)?` used to accept ANY port on localhost, including the dev stack's own default
# ports -- `accounts.sh` issues `curl` straight from the host network, so
# `http://localhost:8000` would really have registered/MFA-enrolled/deleted accounts against
# the real local dev stack, not a throwaway target). The five ports below are this lab's own
# published defaults: `ATTACK_BACKEND_PORT`/`ATTACK_FRONTEND_PORT` (compose.attack.yml),
# `ATTACK_PROD_BACKEND_PORT`/`ATTACK_PROD_FRONTEND_PORT` (compose.prod-mode.override.yml),
# `JUICESHOP_PORT` (compose.juiceshop.yml) -- a target on any other port, including the dev
# stack's own 8000/3000/5432, is refused.
ATTACK_ALLOWED_TARGET_PATTERNS=(
  '^https?://(localhost|127\.0\.0\.1):(18000|13000|18100|13100|13001)(/.*)?$'
  '^https?://secrag-attack[-_a-z0-9]*(:[0-9]+)?(/.*)?$'
  '^https?://juice-?shop[-_a-z0-9]*(:[0-9]+)?(/.*)?$'
)

# A tool container joins THIS docker network (every wrapper's `docker run` adds
# `--network "$ATTACK_NETWORK"`), never the host network and never `host.docker.internal` --
# `localhost`/`127.0.0.1` from inside a bridge-networked tool container is the tool container
# itself, not the target (the actual bug this fixes: every wrapper used to run with no
# `--network` at all). `security-lab/compose.attack.yml` and `compose.juiceshop.yml` both
# declare this network (`internal: true`, kept) with container names/aliases matching the
# `secrag-attack*`/`juice-?shop*` allow-list patterns above, so a wrapper joined to it can
# resolve the target by that DNS name instead of `localhost`.
ATTACK_NETWORK="${ATTACK_NETWORK:-secrag_attack_net}"

# attack_run_dir — one directory per run, outside the repo (RoE §5: raw output never committed).
#   RUN_ID defaults to a timestamp; callers may set it to group several tools under one run.
attack_run_dir() {
  local base="${SECRAG_ATTACK_RESULTS_DIR:-$HOME/secrag-attack-results}"
  local run_id="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
  local dir="$base/$run_id"
  mkdir -p "$dir"
  printf '%s\n' "$dir"
}

# attack_kill_switch_check <run_dir> — RoE §4: a KILL file (any content, only its existence
# matters) anywhere under the run directory stops the wrapper immediately.
attack_kill_switch_check() {
  local run_dir="$1"
  if [[ -e "$run_dir/KILL" ]]; then
    echo "scripts/attack: kill switch engaged ($run_dir/KILL exists) — stopping" >&2
    return 1
  fi
}

# attack_roe_guard <target_url> — RoE §1: refuses any target not matching the allow-list above.
# Never warns-and-continues: a rejected target means the wrapper does not start.
attack_roe_guard() {
  local target="${1:?attack_roe_guard: target URL required}"
  local pattern
  for pattern in "${ATTACK_ALLOWED_TARGET_PATTERNS[@]}"; do
    if [[ "$target" =~ $pattern ]]; then
      return 0
    fi
  done
  echo "scripts/attack: target '$target' is not in docs/security/PENTEST_ROE.md §1's allow-list — refusing" >&2
  return 1
}

# attack_maybe_run <description> <cmd...> — DRY_RUN defaults to 1 ("never
# unannounced" — a live run needs the EXPLICIT `DRY_RUN=0`, not an implicit/forgotten unset
# variable). DRY_RUN!=0 prints the command (one line, shell-quoted) instead of running it;
# only DRY_RUN=0 runs it for real. Every wrapper routes its final docker invocation through
# this (or attack_run_with_kill_watch below) so tests can exercise the whole argument-building
# path without Docker.
attack_maybe_run() {
  local description="$1"
  shift
  if [[ "${DRY_RUN:-1}" != "0" ]]; then
    printf 'DRY_RUN %s:' "$description"
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

# attack_require_pinned_image <image_ref> — docs/security/PENTEST_ROE.md §6 and
# security-lab/images.lock both promise "a wrapper that cannot resolve its pinned digest yet
# refuses to run for real and only supports --dry-run"; this is what actually enforces that
# promise. A bare tag (no `@sha256:`) is accepted for DRY_RUN (nothing runs, nothing to pin
# matters yet) but refused the moment a wrapper would go live.
attack_require_pinned_image() {
  local image="${1:?attack_require_pinned_image: image ref required}"
  if [[ "${DRY_RUN:-1}" != "0" ]]; then
    return 0
  fi
  if [[ "$image" != *"@sha256:"* ]]; then
    echo "scripts/attack: image '$image' is not pinned by digest (security-lab/images.lock) — refusing the live run (DRY_RUN=0); resolve its digest first" >&2
    return 1
  fi
}

# attack_poll_kill_switch <run_dir> <pid> <on_kill_cmd...> — RoE §4 "polls for [the kill
# switch] during a long-running scan": while <pid> is alive, checks every
# ATTACK_KILL_POLL_SECONDS (default 2s) for <run_dir>/KILL; the moment it appears, runs
# <on_kill_cmd...> (e.g. `docker kill <container>`) once and returns. Meant to run as its OWN
# background job alongside the tool process — the caller still `wait`s on the tool's own pid
# for the real exit code (see attack_run_with_kill_watch).
attack_poll_kill_switch() {
  local run_dir="$1" pid="$2"
  shift 2
  local interval="${ATTACK_KILL_POLL_SECONDS:-2}"
  while kill -0 "$pid" 2>/dev/null; do
    if [[ -e "$run_dir/KILL" ]]; then
      echo "scripts/attack: kill switch engaged mid-scan ($run_dir/KILL) — stopping pid $pid" >&2
      "$@" || true
      return 0
    fi
    sleep "$interval"
  done
}

# attack_run_with_kill_watch <run_dir> <container_name> <description> <cmd...> —
# the real (non-dry-run) counterpart of attack_maybe_run for anything long-running enough that
# a mid-scan kill matters (a ZAP/Nuclei/Dalfox/sqlmap docker run). DRY_RUN!=0 just defers to
# attack_maybe_run (nothing starts, nothing to watch). Live: <cmd...> MUST include
# `--name <container_name>` so the watcher can `docker kill` it; starts <cmd...> in the
# background, polls for the kill switch concurrently, and returns the TOOL's own exit code
# (not the watcher's).
attack_run_with_kill_watch() {
  local run_dir="$1" container_name="$2" description="$3"
  shift 3
  if [[ "${DRY_RUN:-1}" != "0" ]]; then
    attack_maybe_run "$description" "$@"
    return $?
  fi
  "$@" &
  local tool_pid=$!
  attack_poll_kill_switch "$run_dir" "$tool_pid" docker kill "$container_name" &
  local watcher_pid=$!
  local rc=0
  wait "$tool_pid" || rc=$?
  kill "$watcher_pid" 2>/dev/null || true
  wait "$watcher_pid" 2>/dev/null || true
  return "$rc"
}

# attack_csrf_from_jar <cookie_jar> <cookie_name> — the CSRF cookie
# (`__Host-secrag_csrf`) is deliberately readable (not HttpOnly, rag_app.csrf's module
# docstring) so client-side JS can echo it in the X-CSRF-Token header; a curl cookie jar is a
# tab-separated Netscape-format file, field 6 = name, field 7 = value.
attack_csrf_from_jar() {
  local cookie_jar="$1" name="$2"
  # `|| true`: a DRY_RUN login never actually writes $cookie_jar -- awk's "no such file"
  # exit code must never trip `set -e` here (an expected non-zero exit from a dry-run path,
  # not a real error).
  awk -F'\t' -v n="$name" '$6==n{v=$7} END{print v}' "$cookie_jar" 2>/dev/null || true
}

# attack_totp_code <base32_secret> [epoch_seconds] — RFC 6238 TOTP, 6 digits/30 s/SHA1
# (pyotp's own defaults, which is what `mfa_service.generate_totp_secret`/`provisioning_uri`
# use server-side) — stdlib only, no pyotp install needed on the host running this wrapper.
# The optional second argument fixes the clock for a test (RFC 6238 Appendix B's published
# vectors); omitted in every real call, where the current time is always used.
attack_totp_code() {
  local secret="$1" epoch="${2:-}"
  python3 - "$secret" "$epoch" <<'PY'
import base64
import hmac
import hashlib
import struct
import sys
import time

secret = sys.argv[1].strip().upper()
secret += "=" * ((8 - len(secret) % 8) % 8)
key = base64.b32decode(secret)
epoch_arg = sys.argv[2]
now = float(epoch_arg) if epoch_arg else time.time()
counter = int(now // 30)
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
print(f"{code:06d}")
PY
}
