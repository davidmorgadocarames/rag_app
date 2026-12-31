#!/usr/bin/env bash
# Restart check (T11.1.5 red → T11.2.8 final, gate step `restart-check`): does a user's data
# survive a restart of the compose stack, and does a changed master key refuse to start?
#
#   scripts/restart_check.sh [--project P] [--restart-project Q] [--restart-master-key] [--keep]
#
#   0. refuse unless everything is throwaway (see Safety); the API port must be free
#   1. `compose -p P up db`; the BACKEND IMAGE ALONE is started once without migrate: it must
#      exit and leave no `alembic_version` (it never migrates, T11.2.5)
#   2. `compose -p P up backend`: db → db-roles → migrate (one-shot, exit 0, head) → backend
#   3. bootstrap a dedicated throwaway account via the EXISTING `rag_app.admin demo-account`
#      CLI (T12.4.11/DEC-007, run inside the backend container with `compose exec` -- 15-G1-fix:
#      AUTH_MODE closed signup refuses POST /auth/register unconditionally now, with no
#      ENV=prod-safe escape hatch) → login (cookie, no Bearer) → one chat turn ("hello",
#      answered without the LLM) → note the conversation id
#   4. restart: `down` WITHOUT -v, then `up` as project Q (default Q = P) → login → the
#      conversation's first message must decrypt to "hello"
#   5. --restart-master-key (DA-D-2): `down`, `up` with a NEW random DATA_MASTER_KEY → the
#      backend must REFUSE to start with a master-key fingerprint mismatch (T11.2.4). Before
#      T11.2.4 it started and every read failed (500) — that is reported as FAIL. Then `up`
#      again with the original key (must be healthy).
#   6. erase the account (DELETE /account → 202, asynchronous erasure) → login must then fail (401)
#   PASS → rc 0; FAIL → rc 1 with the step and the ACTUAL reason; usage/safety errors → rc 2.
#
# Before T11.2.1, `--restart-project Q` other than P failed at step 4 (compose derived the
# volume from the project name: the red evidence of the ADR "Diagnosis"). The dev volume is
# now one fixed external volume, so the same run passes.
#
# Safety: runs the REAL docker-compose.yml plus scripts/restart_check.compose.yml, which swaps
# the external dev volume for a throwaway one (created here, removed at the end) and publishes
# only the API on 127.0.0.1:$RESTART_CHECK_API_PORT (default 18000; no DB port), so it can run
# while the development stack is up. Refuses the development projects (rag_ia, rag_app), any
# resolved development volume, an existing throwaway volume and a busy API port. Fresh random
# CSRF_SECRET / DATA_MASTER_KEY per run unless set.
# Removes both projects (containers, network, locally built images) and the throwaway volume
# at the end unless --keep.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${RESTART_CHECK_COMPOSE_FILE:-$ROOT/docker-compose.yml}"
OVERRIDE_FILE="$ROOT/scripts/restart_check.compose.yml"
export RESTART_CHECK_API_PORT="${RESTART_CHECK_API_PORT:-18000}"
API="http://127.0.0.1:$RESTART_CHECK_API_PORT"
DEV_PROJECTS=" rag_ia rag_app "
DEV_VOLUMES=" rag_ia_pgdata rag_app_pgdata "
UP_TIMEOUT="${RESTART_CHECK_UP_TIMEOUT:-300}"

project="secrag-rc" restart_project="" keep=0 master_key_step=0
while [ $# -gt 0 ]; do
  case "$1" in
    --project) project="${2:?}"; shift ;;
    --restart-project) restart_project="${2:?}"; shift ;;
    --restart-master-key) master_key_step=1 ;;
    --keep) keep=1 ;;
    -h | --help) sed -n '2,35p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
restart_project="${restart_project:-$project}"

say() { echo "[restart-check] $*"; }
refuse() { echo "[restart-check] REFUSED: $*" >&2; exit 2; }

for p in "$project" "$restart_project"; do
  [[ "$p" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || refuse "invalid project name '$p'"
  case "$DEV_PROJECTS" in *" $p "*) refuse "'$p' is a development project — never used here" ;; esac
done
[[ "${RESTART_CHECK_API_PORT:-}" =~ ^[0-9]+$ ]] || refuse "RESTART_CHECK_API_PORT must be a number"
case "$RESTART_CHECK_API_PORT" in
  5432 | 8000 | 3000 | 11434) refuse "port $RESTART_CHECK_API_PORT belongs to the development stack" ;;
esac
command -v docker >/dev/null || refuse "docker not found"
command -v curl >/dev/null || refuse "curl not found"
docker info >/dev/null 2>&1 || refuse "docker is not reachable (start Docker Desktop)"

compose() { local p="$1"; shift; docker compose -p "$p" -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" "$@"; }

rand() { python3 -c 'import secrets,sys; print(secrets.token_hex(int(sys.argv[1])))' "$1"; }
new_master_key() { python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'; }

RESTART_CHECK_VOLUME="${project}-pgdata-$(rand 4)"
export RESTART_CHECK_VOLUME
# CSRF_SECRET (T12.1.4): required by docker-compose.yml like DATA_MASTER_KEY --
# a fresh random one per run unless set, so `docker compose config` never refuses here.
export CSRF_SECRET="${CSRF_SECRET:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')}"
# CLIENT_IP_HMAC_KEYS (T12.1.6, DEBT-033/DA-12aC-1, 15-F-fix2): required with ENV=prod (this
# script's default below) since 12a-C's validate_api_settings change, AND unconditionally
# required by docker-compose.yml itself since 15-F-fix2 (both the backend and frontend
# services now use `:?`, like CSRF_SECRET) -- `docker compose config`/`up` interpolates every
# service's variables up front, so an unset value here would fail even though this script
# never starts the `frontend` service. Same throwaway-value pattern as CSRF_SECRET.
export CLIENT_IP_HMAC_KEYS="${CLIENT_IP_HMAC_KEYS:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')}"
# LOCKOUT_HMAC_SECRET (T12.4.2): required like CSRF_SECRET, else the backend
# refuses to start and every `up` step here fails.
export LOCKOUT_HMAC_SECRET="${LOCKOUT_HMAC_SECRET:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')}"
# SECRAG_APP_PASSWORD (T15.3.7/15-C2): required by docker-compose.yml's db-roles AND backend
# services since the backend now connects as secrag_app (least privilege), not the DB
# owner -- same throwaway-value-unless-set pattern as every secret above.
export SECRAG_APP_PASSWORD="${SECRAG_APP_PASSWORD:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')}"
export DATA_MASTER_KEY="${DATA_MASTER_KEY:-$(new_master_key)}"
export ENV="${ENV:-prod}"
# T15.9.1/15-G1-fix: AUTH_ALLOW_OPEN_SIGNUP is a dev-only flag (`dev_only_flag()`) that the
# backend's own start-up guard (`check_dev_only_flags`) REFUSES to start on at all with
# ENV=prod -- docker-compose.yml's own default (`${AUTH_ALLOW_OPEN_SIGNUP:-true}`, for the
# ordinary local dev flow) would otherwise apply here too and break step 2 ("up") outright,
# before step 3 ever runs. This script no longer needs open registration at all (step 3
# bootstraps through the admin CLI instead) -- explicitly false, never left to the
# dev-friendly default, so this is not a production bypass either.
export AUTH_ALLOW_OPEN_SIGNUP="${AUTH_ALLOW_OPEN_SIGNUP:-false}"
# T12.4.4: with this script's own ENV=prod default, REQUIRE_EMAIL_VERIFICATION also defaults
# to true (config.py). That no longer matters for step 3's account either way: the admin CLI
# (`rag_app.admin demo-account`, T12.4.11/DEC-007) creates it already `email_verified=True`,
# the same as the direct-SQL-update approach this comment used to describe before T12.4.10
# added the real-SMTP verify flow this fix now removes again (15-G1-fix).
original_key="$DATA_MASTER_KEY"

# resolved_volumes <project> [key]: the volume names compose resolves for that project (all,
# or only the volume declared as <key>, e.g. pgdata).
resolved_volumes() {
  local cfg
  cfg="$(compose "$1" config --format json)" || return 1
  python3 -c '
import json, sys
vols = json.load(sys.stdin).get("volumes", {})
keys = sys.argv[1:] or list(vols)
print(" ".join(vols.get(k, {}).get("name", "") for k in keys))' ${2:+"$2"} <<<"$cfg"
}

guard() {
  local p="$1" vols v
  [[ "$p" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || refuse "invalid project name '$p'"
  case "$DEV_PROJECTS" in *" $p "*) refuse "'$p' is a development project — never used here" ;; esac
  vols="$(resolved_volumes "$p")" || refuse "docker compose config failed for '$p'"
  for v in $vols; do
    case "$DEV_VOLUMES" in *" $v "*) refuse "project '$p' resolves to the development volume $v" ;; esac
  done
  case " $vols " in
    *" $RESTART_CHECK_VOLUME "*) ;;
    *) refuse "project '$p' does not use the throwaway volume $RESTART_CHECK_VOLUME" ;;
  esac
}

# DA-D-7: nothing may already answer on the API port — a native uvicorn on WSL's
# 127.0.0.1 would otherwise receive the throwaway account (and write it to ITS database).
port_busy() {
  ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "(^|[:.])$RESTART_CHECK_API_PORT\$" && return 0
  curl -s -m 3 -o /dev/null "$API/health" 2>/dev/null
}

guard "$project"
[ "$restart_project" = "$project" ] || guard "$restart_project"
if docker volume inspect "$RESTART_CHECK_VOLUME" >/dev/null 2>&1; then
  refuse "volume $RESTART_CHECK_VOLUME already exists — not a fresh throwaway volume"
fi
if port_busy; then
  refuse "something already listens/answers on 127.0.0.1:$RESTART_CHECK_API_PORT — stop it (or set RESTART_CHECK_API_PORT)"
fi

volume_created=0
teardown() {
  local rc=$?
  trap '' INT TERM
  [ -n "${COOKIE_DIR:-}" ] && rm -rf "$COOKIE_DIR" 2>/dev/null
  if [ "$keep" = 1 ]; then
    say "--keep: left projects $project/$restart_project and volume $RESTART_CHECK_VOLUME"
  else
    say "teardown: down -v --rmi local (projects $project, $restart_project) + volume $RESTART_CHECK_VOLUME"
    compose "$project" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    [ "$restart_project" = "$project" ] \
      || compose "$restart_project" down -v --rmi local --remove-orphans >/dev/null 2>&1 || true
    if [ "$volume_created" = 1 ]; then
      docker volume rm "$RESTART_CHECK_VOLUME" >/dev/null 2>&1 \
        || say "WARNING: could not remove volume $RESTART_CHECK_VOLUME (docker volume rm $RESTART_CHECK_VOLUME)"
    fi
  fi
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

fail() {
  say "step: $1"
  echo "RESTART CHECK: FAIL — $2"
  exit 1
}

docker volume create --label secrag.volume=restart-check "$RESTART_CHECK_VOLUME" >/dev/null
volume_created=1
say "throwaway volume $RESTART_CHECK_VOLUME; API on $API"

# backend_state <project>: running / exited / … of the backend container ("" if none)
backend_state() { compose "$1" ps -a --format '{{.State}}' backend 2>/dev/null | head -n1; }

# up <project>: 0 healthy; 3 the backend exited (its last logs in $UP_LOGS).
UP_LOGS=""
up() {
  local p="$1" _ state
  say "compose -p $p up (db, db-roles, migrate, backend)"
  if ! compose "$p" up -d --build --quiet-pull backend >/dev/null 2>&1; then
    UP_LOGS="$(compose "$p" logs --no-color --tail 40 migrate backend 2>&1 || true)"
    state="$(backend_state "$p")"
    [ "$state" = exited ] && return 3
    fail "start $p" "docker compose up failed for project $p (backend state: ${state:-none}); last logs: $(tail -n 5 <<<"$UP_LOGS" | tr '\n' ' ')"
  fi
  for _ in $(seq 1 "$((UP_TIMEOUT / 2))"); do
    curl -fsS -m 3 "$API/health" >/dev/null 2>&1 && return 0
    state="$(backend_state "$p")"
    if [ "$state" = exited ] || [ "$state" = dead ]; then
      UP_LOGS="$(compose "$p" logs --no-color --tail 40 backend 2>&1 || true)"
      return 3
    fi
    sleep 2
  done
  fail "start $p" "backend of project $p not healthy after ${UP_TIMEOUT} s (state: $(backend_state "$p"))"
}

db_sql() { compose "$1" exec -T db psql -U rag -d rag -X -tAc "$2"; }

# Cookie-based auth (T12.4.10, "no Bearer anywhere"): curl's own `-b`/`-c` cookie-jar engine
# enforces a cookie's Secure flag against the ACTUAL connection scheme, so it would refuse to
# resend the (Secure) session/CSRF cookies `set_session_cookie`/`set_csrf_cookie` issue over
# this script's plain http:// API. Cookies are instead captured by hand from each response's
# Set-Cookie headers (same idea as backend/tests/test_log_hygiene.py's `_Server.
# last_set_cookie`) and resent as an explicit `Cookie:`/`X-CSRF-Token:` header -- nothing but
# a compliant jar's OWN policy enforces Secure; a throwaway loopback-only script copying the
# value itself is not a real-world downgrade (production only ever serves this cookie over
# HTTPS, through the BFF).
#
# State lives in two FILES, not bash variables: every call site below reads `http()`'s body/
# status via `res="$(http ...)"`, a command substitution that runs `http` in a SUBSHELL --
# any plain variable it set would be lost the instant that subshell exits. A file write made
# inside that same subshell, by contrast, is a real filesystem change and IS still visible to
# the next `http()` call (found running this for real: the naive plain-variable version always
# left $COOKIE_SESSION empty in the calling scope).
COOKIE_DIR="$(mktemp -d)"
SESSION_COOKIE_FILE="$COOKIE_DIR/session"
CSRF_COOKIE_FILE="$COOKIE_DIR/csrf"
# Same FILE-not-variable reasoning as the cookie files above -- `totp_code_fresh` below is
# always called as `x="$(totp_code_fresh ...)"`, a command substitution subshell, so a plain
# variable it set would never be visible to the NEXT call either.
LAST_TOTP_STEP_FILE="$COOKIE_DIR/last_totp_step"
: >"$SESSION_COOKIE_FILE"
: >"$CSRF_COOKIE_FILE"
: >"$LAST_TOTP_STEP_FILE"
_absorb_set_cookie() {  # <raw "Set-Cookie: name=value; ..." header line>
  local rest name value
  rest="$(sed -E 's/^[Ss][Ee][Tt]-[Cc][Oo][Oo][Kk][Ii][Ee]: *//' <<<"$1")"
  name="${rest%%=*}"
  value="${rest#*=}"; value="${value%%;*}"
  case "$name" in
    __Host-secrag_session) printf '%s' "$value" >"$SESSION_COOKIE_FILE" ;;
    __Host-secrag_csrf) printf '%s' "$value" >"$CSRF_COOKIE_FILE" ;;
  esac
}

# http <method> <path> [json body] → "<body>\n<status>"
http() {
  local headers_file response line session csrf
  local extra=()
  headers_file="$(mktemp)"
  [ -z "${3:-}" ] || extra+=(--data "$3")
  session="$(cat "$SESSION_COOKIE_FILE")"
  csrf="$(cat "$CSRF_COOKIE_FILE")"
  if [ -n "$session" ]; then
    local cookie="__Host-secrag_session=$session"
    [ -z "$csrf" ] || cookie="$cookie; __Host-secrag_csrf=$csrf"
    extra+=(-H "Cookie: $cookie")
  fi
  [ -z "$csrf" ] || extra+=(-H "X-CSRF-Token: $csrf")
  response="$(curl -sS -D "$headers_file" -o - -w '\n%{http_code}' -X "$1" "${extra[@]}" \
    -H 'Content-Type: application/json' "$API$2")"
  while IFS= read -r line; do
    _absorb_set_cookie "$line"
  done < <(grep -i '^set-cookie:' "$headers_file" || true)
  rm -f "$headers_file"
  echo "$response"
}
status_of() { tail -n1 <<<"$1"; }
body_of() { sed '$d' <<<"$1"; }
json_get() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
json_get_bool() { python3 -c 'import json,sys; print(bool(json.load(sys.stdin).get(sys.argv[1], False)))' "$1"; }

# T15.24.1 fix round 1 (ASVS V6.3.3, DEC-156 Q1, no exemption): login() now forces every
# account through an MFA step before a session is fully usable -- this script's own
# bootstrapped account is no exception. `totp_code_fresh` computes a real RFC 6238 code from
# the account's own secret INSIDE the backend container (`compose exec`, the one place
# `pyotp` -- a backend dependency, not installed in this script's bare host `python3` -- is
# already guaranteed present), the same primitive `frontend/e2e/totp.ts` uses for Playwright.
#
# It first waits out the rest of the CURRENT 30s step whenever it is the same step
# `$LAST_TOTP_STEP_FILE` already names (every earlier call this script made). `claim_totp_
# step` (mfa.py) atomically refuses a code whose step is not STRICTLY newer than the last one
# this account already claimed -- a real replay guard, never weakened here. The wall-clock
# race this fixes is this script's OWN: enrolling MFA and then logging in again (after a
# restart cycle that can finish in well under 30s) used to compute two codes for the SAME
# step, the second one correctly refused as a replay.
#
# The step index AND the code are derived from the SAME timestamp inside ONE python call --
# never a separate `date` call for the step and a separate pyotp `.now()` call for the code
# (an earlier version of this fix did exactly that, and a real 30s boundary landing between
# the two calls could desync which step this script RECORDS as used from the step the code
# it actually sends corresponds to). `pyotp.TOTP(...).at(step * 30)` computes the code for
# the EXACT step just read, not "whatever `.now()` reads a moment later".
#
# The last step claimed is read from/written to `$LAST_TOTP_STEP_FILE` (never a plain
# variable -- every call site reads this function's result via `x="$(totp_code_fresh ...)"`,
# a command-substitution subshell, so a variable assignment inside it never survives to the
# next call, same reasoning as the cookie files above).
totp_code_fresh() {  # <project> <secret>
  local last target out
  last="$(cat "$LAST_TOTP_STEP_FILE" 2>/dev/null || true)"
  if [ -n "$last" ]; then
    target=$(( (last + 1) * 30 ))
    while [ "$(date +%s)" -lt "$target" ]; do sleep 1; done
  fi
  out="$(compose "$1" exec -T backend python -c '
import sys, time
import pyotp
step = int(time.time() // 30)
print(step)
print(pyotp.TOTP(sys.argv[1]).at(step * 30))
' "$2")"
  printf '%s' "$(head -n1 <<<"$out")" >"$LAST_TOTP_STEP_FILE"
  tail -n1 <<<"$out"
}

# complete_login_mfa <project> <login_res>: given `http POST /auth/login`'s own "<body>\n
# <status>" pair, finishes the login-MFA step if the account already has MFA enabled
# (`mfa_required: true` -- true for every login AFTER the first, once MFA_SECRET below is
# set) and returns the resulting "<body>\n<status>" in its place; returns the ORIGINAL pair
# unchanged on anything else (non-200, or a first-ever login that instead needs the
# enrolment flow below, which the step-3 code handles directly). Never used before
# MFA_SECRET exists.
complete_login_mfa() {
  local project="$1" res="$2" body required code
  [ "$(status_of "$res")" = 200 ] || { echo "$res"; return; }
  body="$(body_of "$res")"
  required="$(json_get_bool mfa_required <<<"$body")"
  [ "$required" = True ] || { echo "$res"; return; }
  code="$(totp_code_fresh "$project" "$MFA_SECRET")"
  http POST /auth/login/mfa "{\"code\": \"$code\"}"
}

email="restart-check-$(rand 6)@example.com"

# --- 1. the backend image alone never migrates (T11.2.5) ---------------------------------
say "compose -p $project up db; backend image alone, without migrate"
compose "$project" up -d --wait --quiet-pull db >/dev/null 2>&1 || fail "start db" "the db service did not become healthy"
compose "$project" build --quiet backend migrate >/dev/null 2>&1 || fail "build" "docker compose build failed"
# Today it exits at once (its start-up check finds no schema); a backend that kept serving is
# stopped after 45 s. Either way the database must still be unmigrated.
rc=0
timeout -k 10 45 docker compose -p "$project" -f "$COMPOSE_FILE" -f "$OVERRIDE_FILE" \
  run --rm --no-deps -T backend >/dev/null 2>&1 || rc=$?
compose "$project" rm -fsv backend >/dev/null 2>&1 || true
av="$(db_sql "$project" "SELECT to_regclass('public.alembic_version') IS NOT NULL")"
[ "$av" = f ] || fail "backend alone" "the backend image migrated the database (alembic_version exists)"
case "$rc" in
  124 | 137) say "backend image alone: still serving after 45 s (stopped); database left unmigrated" ;;
  *) say "backend image alone: exited rc $rc; database left unmigrated (no alembic_version)" ;;
esac

# --- 2. up: migrate one-shot, then the backend ---------------------------------------------
up "$project" || fail "start $project" "the backend exited: $(tail -n 3 <<<"$UP_LOGS" | tr '\n' ' ')"
migrate_state="$(compose "$project" ps -a --format '{{.State}} {{.ExitCode}}' migrate | head -n1)"
[ "$migrate_state" = "exited 0" ] || fail "migrate" "the migrate one-shot did not exit 0 ($migrate_state)"
head="$(db_sql "$project" "SELECT version_num FROM alembic_version")"
say "migrate one-shot: exited 0, alembic $head"

# --- 3. account (admin-bootstrap CLI, T15.9.2/15-G1-fix) + one encrypted message -----------
# AUTH_MODE closed signup (15-G1) refuses POST /auth/register unconditionally, in every
# mode, with no ENV=prod-safe escape hatch (AUTH_ALLOW_OPEN_SIGNUP is a dev-only flag --
# refused outright above). This dedicated throwaway account is instead bootstrapped with the
# SAME CLI built for the demo-account need (`rag_app.admin demo-account`,
# T12.4.11/DEC-007), run inside the backend container (`compose exec`) -- already
# `email_verified=True`, so this also drops the old register → Mailpit-verify dance
# entirely (that real-SMTP coverage lives in the security-suite's own email tests, not here;
# this step only checks that data survives a restart).
bootstrap_out="$(compose "$project" exec -T backend python -m rag_app.admin demo-account --email "$email")" \
  || fail "bootstrap account" "rag_app.admin demo-account exited non-zero: $bootstrap_out"
say "bootstrapped a dedicated throwaway account via rag_app.admin demo-account"
password="$(sed -n 's/^password (shown once, never logged -- copy it now): //p' <<<"$bootstrap_out")"
[ -n "$password" ] \
  || fail "bootstrap account" "could not read the generated password from: $bootstrap_out"
creds="{\"email\": \"$email\", \"password\": \"$password\"}"
# T12.4.10 ("no Bearer anywhere"): login sets the session/CSRF cookies http() tracks --
# every later call authenticates with them, never an Authorization header.
res="$(http POST /auth/login "$creds")"
[ "$(status_of "$res")" = 200 ] || fail "register" "HTTP $(status_of "$res") on /auth/login right after bootstrap"
[ -s "$SESSION_COOKIE_FILE" ] || fail "register" "login did not set the session cookie"

# T15.24.1 fix round 1: a brand-new account (just bootstrapped, no UserMfa row) is forced
# through enrolment before any other route works (ASVS V6.3.3, DEC-156 Q1 -- no exemption,
# demo accounts included). Complete it the same way a real first login would: enrol, confirm
# with a real code (computed inside the backend container, see `totp_code_fresh` above).
# `/account/mfa/confirm` also satisfies THIS session's own login-MFA proof (auth.py's
# `mfa_confirm`) -- no separate `/auth/login/mfa` call needed for this first login.
mfa_enrollment_required="$(json_get_bool mfa_enrollment_required <<<"$(body_of "$res")")"
[ "$mfa_enrollment_required" = True ] \
  || fail "register" "expected mfa_enrollment_required=true on a brand-new account's login"
res="$(http POST /account/mfa/enroll "{\"current_password\": \"$password\"}")"
[ "$(status_of "$res")" = 200 ] || fail "mfa enrol" "HTTP $(status_of "$res") on /account/mfa/enroll"
MFA_SECRET="$(json_get secret <<<"$(body_of "$res")")"
mfa_code="$(totp_code_fresh "$project" "$MFA_SECRET")"
res="$(http POST /account/mfa/confirm "{\"current_password\": \"$password\", \"code\": \"$mfa_code\"}")"
[ "$(status_of "$res")" = 200 ] || fail "mfa confirm" "HTTP $(status_of "$res") on /account/mfa/confirm"
say "forced-enrolment MFA completed for the dedicated account"

session="$(cat "$SESSION_COOKIE_FILE")"
csrf="$(cat "$CSRF_COOKIE_FILE")"
stream="$(curl -sS -N -X POST -H "Cookie: __Host-secrag_session=$session; __Host-secrag_csrf=$csrf" \
            -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
            --data '{"question": "hello"}' "$API/chat/stream")"
conv="$(python3 -c '
import json, sys
for line in sys.stdin.read().splitlines():
    if line.startswith("data:"):
        event = json.loads(line[5:])
        if event.get("type") == "done":
            print(event["conversation_id"])
' <<<"$stream")"
[ -n "$conv" ] || fail "conversation" "no 'done' event with a conversation id from /chat/stream"
say "conversation created (one encrypted user message)"

# login_and_read <step> <project>: login with the account (cookie, no Bearer), complete the
# login-MFA step (T15.24.1 fix round 1 -- MFA is already enabled on this account since step
# 3, so this always needs /auth/login/mfa, never the enrolment flow again), read the
# conversation, decrypt check. <project> is whichever compose project currently answers on
# $API (`totp_code_fresh`'s own `compose exec` target).
login_and_read() {
  local step="$1" proj="$2" res first
  res="$(http POST /auth/login "$creds")"
  if [ "$(status_of "$res")" != 200 ]; then
    if [ "$(status_of "$res")" = 401 ] && [ "$vol_before" != "$vol_after" ]; then
      fail "$step" "HTTP 401 on /auth/login — the account is gone: the restarted stack runs on \
volume $vol_after, the data was written to $vol_before (a project-derived volume name)"
    fi
    fail "$step" "FAIL (unexpected): HTTP $(status_of "$res") on /auth/login (volume $vol_before → $vol_after)"
  fi
  res="$(complete_login_mfa "$proj" "$res")"
  [ "$(status_of "$res")" = 200 ] \
    || fail "$step" "HTTP $(status_of "$res") on /auth/login/mfa after the restart"
  res="$(http GET "/conversations/$conv")"
  [ "$(status_of "$res")" = 200 ] \
    || fail "$step" "HTTP $(status_of "$res") reading the conversation after the restart (logged in fine: \
the data is there but cannot be read — e.g. another DATA_MASTER_KEY)"
  first="$(body_of "$res" | python3 -c 'import json,sys; print(json.load(sys.stdin)["messages"][0]["content"])')"
  [ "$first" = hello ] || fail "$step" "the stored message did not decrypt to the original text"
}

# --- 4. restart (volumes kept), possibly as another project -------------------------------------
vol_before="$(resolved_volumes "$project" pgdata)"
say "restart: compose -p $project down (volumes kept)"
compose "$project" down >/dev/null 2>&1
up "$restart_project" || fail "restart $restart_project" "the backend exited: $(tail -n 3 <<<"$UP_LOGS" | tr '\n' ' ')"
vol_after="$(resolved_volumes "$restart_project" pgdata)"
login_and_read "login + read after restart" "$restart_project"
say "login + decrypted read OK after the restart (project $project → $restart_project, volume $vol_after)"

# --- 5. a changed master key must refuse to start (DA-D-2, T11.2.4) -------------------------------
if [ "$master_key_step" = 1 ]; then
  say "restart with a NEW random DATA_MASTER_KEY (expected: refused, fingerprint mismatch)"
  compose "$restart_project" down >/dev/null 2>&1
  DATA_MASTER_KEY="$(new_master_key)"
  export DATA_MASTER_KEY
  if up "$restart_project"; then
    res="$(http POST /auth/login "$creds")"
    code="-"
    if [ "$(status_of "$res")" = 200 ]; then
      code="$(status_of "$(http GET "/conversations/$conv")")"
    fi
    fail "restart with another master key" "the API STARTED with a different DATA_MASTER_KEY (login \
HTTP $(status_of "$res"), read HTTP $code): no fingerprint check — the data is silently unreadable"
  fi
  grep -q "does not match the master-key fingerprint" <<<"$UP_LOGS" \
    || fail "restart with another master key" "the backend exited, but not for a fingerprint \
mismatch: $(grep -m1 -E 'Error|error' <<<"$UP_LOGS" | cut -c1-200)"
  say "refused to start: master-key fingerprint mismatch (as expected)"
  compose "$restart_project" down >/dev/null 2>&1
  DATA_MASTER_KEY="$original_key"
  export DATA_MASTER_KEY
  up "$restart_project" || fail "restart with the original key" "the backend exited: $(tail -n 3 <<<"$UP_LOGS" | tr '\n' ' ')"
  login_and_read "login + read with the original key" "$restart_project"
  say "original key: starts again, data readable"
fi

# --- 6. erase the dedicated account ------------------------------------------------------
res="$(http DELETE /account)"
[ "$(status_of "$res")" = 202 ] || fail "erase" "HTTP $(status_of "$res") on DELETE /account"
res="$(http POST /auth/login "$creds")"
[ "$(status_of "$res")" = 401 ] || fail "erase" "login still works after DELETE /account (HTTP $(status_of "$res"))"
say "dedicated account erased (login refused afterwards)"

echo "RESTART CHECK: PASS"
