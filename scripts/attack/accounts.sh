#!/usr/bin/env bash
# scripts/attack/accounts.sh create|erase <base_url>
#
# Creates/erases the lab's two test accounts: `attack-lab-user` (plain user, self-registered
# through `/auth/register` -- the real signup path) and `attack-lab-admin` (DEC-156: every
# account needs MFA at login, and `role='admin'` can only ever be written by
# `python -m rag_app.admin` -- the SAME CLI path the gate's own `e2e_seed_admin.py` uses, never
# a plain register call, which can never create a role other than `user`). Both accounts then
# enrol TOTP through `/account/mfa/enroll` + `/account/mfa/confirm` (the real HTTP path a user
# has), BEFORE any scan starts (`campaign.sh` calls `accounts.sh create` first). The TOTP seed
# and recovery codes are written only to the per-run results directory (`$creds_file`, `0600`,
# never committed, never printed to a shared log, RoE §5).
#
# `erase` calls the same self-service account deletion a real user has (never a DB DELETE), so
# the run leaves no residue the purger has to clean up later either.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

ACCOUNTS_PASSWORD_LENGTH=24
# The admin account is created through the backend container running inside the SAME compose
# project as the target (`security-lab/compose.attack.yml`) -- `python -m rag_app.admin` needs
# DATABASE_URL, which only exists inside that container's own environment, never on the host
# running this wrapper.
ATTACK_COMPOSE_PROJECT="${ATTACK_COMPOSE_PROJECT:-secrag-attack}"
ATTACK_COMPOSE_FILE="${ATTACK_COMPOSE_FILE:-$(cd ../../security-lab 2>/dev/null && pwd)/compose.attack.yml}"
ATTACK_ADMIN_SERVICE="${ATTACK_ADMIN_SERVICE:-backend}"

action="${1:?usage: accounts.sh create|erase <base_url>}"
base_url="${2:?usage: accounts.sh create|erase <base_url>}"

attack_roe_guard "$base_url"
run_dir="$(attack_run_dir)"
attack_kill_switch_check "$run_dir"

creds_file="$run_dir/accounts.env"

accounts_password() {
  # One throwaway password per account per run, never echoed to the terminal/log, never
  # DATA_MASTER_KEY-derived — plain local /dev/urandom is enough for a throwaway test account.
  # `head -c` closing its input early makes `tr` exit via SIGPIPE (128+13=141); under
  # `pipefail` that would otherwise fail the whole pipeline even though the output is correct,
  # so the trailing `|| true` neutralises only that expected SIGPIPE.
  LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "$ACCOUNTS_PASSWORD_LENGTH" || true
}

# attack_csrf_from_jar <cookie_jar> <cookie_name> — the CSRF cookie
# (`__Host-secrag_csrf`) is deliberately readable (not HttpOnly, rag_app.csrf's module
# docstring) so client-side JS can echo it in the X-CSRF-Token header; a curl cookie jar is a
# tab-separated Netscape-format file, field 6 = name, field 7 = value.
attack_csrf_from_jar() {
  local cookie_jar="$1" name="$2"
  # `|| true`: a DRY_RUN login never actually writes $cookie_jar -- awk's "no such file"
  # exit code must never trip `set -e` here, same reasoning as accounts_password's own
  # trailing `|| true` above (an expected non-zero exit from a dry-run path, not a real error).
  awk -F'\t' -v n="$name" '$6==n{v=$7} END{print v}' "$cookie_jar" 2>/dev/null || true
}

# attack_totp_code <base32_secret> — RFC 6238 TOTP, 6 digits/30 s/SHA1 (pyotp's own
# defaults, which is what `mfa_service.generate_totp_secret`/`provisioning_uri` use
# server-side) — stdlib only, no pyotp install needed on the host running this wrapper.
attack_totp_code() {
  local secret="$1"
  python3 - "$secret" <<'PY'
import base64
import hmac
import hashlib
import struct
import sys
import time

secret = sys.argv[1].strip().upper()
secret += "=" * ((8 - len(secret) % 8) % 8)
key = base64.b32decode(secret)
counter = int(time.time() // 30)
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
print(f"{code:06d}")
PY
}

attack_create_account() {
  local email="$1" role="$2" password
  password="$(accounts_password)"
  attack_maybe_run "register $role" \
    curl -sS -X POST "$base_url/auth/register" \
    -H 'Content-Type: application/json' \
    --data-binary @- <<EOF
{"email": "$email", "password": "$password"}
EOF
  printf '%s_PASSWORD=%s\n' "${role^^}" "$password" >>"$creds_file"
  chmod 600 "$creds_file"
}

# attack_create_admin_account <email> — T22: the ONLY code path that ever writes
# role='admin' (backend/src/rag_app/admin.py's own module docstring) -- the password is piped
# on stdin (twice: password + confirmation), NEVER a command-line argument or environment
# variable (getpass falls back to reading a stdin line when it is not a tty, with a warning;
# this is the documented, scripted use of that CLI, not a workaround).
attack_create_admin_account() {
  local email="$1" password
  password="$(accounts_password)"
  printf '%s\n%s\n' "$password" "$password" | attack_maybe_run "admin create (python -m rag_app.admin)" \
    docker compose -p "$ATTACK_COMPOSE_PROJECT" -f "$ATTACK_COMPOSE_FILE" exec -T "$ATTACK_ADMIN_SERVICE" \
    python -m rag_app.admin create --email "$email"
  printf 'ADMIN_PASSWORD=%s\n' "$password" >>"$creds_file"
  chmod 600 "$creds_file"
}

# attack_enrol_mfa <email> <role> — DEC-156 (MFA for everyone): logs in, enrols TOTP
# (`/account/mfa/enroll`), computes the current code from the returned secret and confirms it
# (`/account/mfa/confirm`) -- the real two-step path a user takes, never a DB shortcut. The
# secret and recovery codes are appended to `$creds_file` (0600) only; never echoed/logged.
attack_enrol_mfa() {
  local email="$1" role="$2" password cookie_jar csrf enroll_response secret code
  password="$(grep "^${role^^}_PASSWORD=" "$creds_file" | cut -d= -f2-)"
  cookie_jar="$run_dir/${role}.mfa.cookies"
  attack_maybe_run "login $role (for MFA enrolment)" \
    curl -sS -c "$cookie_jar" -X POST "$base_url/auth/login" \
    -H 'Content-Type: application/json' \
    --data-binary @- <<EOF
{"email": "$email", "password": "$password"}
EOF
  csrf="$(attack_csrf_from_jar "$cookie_jar" "__Host-secrag_csrf")"
  enroll_response="$(attack_maybe_run "mfa enroll $role" \
    curl -sS -b "$cookie_jar" -X POST "$base_url/account/mfa/enroll" \
    -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" --data '{}')"
  # DRY_RUN prints the command itself, not JSON -- this parse then yields no secret, so the
  # confirm step below is correctly skipped too (nothing runs for real).
  secret="$(printf '%s' "$enroll_response" | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin)["secret"])
except Exception:
    pass
')"
  if [[ -n "$secret" ]]; then
    code="$(attack_totp_code "$secret")"
    attack_maybe_run "mfa confirm $role" \
      curl -sS -b "$cookie_jar" -X POST "$base_url/account/mfa/confirm" \
      -H 'Content-Type: application/json' -H "X-CSRF-Token: $csrf" \
      --data "{\"code\": \"$code\"}" >/dev/null
    printf '%s_TOTP_SECRET=%s\n' "${role^^}" "$secret" >>"$creds_file"
    chmod 600 "$creds_file"
  fi
  rm -f "$cookie_jar"
}

attack_erase_account() {
  # Self-service DELETE /account (same route a real user has) — needs that account's own
  # session cookie AND CSRF token (the route is CSRF-protected, `require_csrf` in
  # `rag_app.api.auth.delete_account`), obtained by logging in with the password accounts.sh
  # wrote to $creds_file at create time; the cookie jar lives only under the per-run results
  # directory.
  local email="$1" role="$2" password cookie_jar csrf
  password="$(grep "^${role^^}_PASSWORD=" "$creds_file" | cut -d= -f2-)"
  cookie_jar="$run_dir/${role}.cookies"
  attack_maybe_run "login $role (for erasure)" \
    curl -sS -c "$cookie_jar" -X POST "$base_url/auth/login" \
    -H 'Content-Type: application/json' \
    --data-binary @- <<EOF
{"email": "$email", "password": "$password"}
EOF
  csrf="$(attack_csrf_from_jar "$cookie_jar" "__Host-secrag_csrf")"
  attack_maybe_run "erase $role" \
    curl -sS -b "$cookie_jar" -H "X-CSRF-Token: $csrf" -X DELETE "$base_url/account"
  rm -f "$cookie_jar"
}

case "$action" in
  create)
    attack_create_account "attack-lab-user@secrag-attack.invalid" user
    attack_enrol_mfa "attack-lab-user@secrag-attack.invalid" user
    attack_create_admin_account "attack-lab-admin@secrag-attack.invalid"
    attack_enrol_mfa "attack-lab-admin@secrag-attack.invalid" admin
    printf 'credentials written to %s (never committed, RoE §5)\n' "$creds_file"
    ;;
  erase)
    attack_erase_account "attack-lab-user@secrag-attack.invalid" user
    attack_erase_account "attack-lab-admin@secrag-attack.invalid" admin
    rm -f "$creds_file"
    ;;
  *)
    echo "scripts/attack/accounts.sh: unknown action '$action' (want create|erase)" >&2
    exit 1
    ;;
esac
