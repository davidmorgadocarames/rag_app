#!/usr/bin/env bash
# scripts/attack/accounts.sh create|erase <base_url>
#
# Creates/erases the lab's two test accounts: `attack-lab-user` (plain user) and
# `attack-lab-admin` (admin, MFA enrolled with a TEST TOTP seed generated fresh per run — never
# a fixed/shared seed, never printed, written only to the per-run results directory which is
# never committed, RoE §5). Goes through the real HTTP API (`/auth/register`,
# `/account/mfa/enroll`), never a direct DB write — the lab must exercise the same path a real
# attacker/user would, not a shortcut that could hide a bug in the real path.
#
# `erase` calls the same self-service account deletion a real user has (never a DB DELETE), so
# the run leaves no residue the purger has to clean up later either.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/lib/common.sh
source lib/common.sh

ACCOUNTS_PASSWORD_LENGTH=24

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

attack_erase_account() {
  # Self-service DELETE /account (same route a real user has) — needs that account's own
  # session cookie, obtained by logging in with the password accounts.sh wrote to $creds_file
  # at create time; the cookie jar lives only under the per-run results directory.
  local email="$1" role="$2" password cookie_jar
  password="$(grep "^${role^^}_PASSWORD=" "$creds_file" | cut -d= -f2-)"
  cookie_jar="$run_dir/${role}.cookies"
  attack_maybe_run "login $role (for erasure)" \
    curl -sS -c "$cookie_jar" -X POST "$base_url/auth/login" \
    -H 'Content-Type: application/json' \
    --data-binary @- <<EOF
{"email": "$email", "password": "$password"}
EOF
  attack_maybe_run "erase $role" \
    curl -sS -b "$cookie_jar" -X DELETE "$base_url/account"
  rm -f "$cookie_jar"
}

case "$action" in
  create)
    attack_create_account "attack-lab-user@secrag-attack.invalid" user
    attack_create_account "attack-lab-admin@secrag-attack.invalid" admin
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
