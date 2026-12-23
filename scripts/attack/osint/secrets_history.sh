#!/usr/bin/env bash
# scripts/attack/osint/secrets_history.sh [repo_root] — T22.0.5: run BOTH gitleaks and
# trufflehog over the full git history (not just the working tree) of the given repo
# (default: this script's repo). Two scanners, two different detector catalogues (gitleaks'
# own regex/entropy rules + allowlists in .gitleaks.toml vs trufflehog's 700+ credential-shape
# detectors) — a hit in one that the other misses is exactly the point of running both.
#
# gitleaks' full-history scan ALREADY runs on every gate (scripts/gate.sh step `gitleaks`,
# `gitleaks git --redact --no-banner .` via pre-commit, pinned to the SAME v8.30.1 release as
# .pre-commit-config.yaml / .github/workflows/ci.yml). This script reuses that exact
# checksum-verified binary pin (download+sha256, not `latest`, not a floating Docker tag) so a
# one-off OSINT run always matches what the gate already enforces, and adds trufflehog on top
# (not part of the gate), itself pinned and checksum-verified the same way.
#
# Never verifies a credential (trufflehog --no-verification): a live, working secret is never
# an output of this script — DO NOT remove that flag. If a human reviewer later decides a hit
# looks like a REAL live secret, the rule is: stop, do not try to use or verify it, flag it
# for rotation (see docs/security/OSINT_CHECKLIST.md).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=scripts/attack/osint/lib/common.sh
source lib/common.sh

REPO_ROOT="${1:-$(cd ../../.. && pwd)}"

GITLEAKS_VERSION="8.30.1"
# Same pin as .pre-commit-config.yaml's gitleaks `rev:` and
# .github/workflows/ci.yml's GITLEAKS_VERSION/GITLEAKS_SHA256 (F109) -- keep all three in sync.
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"

TRUFFLEHOG_VERSION="3.100.2"
# Resolved 2026-12-22 from the upstream release's own
# trufflehog_3.100.2_checksums.txt (https://github.com/trufflesecurity/trufflehog/releases/
# download/v3.100.2/trufflehog_3.100.2_checksums.txt) -- not independently invented.
TRUFFLEHOG_SHA256="95768c11ecada399e88df145e9ea00fee3a83f473a63498892b492b168b06ee6"
TRUFFLEHOG_URL="https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz"

gitleaks_dir="$(osint_tool_cache_dir gitleaks "$GITLEAKS_VERSION")"
trufflehog_dir="$(osint_tool_cache_dir trufflehog "$TRUFFLEHOG_VERSION")"

osint_fetch_pinned "$GITLEAKS_URL" "$GITLEAKS_SHA256" "$gitleaks_dir/gitleaks.tar.gz"
tar -xzf "$gitleaks_dir/gitleaks.tar.gz" -C "$gitleaks_dir" gitleaks
chmod +x "$gitleaks_dir/gitleaks"

osint_fetch_pinned "$TRUFFLEHOG_URL" "$TRUFFLEHOG_SHA256" "$trufflehog_dir/trufflehog.tar.gz"
tar -xzf "$trufflehog_dir/trufflehog.tar.gz" -C "$trufflehog_dir" trufflehog
chmod +x "$trufflehog_dir/trufflehog"

run_dir="$(osint_run_dir)"

echo "gitleaks ${GITLEAKS_VERSION}: scanning $REPO_ROOT full history -> $run_dir/gitleaks-history.json"
# gitleaks exits 1 when it finds a leak -- that is a REPORT to triage, not a script failure.
# Any OTHER non-zero exit (binary crash, bad args, bad repo) is a real error and must stop
# this script loudly: a swallowed crash must never read back as "0 findings"
# (DA-22-osint-ti-2) -- so `|| echo 0` is gone, and only exit codes 0/1 are tolerated here.
gitleaks_rc=0
"$gitleaks_dir/gitleaks" git --redact --no-banner --report-format json \
  --report-path "$run_dir/gitleaks-history.json" "$REPO_ROOT" || gitleaks_rc=$?
if [[ "$gitleaks_rc" != 0 && "$gitleaks_rc" != 1 ]]; then
  echo "ERROR: gitleaks exited $gitleaks_rc (expected 0 = no leaks, 1 = leaks found)" >&2
  exit 1
fi
[[ -f "$run_dir/gitleaks-history.json" ]] || { echo "ERROR: gitleaks produced no report file" >&2; exit 1; }
gitleaks_count="$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$run_dir/gitleaks-history.json")" \
  || { echo "ERROR: gitleaks report is not valid/parseable JSON" >&2; exit 1; }

echo "trufflehog ${TRUFFLEHOG_VERSION}: scanning $REPO_ROOT full history (--no-verification) -> $run_dir/trufflehog-history.json"
# trufflehog's exit code (unlike gitleaks') does NOT signal "findings present" -- it is 0 on
# a normal scan regardless of finding count, non-zero only on a real error. So any non-zero
# exit here is always an error, never a "0 findings" fallback (DA-22-osint-ti-2).
trufflehog_rc=0
"$trufflehog_dir/trufflehog" git "file://$REPO_ROOT" --no-verification --json \
  > "$run_dir/trufflehog-history.json" 2> "$run_dir/trufflehog.log" || trufflehog_rc=$?
if [[ "$trufflehog_rc" != 0 ]]; then
  echo "ERROR: trufflehog exited $trufflehog_rc -- see $run_dir/trufflehog.log" >&2
  exit 1
fi
[[ -f "$run_dir/trufflehog-history.json" ]] || { echo "ERROR: trufflehog produced no report file" >&2; exit 1; }

# DA-22-osint-ti-1: trufflehog's JSON (unlike gitleaks' --redact) keeps the full unredacted
# secret in Raw/RawV2/SecretParts (and, for some detectors, StructuredData) -- strip those
# fields from the report before it is ever read back, and tighten the file mode below.
# trufflehog's own `Redacted` (already-masked) field is always kept.
if [[ -s "$run_dir/trufflehog-history.json" ]]; then
  jq -c 'del(.Raw, .RawV2, .SecretParts, .StructuredData)' "$run_dir/trufflehog-history.json" \
    > "$run_dir/trufflehog-history.json.redacted" \
    || { echo "ERROR: trufflehog report is not valid/parseable JSON lines" >&2; exit 1; }
  mv "$run_dir/trufflehog-history.json.redacted" "$run_dir/trufflehog-history.json"
fi
trufflehog_count="$(jq -s 'length' "$run_dir/trufflehog-history.json")" \
  || { echo "ERROR: trufflehog report is not valid/parseable JSON lines" >&2; exit 1; }

chmod 600 "$run_dir/gitleaks-history.json" "$run_dir/trufflehog-history.json" "$run_dir/trufflehog.log"

echo "gitleaks findings: $gitleaks_count"
echo "trufflehog findings: $trufflehog_count"
echo "reports: $run_dir/gitleaks-history.json $run_dir/trufflehog-history.json"
