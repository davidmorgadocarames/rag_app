#!/usr/bin/env bash
# Sandbox image build + behaviour smoke test (block sandbox-image-ci). Builds the real
# code-fix sandbox image (deploy/k8s/sandbox/image/Dockerfile) and boots it with the SAME
# runtime shape deploy/k8s/sandbox/deployment.yaml actually enforces -- non-root uid/gid, a
# read-only root filesystem, two tmpfs mounts sized/placed exactly as the manifest says
# (read from the manifest itself at call time, never a hand-copied second value), and
# --network none (the real NetworkPolicy's own default-deny egress, reproduced locally).
# Calls /v1/analyse with 4 fixtures (SQLi, XSS, clean, a hand-written malformed snippet --
# the golden set has no "malformed" category) and asserts the EXACT findings shape, not
# just "200 OK": a tool silently returning empty findings on a vulnerable snippet (the
# HOME=/scratch bug class) or a crash mistaken for success must both fail this script.
#
# Usage: deploy/k8s/sandbox/image/smoke_test.sh
#   SANDBOX_IMAGE_TAG   image tag to build (default secrag-sandbox:smoke-test)
#   SANDBOX_SKIP_BUILD   "1" to skip the build and reuse an already-built SANDBOX_IMAGE_TAG
#                        (CI's own job builds it separately, through buildx, for the GHA
#                        layer cache -- this script then only RUNS it; the image is then left
#                        in place on exit for CI's own trailing "image size" step, never rmi'd
#                        by THIS script since it never built it). Unset/"0": build it here (the
#                        gate-step/standalone use), and remove it again on exit.
#   SMOKE_PYTHON         interpreter used for the manifest/golden-set reads (default python3;
#                        needs PyYAML -- the caller installs/points at one that has it)
#   FIXTURE_TIMEOUT_SECONDS  per-fixture wall-clock budget (default 45; two sequential tool
#                        runs, each with its own 20 s in-service timeout -- see
#                        sandbox_service.py's TOOL_TIMEOUT_SECONDS)
#
# PASS -> exit 0. FAIL (loud, non-zero) on: the image failing to build; a fixture whose
# findings shape does not match what is expected (deliberately broken rule pack included); a
# fixture call that exceeds its timeout; --network none not actually isolating the running
# container (checked explicitly, before any analyse result is trusted). The container (and,
# unless SANDBOX_SKIP_BUILD=1, the image THIS script itself built) are always removed on
# exit, PASS or FAIL (trap ... EXIT, same discipline scripts/restart_check.sh already uses
# for its own throwaway resources).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
DOCKERFILE="$SCRIPT_DIR/Dockerfile"
DEPLOYMENT_YAML="$REPO_ROOT/deploy/k8s/sandbox/deployment.yaml"
GOLDEN_SET="$REPO_ROOT/backend/eval/code_golden_set.json"

IMAGE_TAG="${SANDBOX_IMAGE_TAG:-secrag-sandbox:smoke-test}"
CONTAINER="secrag-sandbox-smoke-$$"
PY="${SMOKE_PYTHON:-python3}"
FIXTURE_TIMEOUT_SECONDS="${FIXTURE_TIMEOUT_SECONDS:-45}"
SKIP_BUILD="${SANDBOX_SKIP_BUILD:-0}"

BUILT=0
STARTED=0

cleanup() {
  # Capture the REAL exit status first: every command below (docker rm/rmi, the `|| true`
  # guards) would otherwise overwrite $? with its own, turning a FAIL into a false PASS --
  # the exact bug this script exists to never have.
  local rc=$?
  if [ "$STARTED" = 1 ]; then
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ "$BUILT" = 1 ]; then
    docker rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

if [ "$SKIP_BUILD" = 1 ]; then
  echo "== SANDBOX_SKIP_BUILD=1: reusing already-built $IMAGE_TAG (never built or removed by this script) =="
  docker image inspect "$IMAGE_TAG" >/dev/null 2>&1 \
    || fail "SANDBOX_SKIP_BUILD=1 but $IMAGE_TAG does not exist locally"
else
  echo "== building $IMAGE_TAG from $DOCKERFILE (context: $REPO_ROOT) =="
  if ! docker build -f "$DOCKERFILE" -t "$IMAGE_TAG" "$REPO_ROOT"; then
    fail "image build failed"
  fi
  BUILT=1
fi
echo "image size (informational): $(docker images "$IMAGE_TAG" --format '{{.Size}}')"

# --- read the REAL runtime shape from deployment.yaml (never a hand-copied second value) ---
echo "== reading the real runtime shape from $DEPLOYMENT_YAML =="
manifest_shape="$("$PY" - "$DEPLOYMENT_YAML" <<'PY'
import sys
import yaml

with open(sys.argv[1], encoding="utf-8") as fh:
    doc = yaml.safe_load(fh)

pod = doc["spec"]["template"]["spec"]
sec = pod["securityContext"]
container = pod["containers"][0]
mounts = {m["name"]: m["mountPath"] for m in container["volumeMounts"]}
volumes = {v["name"]: v["emptyDir"]["sizeLimit"] for v in pod["volumes"]}
port = container["ports"][0]["containerPort"]

for value in (
    sec["runAsUser"],
    sec["runAsGroup"],
    mounts["scratch"],
    volumes["scratch"],
    mounts["tmp"],
    volumes["tmp"],
    port,
):
    print(value)
PY
)" || fail "could not read the runtime shape from $DEPLOYMENT_YAML (is PyYAML installed for $PY?)"

{
  read -r RUN_AS_USER
  read -r RUN_AS_GROUP
  read -r SCRATCH_MOUNT
  read -r SCRATCH_SIZE_K8S
  read -r TMP_MOUNT
  read -r TMP_SIZE_K8S
  read -r CONTAINER_PORT
} <<<"$manifest_shape"

# docker's --tmpfs size uses the same byte-unit suffixes as --memory ("m" = 2^20 bytes),
# which is numerically identical to Kubernetes' "Mi" -- only the suffix spelling differs.
to_docker_size() { echo "${1/Mi/m}"; }
SCRATCH_SIZE="$(to_docker_size "$SCRATCH_SIZE_K8S")"
TMP_SIZE="$(to_docker_size "$TMP_SIZE_K8S")"

echo "  uid/gid=$RUN_AS_USER/$RUN_AS_GROUP  $SCRATCH_MOUNT=$SCRATCH_SIZE  $TMP_MOUNT=$TMP_SIZE  port=$CONTAINER_PORT"

# --- boot the container with that EXACT shape: --network none, read-only root FS, the two
# tmpfs mounts, non-root uid/gid, no extra capabilities, no privilege escalation -- the same
# things deployment.yaml/networkpolicy.yaml actually enforce in the cluster. ---
echo "== starting $CONTAINER =="
docker run -d --name "$CONTAINER" \
  --network none \
  --read-only \
  --user "$RUN_AS_USER:$RUN_AS_GROUP" \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --tmpfs "$SCRATCH_MOUNT:rw,size=$SCRATCH_SIZE" \
  --tmpfs "$TMP_MOUNT:rw,size=$TMP_SIZE" \
  -e SANDBOX_WORKDIR="$SCRATCH_MOUNT" \
  -e SANDBOX_PORT="$CONTAINER_PORT" \
  "$IMAGE_TAG" >/dev/null || fail "docker run failed"
STARTED=1

echo "== waiting for /health =="
health_ok=0
for _ in $(seq 1 30); do
  if docker exec "$CONTAINER" python3 -c '
import urllib.request
urllib.request.urlopen("http://127.0.0.1:'"$CONTAINER_PORT"'/health", timeout=2)
' >/dev/null 2>&1; then
    health_ok=1
    break
  fi
  sleep 1
done
[ "$health_ok" = 1 ] || fail "the container never became healthy (never left running after this point: cleanup still removes it)"

# --- self-check: --network none must really be enforced BEFORE any analyse result is
# trusted (Done-when (b): a dropped --network none must be CAUGHT, not silently pass). ---
echo "== self-check: outbound network must be unreachable =="
if docker exec "$CONTAINER" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
s.connect(("8.8.8.8", 53))
' >/dev/null 2>&1; then
  fail "outbound network connection SUCCEEDED inside the sandbox container -- --network none is not actually enforced for this run"
fi
echo "  confirmed unreachable"

# --- fixtures: reused from the golden set (sqli-py-01 vulnerable/fixed, xss-py-01
# vulnerable) plus one hand-written malformed snippet (no "malformed" category exists in the
# golden set). ---
golden_fixtures="$("$PY" - "$GOLDEN_SET" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
by_id = {item["id"]: item for item in data["items"]}
sqli = by_id["sqli-py-01"]
xss = by_id["xss-py-01"]
print(json.dumps(sqli["vulnerable_snippet"]))
print(json.dumps(sqli["reference_fix"]))
print(json.dumps(xss["vulnerable_snippet"]))
PY
)" || fail "could not read fixtures from $GOLDEN_SET"

SQLI_CODE_JSON="$(sed -n '1p' <<<"$golden_fixtures")"
CLEAN_CODE_JSON="$(sed -n '2p' <<<"$golden_fixtures")"
XSS_CODE_JSON="$(sed -n '3p' <<<"$golden_fixtures")"
MALFORMED_CODE_JSON='"def broken(:\n    this is not valid python at all !!!\n"'

# analyse <name> <code-json-literal>: POSTs {"language":"python","code":<code>} to
# /v1/analyse inside the container (loopback still works under --network none -- only
# OUTBOUND connectivity is cut, proven above) and prints "<http-status>\n<body>". Wrapped in
# `timeout` so a hung tool (Done-when (c): e.g. a reintroduced outbound version-check with no
# network) fails this script with a clear, named diagnosis instead of the CI job's own outer
# timeout reporting nothing useful.
analyse() {
  local name="$1" code_json="$2" out rc
  set +e
  out="$(timeout "$FIXTURE_TIMEOUT_SECONDS" docker exec -i "$CONTAINER" python3 -c '
import json, sys, urllib.error, urllib.request
code = json.loads(sys.stdin.read())
body = json.dumps({"language": "python", "code": code}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:'"$CONTAINER_PORT"'/v1/analyse",
    data=body,
    headers={"Content-Type": "application/json"},
)
try:
    resp = urllib.request.urlopen(req, timeout=40)
    print(resp.status)
    print(resp.read().decode())
except urllib.error.HTTPError as exc:
    print(exc.code)
    print(exc.read().decode())
' <<<"$code_json")"
  rc=$?
  set -e
  if [ "$rc" = 124 ]; then
    fail "$name fixture timed out after ${FIXTURE_TIMEOUT_SECONDS}s"
  fi
  [ "$rc" = 0 ] || fail "$name fixture call failed (exit $rc): $out"
  echo "$out"
}

echo "== SQLi fixture (sqli-py-01, must find something) =="
sqli_out="$(analyse sqli "$SQLI_CODE_JSON")"
sqli_status="$(sed -n '1p' <<<"$sqli_out")"
sqli_body="$(sed -n '2p' <<<"$sqli_out")"
[ "$sqli_status" = 200 ] || fail "sqli fixture: expected HTTP 200, got $sqli_status ($sqli_body)"
"$PY" -c '
import json, sys
body = json.loads(sys.argv[1])
findings = body["findings"]
if not findings:
    sys.exit("expected non-empty findings on a known-SQLi snippet, got none (silent-empty-result regression)")
# Require a SEMGREP finding specifically (not just "any tool flagged something") -- the
# project own rule pack (semgrep-rules/sql_injection.yaml) is what this smoke test actually
# protects; bandit has its own independent SQL check (B608) that would otherwise mask a
# broken/emptied semgrep rule pack if this only asserted "non-empty".
if not any(f.get("tool") == "semgrep" for f in findings):
    sys.exit("no semgrep finding on a known-SQLi snippet -- the sql_injection rule pack may be broken: " + repr(findings))
' "$sqli_body" || fail "sqli fixture: unexpected findings shape"
echo "  ok: $(echo "$sqli_body" | "$PY" -c 'import json,sys; print(len(json.load(sys.stdin)["findings"]))') finding(s)"

echo "== XSS fixture (xss-py-01, must find something) =="
xss_out="$(analyse xss "$XSS_CODE_JSON")"
xss_status="$(sed -n '1p' <<<"$xss_out")"
xss_body="$(sed -n '2p' <<<"$xss_out")"
[ "$xss_status" = 200 ] || fail "xss fixture: expected HTTP 200, got $xss_status ($xss_body)"
"$PY" -c '
import json, sys
body = json.loads(sys.argv[1])
findings = body["findings"]
if not findings:
    sys.exit("expected non-empty findings on a known-XSS snippet, got none (silent-empty-result regression)")
# Python XSS detection in this image comes ONLY from the semgrep rule pack (bandit has no
# equivalent check) -- an emptied/broken xss.yaml rule pack must be caught here.
if not any(f.get("tool") == "semgrep" for f in findings):
    sys.exit("no semgrep finding on a known-XSS snippet -- the xss rule pack may be broken: " + repr(findings))
' "$xss_body" || fail "xss fixture: unexpected findings shape"
echo "  ok: $(echo "$xss_body" | "$PY" -c 'import json,sys; print(len(json.load(sys.stdin)["findings"]))') finding(s)"

echo "== clean fixture (sqli-py-01's own reference_fix, must find nothing) =="
clean_out="$(analyse clean "$CLEAN_CODE_JSON")"
clean_status="$(sed -n '1p' <<<"$clean_out")"
clean_body="$(sed -n '2p' <<<"$clean_out")"
[ "$clean_status" = 200 ] || fail "clean fixture: expected HTTP 200, got $clean_status ($clean_body)"
"$PY" -c '
import json, sys
body = json.loads(sys.argv[1])
if body["findings"] != []:
    sys.exit("expected zero findings on a fixed, parameterized query, got " + repr(body["findings"]))
if not body["tools_run"]:
    sys.exit("expected the tools to actually have run (never a vacuous pass)")
' "$clean_body" || fail "clean fixture: unexpected findings shape"
echo "  ok: 0 findings, tools_run=$(echo "$clean_body" | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["tools_run"])')"

echo "== malformed fixture (hand-written, must degrade gracefully, never crash-as-200) =="
malformed_out="$(analyse malformed "$MALFORMED_CODE_JSON")"
malformed_status="$(sed -n '1p' <<<"$malformed_out")"
malformed_body="$(sed -n '2p' <<<"$malformed_out")"
[ "$malformed_status" = 200 ] || fail "malformed fixture: expected HTTP 200 (graceful degrade), got $malformed_status ($malformed_body)"
"$PY" -c '
import json, sys
body = json.loads(sys.argv[1])
# The SPECIFIC graceful shape (20-C1b): empty findings AND every registered tool still ran
# -- a future error-swallowing regression (crash -> 200 with no tools_run) must still fail
# this, not just "no 5xx".
expected = {"findings": [], "tools_run": ["bandit", "semgrep"]}
if body != expected:
    sys.exit("expected the exact graceful-degrade shape for python, got " + repr(body))
' "$malformed_body" || fail "malformed fixture: unexpected shape (crash-mistaken-for-success regression)"
echo "  ok: graceful empty result, tools_run=['bandit', 'semgrep']"

echo "PASS: sandbox image builds and behaves correctly (SQLi/XSS found, clean/malformed clean, network isolated)"
