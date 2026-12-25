"""scripts/attack/tests/test_accounts.py — `accounts.sh create`
seeds the admin through `python -m rag_app.admin` (never `/auth/register`, which can only ever
create `role='user'`) and enrols TOTP for BOTH accounts (every lab account needs MFA) before any
scan can start. No real Docker/HTTP target needed -- `curl` and `docker` are replaced with tiny
fakes on PATH (a bare-bones login/enroll/confirm HTTP contract and an admin-create sentinel),
so this runs in a few seconds with no network, no real credentials.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import stat
import struct
import subprocess
import time
from pathlib import Path

import pytest

ATTACK_DIR = Path(__file__).resolve().parent.parent
FAKE_TOTP_SECRET = "JBSWY3DPEHPK3PXP"  # a valid base32 string -- never a real account's secret

# RFC 6238 Appendix B, SHA1 table: ASCII key "12345678901234567890" (NOT base32 -- the raw
# bytes of that string are the HMAC key), published as 8-digit OTPs; this project's codes are
# 6 digits (pyotp's default, same as the server side), which is mathematically the last 6
# digits of the same 8-digit value (x mod 1_000_000 == (x mod 100_000_000) mod 1_000_000).
# T=59 -> 94287082, T=1111111109 -> 07081804, T=1111111111 -> 14050471,
# T=1234567890 -> 89005924, T=2000000000 -> 69279037.
RFC6238_SHA1_VECTORS = [
    (59, "287082"),
    (1111111109, "081804"),
    (1111111111, "050471"),
    (1234567890, "005924"),
    (2000000000, "279037"),
]

_FAKE_CURL = r"""#!/usr/bin/env bash
set -euo pipefail
url=""
cookie_out=""
read_stdin=0
inline_data=""
args=("$@")
i=0
while [[ $i -lt ${#args[@]} ]]; do
  arg="${args[$i]}"
  case "$arg" in
    -c) cookie_out="${args[$((i+1))]}"; i=$((i+2));;
    -b) i=$((i+2));;
    -X) i=$((i+2));;
    -H) i=$((i+2));;
    --data-binary|--data)
      val="${args[$((i+1))]}"
      if [[ "$val" == "@-" ]]; then read_stdin=1; else inline_data="$val"; fi
      i=$((i+2));;
    http*) url="$arg"; i=$((i+1));;
    *) i=$((i+1));;
  esac
done
body="$inline_data"
if [[ "$read_stdin" == "1" ]]; then
  body="$(cat)"
fi
{ echo "URL=$url"; echo "BODY=$body"; } >>"$FAKE_CURL_LOG"
case "$url" in
  */auth/login)
    if [[ -n "$cookie_out" ]]; then
      fmt='%s\t%s\t%s\t%s\t%s\t%s\t%s\n'
      printf "$fmt" localhost FALSE / TRUE 0 __Host-secrag_session fakesession >"$cookie_out"
      printf "$fmt" localhost FALSE / TRUE 0 __Host-secrag_csrf fakecsrf >>"$cookie_out"
    fi
    ;;
  */account/mfa/enroll)
    printf '{"secret": "%s", "provisioning_uri": "otpauth://totp/x"}' "$FAKE_TOTP_SECRET"
    ;;
  */account/mfa/confirm)
    echo "$body" >>"$FAKE_CURL_LOG.confirm-bodies"
    printf '{"recovery_codes": ["AAAA-BBBB-CCCC"]}'
    ;;
  */auth/register)
    printf '{"ok": true}'
    ;;
  */account)
    printf '{"detail": "accepted"}'
    ;;
esac
exit 0
"""

_FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "ARGS: $*" >>"$FAKE_DOCKER_LOG"
if printf '%s' "$*" | grep -q "rag_app.admin create"; then
  cat >/dev/null   # consume the piped password lines -- never logged
  echo "ADMIN_CREATED" >>"$FAKE_DOCKER_LOG"
fi
exit 0
"""


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content)
    path.chmod(0o755)


@pytest.fixture
def fake_bin(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    _write_executable(bin_dir / "curl", _FAKE_CURL)
    _write_executable(bin_dir / "docker", _FAKE_DOCKER)
    return bin_dir


def _totp_now(secret: str) -> str:
    key = base64.b32decode(secret.upper())
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


@pytest.mark.parametrize(("epoch", "expected"), RFC6238_SHA1_VECTORS)
def test_attack_totp_code_matches_rfc6238_sha1_vectors(epoch: int, expected: str) -> None:
    """`attack_totp_code` (scripts/attack/accounts.sh) against the real, published RFC 6238
    Appendix B SHA1 vectors -- not just the test's own `_totp_now` re-implementation above."""
    secret_b32 = base64.b32encode(b"12345678901234567890").decode()
    script = f"""
    set -euo pipefail
    cd {ATTACK_DIR}
    source lib/common.sh
    attack_totp_code "{secret_b32}" "{epoch}"
    """
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


def test_accounts_create_seeds_admin_via_cli_and_enrols_mfa_before_any_scan(
    tmp_path: Path, fake_bin: Path
) -> None:
    run_id = f"test-{tmp_path.name}"
    results_dir = tmp_path / "results"
    curl_log = tmp_path / "curl.log"
    docker_log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "DRY_RUN": "0",
        "RUN_ID": run_id,
        "SECRAG_ATTACK_RESULTS_DIR": str(results_dir),
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "FAKE_TOTP_SECRET": FAKE_TOTP_SECRET,
        "FAKE_CURL_LOG": str(curl_log),
        "FAKE_DOCKER_LOG": str(docker_log),
    }
    result = subprocess.run(
        [str(ATTACK_DIR / "accounts.sh"), "create", "http://secrag-attack-backend:8000"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr

    # Admin exists: python -m rag_app.admin create ran (never /auth/register for the admin).
    assert docker_log.is_file(), result.stderr
    docker_log_text = docker_log.read_text()
    assert "rag_app.admin create" in docker_log_text
    assert "ADMIN_CREATED" in docker_log_text

    # MFA enrolled for BOTH accounts before this script returns -- campaign.sh only
    # ever runs the scanners AFTER accounts.sh create finishes, so this is "before any scan".
    curl_log_text = curl_log.read_text()
    assert curl_log_text.count("/account/mfa/enroll") == 2
    assert curl_log_text.count("/account/mfa/confirm") == 2

    # The confirm code sent is a real, currently-valid TOTP for the secret the fake enroll
    # endpoint returned -- proves attack_totp_code actually computes RFC 6238, not a stub.
    confirm_bodies = (tmp_path / "curl.log.confirm-bodies").read_text().strip().splitlines()
    assert len(confirm_bodies) == 2
    expected = {_totp_now(FAKE_TOTP_SECRET)}
    for line in confirm_bodies:
        code = json.loads(line)["code"]
        assert re.fullmatch(r"\d{6}", code)
        assert code in expected

    # The seed file: 0600, never committed, holds both TOTP secrets + the admin password --
    # never printed to stdout/stderr above.
    creds_file = results_dir / run_id / "accounts.env"
    assert creds_file.is_file()
    mode = stat.S_IMODE(creds_file.stat().st_mode)
    assert mode == 0o600, oct(mode)
    creds_text = creds_file.read_text()
    assert "USER_TOTP_SECRET=" in creds_text
    assert "ADMIN_TOTP_SECRET=" in creds_text
    assert "ADMIN_PASSWORD=" in creds_text
    assert FAKE_TOTP_SECRET not in result.stdout
    assert FAKE_TOTP_SECRET not in result.stderr


def test_accounts_create_refuses_an_out_of_scope_target(tmp_path: Path, fake_bin: Path) -> None:
    env = {
        **os.environ,
        "DRY_RUN": "0",
        "RUN_ID": f"test-{tmp_path.name}",
        "SECRAG_ATTACK_RESULTS_DIR": str(tmp_path / "results"),
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "FAKE_TOTP_SECRET": FAKE_TOTP_SECRET,
        "FAKE_CURL_LOG": str(tmp_path / "curl.log"),
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
    }
    result = subprocess.run(
        [str(ATTACK_DIR / "accounts.sh"), "create", "https://example.com"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr
    assert not (tmp_path / "docker.log").exists()


@pytest.mark.parametrize(
    "target",
    [
        "http://localhost:8000",
        "http://localhost:3000",
        "http://localhost:5432",
        "http://127.0.0.1:8000",
    ],
)
def test_accounts_create_refuses_the_dev_stacks_own_ports(
    target: str, tmp_path: Path, fake_bin: Path
) -> None:
    """fix round: accounts.sh issues `curl` straight from the host network (no `--network`),
    so a bare `(:[0-9]+)?` in the RoE pattern would have let `accounts.sh create
    http://localhost:8000` really register/MFA-enrol/delete accounts against the real local
    dev stack -- the easiest possible mistake (the project's best-known default port)."""
    env = {
        **os.environ,
        "DRY_RUN": "0",
        "RUN_ID": f"test-{tmp_path.name}",
        "SECRAG_ATTACK_RESULTS_DIR": str(tmp_path / "results"),
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "FAKE_TOTP_SECRET": FAKE_TOTP_SECRET,
        "FAKE_CURL_LOG": str(tmp_path / "curl.log"),
        "FAKE_DOCKER_LOG": str(tmp_path / "docker.log"),
    }
    result = subprocess.run(
        [str(ATTACK_DIR / "accounts.sh"), "create", target],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr
    assert not (tmp_path / "docker.log").exists()
    assert not (tmp_path / "curl.log").exists()


def test_accounts_create_dry_run_never_calls_docker_or_curl_for_real(tmp_path: Path) -> None:
    """The real-world "forgotten DRY_RUN" case must still only print, never seed an admin or
    hit the network -- no fakes needed here since nothing should run at all."""
    run_id = f"test-{tmp_path.name}"
    env = {
        **os.environ,
        "DRY_RUN": "1",
        "RUN_ID": run_id,
        "SECRAG_ATTACK_RESULTS_DIR": str(tmp_path / "results"),
    }
    result = subprocess.run(
        [str(ATTACK_DIR / "accounts.sh"), "create", "http://secrag-attack-backend:8000"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "DRY_RUN admin create" in result.stdout
