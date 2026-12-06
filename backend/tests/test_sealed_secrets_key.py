"""k3d-reboot-fix (2026-12-06, DA-k3d-reboot-1): ``scripts/k8s/sealed-secrets-key.sh backup``
must distinguish "the Kubernetes API is unreachable" from "the Sealed Secrets controller isn't
installed yet / no key has rotated yet" -- both used to fall through the identical
``kubectl ... 2>/dev/null || true`` and log the identical "skipping backup" message (exit 0),
which is dangerous exactly in the reactive path this block's own migration hint recommends: a
user who just hit the stale-bind-mount failure runs ``cluster-down.sh`` next, finds the API
unreachable (the server node never started), and the backup step would silently no-op right
before ``k3d cluster delete`` destroys the cluster -- losing any key rotated since the last
successful backup, with no warning.

These tests fail on the pre-fix script at commit ``6499402`` (``backup`` always exits 0 for both
cases, with the identical log line, and there is no ``RC_API_UNREACHABLE`` distinction at all).

Runs the REAL ``sealed-secrets-key.sh`` with a behaviour-controlled ``kubectl`` stub on PATH --
no real cluster. Neither case below reaches ``age`` (both exit before it), so ``age`` does not
need to be stubbed or installed for these tests."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SEALED_SECRETS_KEY = REPO_ROOT / "scripts" / "k8s" / "sealed-secrets-key.sh"
RC_API_UNREACHABLE = 3


def _make_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _make_kubectl_stub(bin_dir: Path, *, namespace_reachable: bool, secret_name: str = "") -> None:
    """A `kubectl` stub that answers `get ... namespace kube-system` (the new reachability
    check) and `get secret -l <sealed-secrets label>` (the existing active-key lookup)
    independently, so the two failure modes can be tested in isolation."""
    unreachable_branch = (
        'echo "The connection to the server was refused" >&2\n    exit 1'
        if not namespace_reachable
        else "exit 0"
    )
    body = f"""
cat > /dev/null 2>&1 || true
case "$*" in
  *"namespace kube-system"*)
    {unreachable_branch}
    ;;
  *"get secret -l sealedsecrets.bitnami.com"*)
    echo '{secret_name}'
    exit 0
    ;;
esac
exit 0
"""
    _make_stub(bin_dir, "kubectl", body)


def _run(bin_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    return subprocess.run(
        ["bash", str(SEALED_SECRETS_KEY), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
        check=False,
        stdin=subprocess.DEVNULL,
    )


@pytest.fixture(autouse=True)
def _require_script() -> None:
    assert SEALED_SECRETS_KEY.exists(), f"{SEALED_SECRETS_KEY} does not exist"


def test_backup_dies_loudly_with_distinct_exit_code_when_api_unreachable(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_kubectl_stub(bin_dir, namespace_reachable=False)
    result = _run(bin_dir, ["backup", "--recipient", "fixture-not-a-real-key"])
    assert result.returncode == RC_API_UNREACHABLE, (
        result.returncode,
        result.stdout,
        result.stderr,
    )
    assert "cannot reach the Kubernetes API" in result.stderr, result.stderr
    assert "skipping backup" not in result.stdout + result.stderr


def test_backup_skips_quietly_when_controller_not_installed_but_api_is_reachable(
    tmp_path: Path,
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _make_kubectl_stub(bin_dir, namespace_reachable=True, secret_name="")
    result = _run(bin_dir, ["backup", "--recipient", "fixture-not-a-real-key"])
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert "skipping backup" in result.stdout, result.stdout
    assert "cannot reach the Kubernetes API" not in result.stderr


def test_backup_requires_a_recipient_before_touching_the_api(tmp_path: Path) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # No kubectl stub at all -- the script must fail on the missing --recipient check before it
    # ever shells out to kubectl.
    result = _run(bin_dir, ["backup"])
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    assert "no age recipient" in result.stderr, result.stderr
