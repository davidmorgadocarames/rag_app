"""`scripts/gate/dormant_check.sh` wiring (DA-15-dormant-1): the shell script's own python
heredoc now delegates entirely to `rag_app.security_signoff.dormant_gate_report` (print the
messages it returns, exit with its exit code) -- this file proves the real SCRIPT, run as a
subprocess exactly as `scripts/gate.sh`'s `step_dormant` invokes it, passes against today's
real, fully-grandfathered `REGISTRY`. The fail-on-missing/stale-sign-off behaviour itself is
proven at the function level in `test_dormant_security_signoff.py`
(`dormant_gate_report` is the single source of truth this script calls -- there is no
separate logic living only in the shell file left untested)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "gate" / "dormant_check.sh"
SRC = REPO_ROOT / "backend" / "src"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _run(mode: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PY": sys.executable, "PYTHONPATH": str(SRC)}
    return subprocess.run(
        ["bash", str(SCRIPT), mode],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_dormant_check_sh_warn_passes_on_the_real_grandfathered_registry() -> None:
    result = _run("--warn")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "dormant features in REGISTRY" in result.stdout
    assert "FAIL" not in result.stdout


def test_dormant_check_sh_rejects_an_unknown_mode() -> None:
    result = _run("--bogus")
    assert result.returncode == 2
    assert "usage" in result.stderr
