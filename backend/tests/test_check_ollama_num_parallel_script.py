"""T-corpus-eval-process (DEC-151, F6): scripts/ci/check_ollama_num_parallel.sh -- the
standalone OLLAMA_NUM_PARALLEL=1 check scripts/promote_corpus_version.sh's pre-flight step
runs (never gate.sh's own `require_ollama_num_parallel`: see the script's own docstring for
why it is a separate script rather than a sourced copy). Uses a REAL short-lived `sleep`
subprocess (same technique test_gate_script.py's own OLLAMA_NUM_PARALLEL tests use) so the
real /proc/<pid>/environ parsing path is exercised, not just the test-only override.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "ci" / "check_ollama_num_parallel.sh"

needs_proc = pytest.mark.skipif(
    sys.platform != "linux" or not Path("/proc").is_dir(),
    reason="/proc/<pid>/environ inspection only works on Linux (WSL included)",
)


def _run(**env_overrides: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **env_overrides}
    return subprocess.run(
        ["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=30
    )


@needs_proc
def test_fails_when_no_native_ollama_process_is_found() -> None:
    """Fails on pre-F6 code: this script did not exist, so promote_corpus_version.sh never
    ran this check at all."""
    proc = _run(CHECK_OLLAMA_PID_FOR_TEST="999999999")
    assert proc.returncode == 1
    assert "FAIL" in proc.stderr
    assert "cannot read" in proc.stderr


@needs_proc
def test_passes_when_the_real_process_env_has_num_parallel_one() -> None:
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "1"})
    try:
        proc = _run(CHECK_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    assert proc.returncode == 0, proc.stderr
    assert "PASS" in proc.stdout


@needs_proc
def test_fails_when_the_real_process_env_has_a_different_value() -> None:
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "4"})
    try:
        proc = _run(CHECK_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    assert proc.returncode == 1
    assert "OLLAMA_NUM_PARALLEL=1" in proc.stderr
    assert "'4'" in proc.stderr


def test_script_is_executable_and_passes_shellcheck() -> None:
    assert os.access(SCRIPT, os.X_OK), f"{SCRIPT} is not executable (chmod +x)"
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        pytest.skip("shellcheck not installed")
    proc = subprocess.run([shellcheck, str(SCRIPT)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
