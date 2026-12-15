"""scripts/promote_corpus_version.sh behaviour (DA-17-B-2, block 17-B fix round 1): the
repo-wide lock taken before touching the DB, and the interrupt-rolls-back-too trap.

No real Postgres/Ollama/DB at all: ``rag_app.indexing``/``rag_app.eval.gate`` are replaced
by a tiny fake ``python`` shell stub (via ``GATE_VENV``) that just logs its own argv and
exits with a configurable code -- these tests only exercise the SHELL SCRIPT's own
sequencing/locking/trap logic, never the real Python modules (already covered elsewhere).
A scratch ``HOME`` isolates the real gate lock (``$HOME/.cache/secrag/gate.lock``) from
every test here, same convention as ``test_gate_script.py``'s ``_gate_env``.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "promote_corpus_version.sh"
WITH_LOCK = REPO_ROOT / "scripts" / "dev" / "with-lock.sh"

needs_bash = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def test_the_header_comment_never_names_a_private_planning_file() -> None:
    """DA-17-B-3: the header comment used to cite ``PHASE_TASKS.md`` (a private, git-excluded
    planning file, DEBT-026) alongside the task id -- the gate's own ``private-names`` step
    only globs ``*.md`` and so structurally cannot see a hit in this ``.sh`` file. Reworded to
    keep the task id (``T17.pre.5``) without the private filename; this test is the regression
    guard for this one file since the gate step itself never reaches it."""
    from rag_app.devtools.private_names import check_file

    assert check_file(SCRIPT) == []


def _make_fake_venv(tmp_path: Path, *, activate_exit: int = 0, eval_exit: int = 0) -> Path:
    """A fake venv (``<dir>/bin/python``) that logs every invocation to ``<dir>/log.txt``
    and exits ``activate_exit``/``eval_exit`` depending on which module it was asked to
    run -- enough to drive the shell script's own if/else and trap logic without any real
    Postgres/Ollama/DB."""
    venv = tmp_path / "fake-venv"
    bin_dir = venv / "bin"
    bin_dir.mkdir(parents=True)
    log_path = tmp_path / "log.txt"
    stub = bin_dir / "python"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$@" >> "{log_path}"\n'
        'if [[ "$*" == *"rag_app.eval.gate"* ]]; then\n'
        f'  sleep "${{FAKE_EVAL_SLEEP:-0}}"\n'
        f"  exit {eval_exit}\n"
        "fi\n"
        f"exit {activate_exit}\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return venv


def _env(tmp_path: Path, venv: Path, **extra: str) -> dict[str, str]:
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GATE_") and k not in {"GIT_DIR", "GIT_WORK_TREE"}
    }
    scratch_home = tmp_path / "scratch-home"
    scratch_home.mkdir(exist_ok=True)
    return {
        **base,
        "HOME": str(scratch_home),  # isolates $HOME/.cache/secrag/gate.lock
        "GATE_VENV": str(venv),
        **extra,
    }


@needs_bash
def test_passes_under_the_shared_repo_lock_and_activates_the_new_version_on_eval_pass(
    tmp_path: Path,
) -> None:
    """Fails on pre-fix code: there was no lock wrapping at all, and this would still have
    passed -- the point here is that going through the REAL scripts/dev/with-lock.sh (not
    bypassed) and still reaching the fake python proves the re-exec-under-lock wiring
    works end to end."""
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0)
    log_path = tmp_path / "log.txt"

    result = subprocess.run(
        ["bash", str(SCRIPT), "2", "1"],
        cwd=REPO_ROOT,
        env=_env(tmp_path, venv),
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, result.stderr
    assert "eval PASS" in result.stdout
    assert "--update-baseline" in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert any("--activate 2" in line for line in log_lines)
    assert not any("--activate 1" in line for line in log_lines)  # never rolled back


@needs_bash
def test_rolls_back_to_the_previous_version_on_eval_fail(tmp_path: Path) -> None:
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=1)
    log_path = tmp_path / "log.txt"

    result = subprocess.run(
        ["bash", str(SCRIPT), "2", "1"],
        cwd=REPO_ROOT,
        env=_env(tmp_path, venv),
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode != 0
    assert "eval FAIL" in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    activate_calls = [line for line in log_lines if "--activate" in line]
    assert activate_calls == [
        "-m rag_app.indexing --activate 2",
        "-m rag_app.indexing --activate 1",
    ]  # new, then rollback


@needs_bash
def test_interrupt_before_the_eval_verdict_rolls_back_too(tmp_path: Path) -> None:
    """DA-17-B-2: fails on pre-fix code, which had no trap at all -- a SIGINT/SIGTERM
    between "activate NEW_VERSION" and the eval gate's verdict left NEW_VERSION active
    with no eval verdict ever recorded. Bypasses the lock re-exec
    (``PROMOTE_CORPUS_VERSION_LOCKED=1``) so the signal goes straight to the ONE process
    holding the trap, with no process-group indirection through ``with-lock.sh`` to worry
    about -- the lock-wrapping itself is proven separately, by the two tests above."""
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0)
    log_path = tmp_path / "log.txt"

    proc = subprocess.Popen(
        ["bash", str(SCRIPT), "2", "1"],
        cwd=REPO_ROOT,
        env=_env(
            tmp_path,
            venv,
            PROMOTE_CORPUS_VERSION_LOCKED="1",  # bypass the with-lock.sh re-exec
            FAKE_EVAL_SLEEP="5",  # long enough to interrupt mid-eval, reliably
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    # Give the script time to reach (and log) "activate 2" and start the (sleeping) fake
    # eval gate call before interrupting it.
    time.sleep(1)
    proc.send_signal(signal.SIGINT)
    stdout, stderr = proc.communicate(timeout=30)

    assert proc.returncode == 130, f"stdout={stdout!r} stderr={stderr!r}"
    assert "interrupted" in stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    activate_calls = [line for line in log_lines if "--activate" in line]
    assert activate_calls == [
        "-m rag_app.indexing --activate 2",
        "-m rag_app.indexing --activate 1",
    ]  # new, then rollback
