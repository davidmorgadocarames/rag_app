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
    """DA-17-B-3: the header comment used to cite the private, git-excluded task-list
    planning file (DEBT-026) alongside the task id -- the gate's own ``private-names`` step
    only globs ``*.md`` and so structurally cannot see a hit in this ``.sh`` file. Reworded to
    keep the task id (``T17.pre.5``) without the private filename; this test is the regression
    guard for this one file since the gate step itself never reaches it."""
    from rag_app.devtools.private_names import check_file

    assert check_file(SCRIPT) == []


def _make_fake_venv(
    tmp_path: Path,
    *,
    activate_exit: int = 0,
    eval_exit: int = 0,
    preflight_exit: int = 0,
    shadow_exit: int = 0,
    shadow_stdout: str = "",
) -> Path:
    """A fake venv (``<dir>/bin/python``) that logs every invocation to ``<dir>/log.txt``
    and exits ``activate_exit``/``eval_exit``/``preflight_exit``/``shadow_exit`` depending
    on which module it was asked to run -- enough to drive the shell script's own if/else
    and trap logic without any real Postgres/Ollama/DB. ``shadow_stdout``, printed before
    the shadow branch exits, lets a test simulate the real ``rag_app.eval.shadow``'s own
    "pass_to_fail item(s) not accepted" line so the script's message-choosing grep has
    something to match, without a real pipeline run."""
    venv = tmp_path / "fake-venv"
    bin_dir = venv / "bin"
    bin_dir.mkdir(parents=True)
    log_path = tmp_path / "log.txt"
    stub = bin_dir / "python"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "$@" >> "{log_path}"\n'
        'if [[ "$*" == *"rag_app.eval.preflight"* ]]; then\n'
        f"  exit {preflight_exit}\n"
        'elif [[ "$*" == *"rag_app.eval.shadow"* ]]; then\n'
        f'  echo "{shadow_stdout}"\n'
        f"  exit {shadow_exit}\n"
        'elif [[ "$*" == *"rag_app.eval.gate"* ]]; then\n'
        f'  sleep "${{FAKE_EVAL_SLEEP:-0}}"\n'
        f"  exit {eval_exit}\n"
        "fi\n"
        f"exit {activate_exit}\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return venv


def _make_fake_ollama(tmp_path: Path) -> subprocess.Popen[bytes]:
    """A real, short-lived ``sleep`` subprocess with ``OLLAMA_NUM_PARALLEL=1`` in its own
    env -- ``scripts/ci/check_ollama_num_parallel.sh`` (the script's own pre-flight step)
    inspects a REAL pid's ``/proc/<pid>/environ``, so every test below must give it one that
    passes, via the script's own test-only ``CHECK_OLLAMA_PID_FOR_TEST`` override."""
    return subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "1"})


def _env(tmp_path: Path, venv: Path, *, ollama_pid: int, **extra: str) -> dict[str, str]:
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
        "CHECK_OLLAMA_PID_FOR_TEST": str(ollama_pid),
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
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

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
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert result.returncode != 0
    assert "eval FAIL" in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    activate_calls = [line for line in log_lines if "--activate" in line]
    assert activate_calls == [
        "-m rag_app.indexing --activate 2",
        "-m rag_app.indexing --activate 1 --reject 2",
    ]  # new, then rollback


# --- T-corpus-eval-process (DEC-151, corpus-change skill step 2/3): pre-flight + shadow ---


@needs_bash
def test_refuses_to_activate_when_preflight_fails(tmp_path: Path) -> None:
    """Fails on pre-corpus-eval-process code (no pre-flight step at all): a pre-flight FAIL
    must refuse to activate -- <new_version> is never touched."""
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0, preflight_exit=1)
    log_path = tmp_path / "log.txt"
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "pre-flight FAIL" in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert not any("rag_app.eval.shadow" in line for line in log_lines)
    assert not any("--activate" in line for line in log_lines)  # never reached activate


@needs_bash
def test_refuses_to_activate_when_the_ollama_num_parallel_check_fails(tmp_path: Path) -> None:
    """Fails on pre-corpus-eval-process code: this script never ran this check at all
    (F6)."""
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0)
    bad_ollama = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "4"})
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=bad_ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        bad_ollama.terminate()
        bad_ollama.wait(timeout=10)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "pre-flight FAIL (OLLAMA_NUM_PARALLEL)" in result.stdout


@needs_bash
def test_refuses_to_activate_when_the_shadow_exam_fails_to_run(tmp_path: Path) -> None:
    """A failure to even RUN the shadow exam (never a finding IN its diff, which is for
    human review) also refuses to activate -- same discipline as the pre-flight step."""
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0, shadow_exit=1)
    log_path = tmp_path / "log.txt"
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "shadow exam FAILED TO RUN" in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert not any("--activate" in line for line in log_lines)  # never reached activate


@needs_bash
def test_refuses_to_activate_with_a_different_message_when_the_shadow_exam_found_a_regression(
    tmp_path: Path,
) -> None:
    """Fails on pre-fix code: both a crash and a found-but-unaccepted pass_to_fail made
    the script print the same "FAILED TO RUN" message. The real `rag_app.eval.shadow`
    prints its own "pass_to_fail item(s) not accepted" line in that second case; the
    script greps for it to choose the accurate message instead."""
    venv = _make_fake_venv(
        tmp_path,
        activate_exit=0,
        eval_exit=0,
        shadow_exit=1,
        shadow_stdout="shadow exam: FAIL -- 1 pass_to_fail item(s) not accepted: ['x']",
    )
    log_path = tmp_path / "log.txt"
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "shadow exam found an unaccepted regression" in result.stdout
    assert "shadow exam FAILED TO RUN" not in result.stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    assert not any("--activate" in line for line in log_lines)  # never reached activate


@needs_bash
def test_runs_preflight_and_shadow_before_activating_on_the_happy_path(tmp_path: Path) -> None:
    venv = _make_fake_venv(tmp_path, activate_exit=0, eval_exit=0)
    log_path = tmp_path / "log.txt"
    ollama = _make_fake_ollama(tmp_path)
    try:
        result = subprocess.run(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(tmp_path, venv, ollama_pid=ollama.pid),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert result.returncode == 0, result.stderr
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    preflight_idx = next(i for i, line in enumerate(log_lines) if "rag_app.eval.preflight" in line)
    shadow_idx = next(i for i, line in enumerate(log_lines) if "rag_app.eval.shadow" in line)
    activate_idx = next(i for i, line in enumerate(log_lines) if "--activate 2" in line)
    assert preflight_idx < shadow_idx < activate_idx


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
    ollama = _make_fake_ollama(tmp_path)
    try:
        proc = subprocess.Popen(
            ["bash", str(SCRIPT), "2", "1"],
            cwd=REPO_ROOT,
            env=_env(
                tmp_path,
                venv,
                ollama_pid=ollama.pid,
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
    finally:
        ollama.terminate()
        ollama.wait(timeout=10)

    assert proc.returncode == 130, f"stdout={stdout!r} stderr={stderr!r}"
    assert "interrupted" in stdout
    log_lines = log_path.read_text(encoding="utf-8").splitlines()
    activate_calls = [line for line in log_lines if "--activate" in line]
    assert activate_calls == [
        "-m rag_app.indexing --activate 2",
        "-m rag_app.indexing --activate 1 --reject 2",
    ]  # new, then rollback
