"""FIFO ticket queue for the global gate lock (DEC-169, block gate-fifo-lock).

Real concurrent processes against scripts/dev/with-lock.sh and scripts/gate.sh, each with a
scratch HOME and its own GATE_LOCK_FILE under tmp_path, so the real
~/.cache/secrag/gate.lock is never touched.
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
GATE = REPO_ROOT / "scripts" / "gate.sh"
WITH_LOCK = REPO_ROOT / "scripts" / "dev" / "with-lock.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("flock") is None or shutil.which("git") is None,
    reason="needs bash, flock and git",
)

BEGIN, END = "# >>> gate_fifo_lock", "# <<< gate_fifo_lock"


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if not k.startswith("GATE_")}
    return {
        **base,
        "HOME": str(tmp_path / "home"),
        "GATE_LOCK_FILE": str(tmp_path / "gate.lock"),
        "GATE_VENV": str(tmp_path / "no-venv"),
        **extra,
    }


def _with_lock(tmp_path: Path, script: str, **extra: str) -> subprocess.Popen[str]:
    # start_new_session: one process group per run, so a test can SIGKILL a whole run
    # (with-lock.sh + its child) with a single killpg.
    return subprocess.Popen(
        ["bash", str(WITH_LOCK), "bash", "-c", script],
        cwd=tmp_path,
        env=_env(tmp_path, **extra),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )


def _tickets(tmp_path: Path) -> list[str]:
    q = tmp_path / "gate.lock.q"
    return sorted(p.name for p in q.glob("[0-9]*")) if q.is_dir() else []


def _wait_for(cond, timeout: float = 10.0) -> None:  # type: ignore[no-untyped-def]
    deadline = time.time() + timeout
    while not cond():
        if time.time() > deadline:
            raise AssertionError("condition never became true")
        time.sleep(0.05)


def _hold(tmp_path: Path, seconds: float, **extra: str) -> subprocess.Popen[str]:
    holder = tmp_path / "gate.lock.holder"
    holder.unlink(missing_ok=True)
    proc = _with_lock(tmp_path, f"sleep {seconds}", **extra)
    _wait_for(holder.exists)
    return proc


def _finish(*procs: subprocess.Popen[str]) -> list[tuple[int, str]]:
    out = []
    for p in procs:
        _, err = p.communicate(timeout=60)
        out.append((p.returncode, err))
    return out


def _block(text: str) -> str:
    assert text.count(BEGIN) == 1 and text.count(END) == 1
    return text.split(BEGIN, 1)[1].split(END, 1)[0]


def test_both_scripts_carry_the_same_fifo_lock_code() -> None:
    gate = _block(GATE.read_text(encoding="utf-8"))
    with_lock = _block(WITH_LOCK.read_text(encoding="utf-8"))
    assert gate == with_lock, "gate_fifo_lock drifted between gate.sh and with-lock.sh"


def test_waiters_acquire_in_arrival_order(tmp_path: Path) -> None:
    holder = _hold(tmp_path, 8)  # long enough for all five to enqueue under load
    order = tmp_path / "order"
    waiters = []
    for i, name in enumerate("ABCDE"):
        waiters.append(_with_lock(tmp_path, f"echo {name} >> '{order}'; sleep 0.2"))
        # arrival order A < B < C < D < E: wait until this waiter holds its ticket
        _wait_for(lambda n=i + 1: len(_tickets(tmp_path)) == n)
    results = _finish(holder, *waiters)
    assert all(rc == 0 for rc, _ in results), results
    assert order.read_text().split() == list("ABCDE")
    assert (tmp_path / "gate.lock.q").is_dir()
    assert _tickets(tmp_path) == []  # every served ticket was removed


def test_dead_and_reused_pid_tickets_are_skipped_and_removed(tmp_path: Path) -> None:
    q = tmp_path / "gate.lock.q"
    q.mkdir()
    dead = subprocess.Popen(["true"])
    dead.wait()
    (q / f"000000000000.{dead.pid}.123").touch()  # dead pid
    (q / f"000000000001.{os.getpid()}.1").touch()  # live pid, wrong starttime = reused
    (q / ".counter").write_text("2\n")
    t0 = time.time()
    proc = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="20")
    [(rc, err)] = _finish(proc)
    assert rc == 0, err
    assert time.time() - t0 < 8, "a stale ticket made the queue wait"
    assert _tickets(tmp_path) == []


def test_a_sigkilled_waiter_never_blocks_the_queue(tmp_path: Path) -> None:
    holder = _hold(tmp_path, 2)
    victim = _with_lock(tmp_path, "true")
    _wait_for(lambda: len(_tickets(tmp_path)) == 1)
    os.killpg(os.getpgid(victim.pid), signal.SIGKILL)
    victim.wait(timeout=10)
    after = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="15")
    (rc_h, _), (rc_a, err) = _finish(holder, after)
    assert rc_h == 0 and rc_a == 0, err
    assert "timed out" not in err
    assert _tickets(tmp_path) == []


def test_timeout_counts_from_the_last_queue_progress(tmp_path: Path) -> None:
    """H, A and B hold 3 s each; C waits ~8-9 s in total with a 6 s timeout and must still
    succeed because the lock changes hands every ~3-4 s (a bare `flock -w 6` fails here)."""
    holder = _hold(tmp_path, 3)
    a = _with_lock(tmp_path, "sleep 3")
    _wait_for(lambda: len(_tickets(tmp_path)) == 1)
    b = _with_lock(tmp_path, "sleep 3")
    _wait_for(lambda: len(_tickets(tmp_path)) == 2)
    t0 = time.time()
    c = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="6")
    results = _finish(holder, a, b, c)
    assert all(rc == 0 for rc, _ in results), results
    assert time.time() - t0 > 6.5, "C never really waited longer than its timeout"


def test_timeout_still_fires_behind_a_stuck_holder(tmp_path: Path) -> None:
    holder = _hold(tmp_path, 8)
    try:
        t0 = time.time()
        [(rc, err)] = _finish(_with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="2"))
        assert rc == 1
        assert "FAIL: timed out after 2s waiting for the gate lock held by" in err
        assert time.time() - t0 < 6
        assert _tickets(tmp_path) == []  # a timed-out waiter leaves no ticket behind
    finally:
        os.killpg(os.getpgid(holder.pid), signal.SIGKILL)
        holder.wait(timeout=10)


def test_a_waiter_ahead_timing_out_is_not_progress(tmp_path: Path) -> None:
    """DA-gfl-2: behind ONE stuck holder every waiter fails after ~its own timeout; the
    first waiter giving up must not restart the second one's clock."""
    holder = _hold(tmp_path, 20)
    try:
        t0 = time.time()
        w1 = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="4")
        _wait_for(lambda: len(_tickets(tmp_path)) == 1)
        w2 = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="4")
        _wait_for(lambda: len(_tickets(tmp_path)) == 2)
        (rc1, err1), (rc2, err2) = _finish(w1, w2)
        assert rc1 == 1 and rc2 == 1, err1 + err2
        assert "timed out" in err2
        assert time.time() - t0 < 7.5, "w2's clock restarted when w1 timed out"
    finally:
        os.killpg(os.getpgid(holder.pid), signal.SIGKILL)
        holder.wait(timeout=10)


def test_an_unreaped_killed_waiter_is_skipped(tmp_path: Path) -> None:
    """DA-gfl-1: a SIGKILLed waiter whose parent has not reaped it yet is a zombie that still
    has /proc/<pid>/stat with the same starttime; its ticket must count as dead."""
    holder = _hold(tmp_path, 2)
    zombie = _with_lock(tmp_path, "true")
    _wait_for(lambda: len(_tickets(tmp_path)) == 1)
    os.killpg(os.getpgid(zombie.pid), signal.SIGKILL)
    _wait_for(lambda: Path(f"/proc/{zombie.pid}/stat").read_text().rsplit(") ", 1)[1][0] == "Z")
    try:
        t0 = time.time()
        after = _with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="8")
        (rc_h, _), (rc_a, err) = _finish(holder, after)
        assert rc_h == 0 and rc_a == 0, err
        assert time.time() - t0 < 7, "the zombie's ticket blocked the queue"
    finally:
        zombie.wait(timeout=10)  # reap it only now
    assert _tickets(tmp_path) == []


@pytest.mark.parametrize("value", ["abc", "0", "-5", "1.5"])
def test_an_invalid_timeout_fails_at_once(tmp_path: Path, value: str) -> None:
    """DA-gfl-4: a non-positive-integer GATE_LOCK_TIMEOUT fails loudly, never waits forever."""
    t0 = time.time()
    [(rc, err)] = _finish(_with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT=value))
    assert rc == 1
    assert "GATE_LOCK_TIMEOUT must be a positive integer" in err
    assert time.time() - t0 < 5
    assert _tickets(tmp_path) == []


def test_a_counter_flock_failure_fails_loudly(tmp_path: Path) -> None:
    """DA-gfl-5: when flock itself does not work (e.g. a filesystem without lock support,
    simulated by a failing `flock` first on PATH) the run fails at once with a clear message,
    not after a full timeout with a misleading "timed out"."""
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    stub = stub_dir / "flock"
    stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    stub.chmod(0o755)
    t0 = time.time()
    path = f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"
    [(rc, err)] = _finish(_with_lock(tmp_path, "true", PATH=path))
    assert rc == 1
    assert "cannot lock the gate lock queue counter" in err
    assert "timed out" not in err
    assert time.time() - t0 < 5


def test_a_bare_flock_holder_still_excludes_queued_runs(tmp_path: Path) -> None:
    lock = tmp_path / "gate.lock"
    raw = subprocess.Popen(["flock", str(lock), "sleep", "2"], start_new_session=True)
    time.sleep(0.5)
    t0 = time.time()
    [(rc, err)] = _finish(_with_lock(tmp_path, "true", GATE_LOCK_TIMEOUT="10"))
    raw.wait(timeout=10)
    assert rc == 0, err
    assert time.time() - t0 >= 1.0, "the queued run did not wait for the bare flock holder"


def test_a_queued_holder_still_excludes_a_bare_flock(tmp_path: Path) -> None:
    holder = _hold(tmp_path, 2)
    try:
        probe = subprocess.run(["flock", "-n", str(tmp_path / "gate.lock"), "true"])
        assert probe.returncode == 1
    finally:
        _finish(holder)


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".githooks").mkdir()
    shutil.copy(GATE, repo / "scripts" / "gate.sh")
    hook = repo / ".githooks" / "pre-push"
    hook.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    for path in (repo / "scripts" / "gate.sh", hook):
        path.chmod(0o755)
    for args in (["init", "-q"], ["add", "-A"], ["config", "core.hooksPath", ".githooks"]):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    return repo


def test_gate_sh_joins_the_same_queue_and_prints_the_holder(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    holder = _hold(tmp_path, 2)
    gate = subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--only", "git-modes"],
        cwd=repo,
        env=_env(tmp_path, GATE_LOCK_TIMEOUT="20"),
        capture_output=True,
        text=True,
        timeout=60,
    )
    _finish(holder)
    assert gate.returncode == 0, gate.stdout + gate.stderr
    assert "gate: waiting for the gate lock held by" in gate.stderr
    assert f"pid={holder.pid}" in gate.stderr
    assert "ahead in the queue" in gate.stderr
    assert _tickets(tmp_path) == []
