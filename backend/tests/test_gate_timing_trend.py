"""`scripts/gate.sh --timing-trend` -- the short, live, per-push check that compares each
timing-class step's elapsed time against the mean of its own last 5 GOOD runs. Same
throwaway-repo idiom as test_gate_timing_lane.py (own scratch HOME + GATE_TIMING_HISTORY_FILE
per test), and the same GATE_TIMING_STEPS override (cheap steps, no Docker/DB) so this never
needs the real gate stack."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE = REPO_ROOT / "scripts" / "gate.sh"

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _make_repo(tmp_path: Path) -> Path:
    """A throwaway repo with just scripts/gate.sh -- same minimal shape as
    test_gate_timing_lane.py's own _make_repo (no Docker, no gate stack)."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".githooks").mkdir()
    shutil.copy(GATE, repo / "scripts" / "gate.sh")
    (repo / ".githooks" / "pre-push").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    (repo / "scripts" / "gate.sh").chmod(0o755)
    (repo / ".githooks" / "pre-push").chmod(0o755)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "init")
    return repo


def _gate_env(repo: Path, **env: str) -> dict[str, str]:
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GATE_")
        and k not in {"GITHUB_ACTIONS", "GIT_DIR", "GIT_WORK_TREE", "XDG_RUNTIME_DIR"}
    }
    scratch_home = {"HOME": str(repo.parent / "scratch-home")}
    return {**base, "GATE_VENV": str(repo / "no-venv"), **scratch_home, **env}


def _gate(
    repo: Path, *args: str, timeout: int = 30, **env: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), *args],
        cwd=repo,
        env=_gate_env(repo, **env),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _seed_good(history: Path, step: str, values: list[float], sha: str = "deadbeef") -> None:
    lines = [
        f"step={step} sha={sha} elapsed={v} at=2026-12-01T00:00:00Z load=0.1 result=GOOD"
        for v in values
    ]
    history.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --- mode / step list -----------------------------------------------------------------


@needs_tools
def test_timing_trend_mode_runs_only_the_timing_steps(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "timing-trend")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == ["erasure-scale", "latency"]


@needs_tools
def test_timing_trend_cli_flag_parses_without_an_unknown_argument_error(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--timing-trend", "--list")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "unknown argument" not in proc.stderr


# --- baseline-building (fewer than 5 good samples) -------------------------------------


@needs_tools
def test_timing_trend_empty_history_is_baseline_building_not_blocked(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "baseline-building (0/5 good samples)" in proc.stdout
    assert "BLOCK" not in proc.stdout
    content = history.read_text(encoding="utf-8")
    assert "step=secrets" in content
    assert "result=GOOD" in content


@needs_tools
def test_timing_trend_missing_history_file_is_baseline_building_not_a_crash(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(tmp_path / "no" / "such" / "history"),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    assert "baseline-building" in proc.stdout


@needs_tools
def test_timing_trend_corrupt_history_file_is_skipped_not_a_crash(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    history.write_text(
        "not-a-valid-history-line\nstep=secrets sha=x (missing fields)\n", encoding="utf-8"
    )
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr
    # every corrupt/malformed line is ignored -- 0 good samples recognised, same as an empty file.
    assert "baseline-building (0/5 good samples)" in proc.stdout
    assert history.read_text(encoding="utf-8").count("not-a-valid-history-line") == 1


@needs_tools
def test_timing_trend_fewer_than_5_good_samples_warns_and_never_blocks(tmp_path: Path) -> None:
    """Even a wildly slower run never blocks while the step is still baseline-building."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10])
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="999",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "baseline-building (2/5 good samples)" in proc.stdout
    assert "BLOCK" not in proc.stdout


# --- regression math: boundary, block, outlier ------------------------------------------


@needs_tools
def test_timing_trend_more_than_20_percent_slower_blocks_naming_step_number_and_baseline(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10, 10, 10, 10])
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="13",
    )
    assert proc.returncode == 1
    assert "BLOCK: step 'secrets' took 13s" in proc.stdout + proc.stderr
    assert "10.00s mean of the last 5 good runs" in proc.stdout + proc.stderr
    assert "step=secrets sha=" in history.read_text(encoding="utf-8")
    assert "result=BAD" in history.read_text(encoding="utf-8")


@needs_tools
def test_timing_trend_exactly_20_percent_slower_is_not_a_regression(tmp_path: Path) -> None:
    """The boundary: strictly MORE than 20% slower blocks -- exactly 20% does not."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10, 10, 10, 10])
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="12",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "BLOCK" not in proc.stdout


@needs_tools
def test_timing_trend_just_over_20_percent_slower_blocks(tmp_path: Path) -> None:
    """Right past the boundary (12.1s vs a 10s mean, +21%) must block."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10, 10, 10, 10])
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="12.1",
    )
    assert proc.returncode == 1
    assert "BLOCK" in proc.stdout + proc.stderr


@needs_tools
def test_timing_trend_one_outlier_in_the_last_5_pulls_the_mean_up(tmp_path: Path) -> None:
    """The baseline is a literal mean (no outlier rejection, no median): a run that would
    regress against the other 4 samples alone is still accepted once the outlier is in the
    window, proving the arithmetic really is a plain mean of all 5."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10, 10, 10, 50])  # mean = 18
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="15",  # > 10*1.2=12 but < 18*1.2=21.6
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "BLOCK" not in proc.stdout


@needs_tools
def test_timing_trend_a_blocked_run_is_excluded_from_the_next_baseline(tmp_path: Path) -> None:
    """A BAD (regression) entry never counts as a good sample -- the mean used for the NEXT
    run is unaffected by it, so a blocked-but-later-landed slow run can never drag its own
    baseline up."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    _seed_good(history, "secrets", [10, 10, 10, 10, 10])
    first = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="50",
    )
    assert first.returncode == 1
    second = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        GATE_TIMING_TREND_TEST_ELAPSED="12",  # exactly 20% over the ORIGINAL 10s mean
    )
    assert second.returncode == 0, second.stdout + second.stderr
    assert "BLOCK" not in second.stdout


# --- functional step failure (not a trend regression) -----------------------------------


@needs_tools
def test_timing_trend_a_functional_step_failure_blocks_and_is_recorded_bad(
    tmp_path: Path,
) -> None:
    """step_secrets FAILs on a tracked .env file -- a real step failure, never a silent PASS,
    and never confused with a trend regression in the message."""
    repo = _make_repo(tmp_path)
    (repo / ".env").write_text("SECRET=x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "env")
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    history = tmp_path / "history"
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
    )
    assert proc.returncode == 1
    assert "not a timing-trend regression" in proc.stdout + proc.stderr
    assert "result=BAD" in history.read_text(encoding="utf-8")


# --- load guard: retries, then INCONCLUSIVE (never a PASS) ------------------------------


@needs_tools
def test_timing_trend_load_retry_exhaustion_is_inconclusive_never_pass(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("99.0 1.0 1.0 1/100 1\n", encoding="utf-8")
    history = tmp_path / "history"
    proc = _gate(
        repo,
        "--timing-trend",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_MAX_LOAD="4",
        GATE_TIMING_TREND_MAX_ATTEMPTS="2",
        GATE_TIMING_TREND_RETRY_SLEEP="0",
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_HISTORY_FILE=str(history),
        timeout=30,
    )
    assert proc.returncode == 4
    assert "INCONCLUSIVE" in proc.stdout + proc.stderr
    # never ran a single step -- nothing recorded, and never a PASS.
    assert not history.exists()
    assert "GATE: PASS" not in proc.stdout


@needs_tools
def test_timing_trend_retries_and_succeeds_once_the_load_drops(tmp_path: Path) -> None:
    """The load guard waits and retries BY ITSELF (never a one-shot refusal like --timing's
    own) -- a transient spike that clears within the attempt budget still lets the check run
    and PASS."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("99.0 1.0 1.0 1/100 1\n", encoding="utf-8")
    history = tmp_path / "history"
    proc = subprocess.Popen(
        ["bash", str(repo / "scripts" / "gate.sh"), "--timing-trend"],
        cwd=repo,
        env=_gate_env(
            repo,
            GATE_LOADAVG_FILE=str(loadavg),
            GATE_TIMING_MAX_LOAD="4",
            GATE_TIMING_TREND_MAX_ATTEMPTS="3",
            GATE_TIMING_TREND_RETRY_SLEEP="1",
            GATE_TIMING_STEPS="secrets",
            GATE_TIMING_HISTORY_FILE=str(history),
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        time.sleep(0.5)  # well inside the first 1s retry sleep
        loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
        out, _ = proc.communicate(timeout=20)
        rc = proc.returncode
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=5)
    assert rc == 0, out
    assert "INCONCLUSIVE" not in out
    assert "attempt 1/3" in out


# --- history file: atomic append, concurrent-safe ----------------------------------------


@needs_tools
def test_timing_trend_history_append_is_atomic_under_concurrent_writers(tmp_path: Path) -> None:
    """Many concurrent appends (the test-only --append-timing-trend-history entry point, no
    real ~5 min run needed) never interleave a half-written line and never lose one -- the
    flock + tmp-file-then-rename idiom in append_timing_trend_history()."""
    repo = _make_repo(tmp_path)
    history = tmp_path / "history"
    n = 20
    errors: list[str] = []

    def append_one(i: int) -> None:
        line = (
            f"step=secrets sha=concurrent{i} elapsed=1 at=2026-12-01T00:00:00Z"
            " load=0.1 result=GOOD"
        )
        proc = _gate(
            repo,
            "--append-timing-trend-history",
            line,
            GATE_TIMING_HISTORY_FILE=str(history),
            timeout=20,
        )
        if proc.returncode != 0:
            errors.append(proc.stdout + proc.stderr)

    threads = [threading.Thread(target=append_one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=25)

    assert not errors, errors
    lines = history.read_text(encoding="utf-8").splitlines()
    assert len(lines) == n, f"expected {n} complete lines, got {len(lines)}: {lines}"
    seen = {ln.split()[1] for ln in lines}  # sha=concurrent<i>
    assert seen == {f"sha=concurrent{i}" for i in range(n)}


@needs_tools
def test_timing_trend_history_append_works_with_a_missing_history_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    history = tmp_path / "does" / "not" / "exist" / "yet" / "history"
    proc = _gate(
        repo,
        "--append-timing-trend-history",
        "step=secrets sha=x elapsed=1 at=2026-12-01T00:00:00Z load=0.1 result=GOOD",
        GATE_TIMING_HISTORY_FILE=str(history),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert history.read_text(encoding="utf-8").strip().endswith("result=GOOD")
