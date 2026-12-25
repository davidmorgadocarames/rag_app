"""The `scripts/gate.sh --timing` lane and its supporting modes/flags -- never touches the
real `scripts/gate.sh` lock, log dir or state file (own scratch HOME + GATE_TIMING_STATE_FILE
per test, like test_gate_script.py's own GATE_LOG_DIR isolation)."""

from __future__ import annotations

import os
import shutil
import subprocess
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
    test_gate_script.py's own _make_repo, only as much as --timing/--resolve-steps/
    --timing-status/--timing-check need (no Docker, no gate stack)."""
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


# --- mode lists / exclusion flag (resolve_steps_for_mode via --resolve-steps) -----------


@needs_tools
def test_full_includes_the_timing_steps_by_default(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "full", "0")
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "erasure-scale" in lines
    assert "latency" in lines


@needs_tools
def test_full_no_timing_excludes_the_timing_steps(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "full", "1")
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "erasure-scale" not in lines
    assert "latency" not in lines
    # every other fast/db/seed step is still there -- --no-timing drops exactly the timing
    # class, nothing else.
    assert "pytest" in lines
    assert "db-tests" in lines
    assert "eval" in lines


@needs_tools
def test_timing_mode_runs_only_the_timing_steps(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "timing")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.split() == ["erasure-scale", "latency"]


@needs_tools
def test_list_names_the_timing_step_class(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stderr
    assert "timing class" in proc.stdout
    assert "erasure-scale latency" in proc.stdout


@needs_tools
def test_full_no_timing_cli_flags_parse_without_an_unknown_argument_error(tmp_path: Path) -> None:
    """--full --no-timing is accepted (never "unknown argument") -- the real stack-up is not
    exercised here (no compose project in this throwaway repo); only argument parsing is."""
    proc = _gate(_make_repo(tmp_path), "--full", "--no-timing", "--list")
    assert proc.returncode == 0, proc.stderr
    assert "unknown argument" not in proc.stderr


# --- load refusal / configurable threshold -----------------------------------------------


@needs_tools
def test_timing_refuses_to_start_when_load_is_above_the_threshold(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("99.0 1.0 1.0 1/100 1\n", encoding="utf-8")
    proc = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_MAX_LOAD="4",
        GATE_TIMING_STATE_FILE=str(tmp_path / "state"),
    )
    assert proc.returncode == 1
    # a real run (not a re-entrant query) logs through `main ... 2>&1 | tee`, which merges
    # stderr into the captured stdout stream.
    assert "refuses to start" in proc.stdout
    assert "99.0" in proc.stdout
    # refusing to start is NOT a timing-lane result: nothing recorded.
    assert not (tmp_path / "state").exists()


@needs_tools
def test_timing_max_load_threshold_is_configurable(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("3.5 1.0 1.0 1/100 1\n", encoding="utf-8")
    refused = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_MAX_LOAD="3",
        GATE_TIMING_STATE_FILE=str(tmp_path / "state-a"),
    )
    assert refused.returncode == 1
    assert "refuses to start" in refused.stdout

    allowed = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_MAX_LOAD="4",
        GATE_TIMING_STATE_FILE=str(tmp_path / "state-b"),
    )
    assert "refuses to start" not in allowed.stdout


@needs_tools
def test_timing_does_not_refuse_when_the_loadavg_file_is_unreadable(tmp_path: Path) -> None:
    """Edge case: an unreadable/absent load source fails OPEN (never blocks a run) -- the
    same "can't check, don't block" shape the manual-background-launch guard in
    scripts/gate.sh already uses when /proc is unavailable."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(tmp_path / "does-not-exist"),
        GATE_TIMING_STEPS="secrets pinned-deps",
        GATE_TIMING_STATE_FILE=str(tmp_path / "state"),
    )
    assert "refuses to start" not in proc.stdout
    assert proc.returncode == 0
    assert "result=PASS" in (tmp_path / "state").read_text(encoding="utf-8")


# --- state file write/read + --timing-status ----------------------------------------------


@needs_tools
def test_timing_pass_records_sha_result_and_timestamp(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    state = tmp_path / "state"
    proc = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets pinned-deps",
        GATE_TIMING_STATE_FILE=str(state),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    content = state.read_text(encoding="utf-8")
    assert "result=PASS" in content
    assert "sha=" in content
    assert "at=" in content

    status = _gate(repo, "--timing-status", GATE_TIMING_STATE_FILE=str(state))
    assert status.stdout.strip() == content.strip()


@needs_tools
def test_timing_fail_records_fail_not_pass(tmp_path: Path) -> None:
    """step_secrets FAILs on a tracked .env file -- proves a real step failure, not just the
    load guard, reaches the state file as FAIL (never silently PASS)."""
    repo = _make_repo(tmp_path)
    (repo / ".env").write_text("SECRET=x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.email=t@example.test",
        "-c",
        "user.name=t",
        "commit",
        "-q",
        "-m",
        "add env",
    )
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    state = tmp_path / "state"
    proc = _gate(
        repo,
        "--timing",
        GATE_LOADAVG_FILE=str(loadavg),
        GATE_TIMING_STEPS="secrets",
        GATE_TIMING_STATE_FILE=str(state),
    )
    assert proc.returncode == 1
    assert "result=FAIL" in state.read_text(encoding="utf-8")


@needs_tools
def test_timing_status_when_absent(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _gate(repo, "--timing-status", GATE_TIMING_STATE_FILE=str(tmp_path / "no-such-state"))
    assert proc.returncode == 0
    assert "no --timing lane result recorded" in proc.stdout


# --- mid-run abort -> INCONCLUSIVE (distinct exit code, never PASS) ------------------------


@needs_tools
def test_timing_aborts_inconclusive_when_load_rises_mid_run(tmp_path: Path) -> None:
    """GATE_TIMING_TEST_STEP_DELAY (a test-only hook, same shape as the existing
    GATE_LOCK_TEST_SLEEP) pauses the real run for a known, fixed window AFTER step 1
    ("secrets", which completes in well under a second with no stack) and BEFORE the
    load check for step 2 ("pinned-deps") -- this test sleeps for a fraction of that window
    (deterministic margin, not a race against gate.sh's own unknown work) and rewrites the
    plain GATE_LOADAVG_FILE from low to high in that gap. Proves: the step list ran up to
    the point load rose, step 2 never started, and the result is INCONCLUSIVE (distinct
    exit code 4, never PASS); load-refusal and single-step PASS/FAIL cases are covered
    separately above. (Reading the child's own stdout in real time to pick the moment is
    NOT used here: `tee`'s stdout is block- not line-buffered off a tty, so lines can arrive
    long after they are logically produced.)"""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    state = tmp_path / "state"

    proc = subprocess.Popen(
        ["bash", str(repo / "scripts" / "gate.sh"), "--timing"],
        cwd=repo,
        env=_gate_env(
            repo,
            GATE_LOADAVG_FILE=str(loadavg),
            GATE_TIMING_MAX_LOAD="4",
            GATE_TIMING_STEPS="secrets pinned-deps",
            GATE_TIMING_STATE_FILE=str(state),
            GATE_TIMING_TEST_STEP_DELAY="3",
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        time.sleep(1)  # well inside the 3s delay after step 1; step 1 itself is near-instant
        loadavg.write_text("9.0 0.1 0.1 1/1 1\n", encoding="utf-8")
        out, _ = proc.communicate(timeout=20)
        rc = proc.returncode
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=5)

    assert rc == 4, out
    assert "INCONCLUSIVE" in out
    assert "secrets" in out  # step 1 ran
    # step 2 never ran: its own "== pinned-deps ==" banner never got printed.
    assert "== pinned-deps" not in out
    assert "result=INCONCLUSIVE" in state.read_text(encoding="utf-8")


# --- promotion helper: --timing-check <commit-ish> -----------------------------------------


def _write_state(path: Path, sha: str, result: str) -> None:
    path.write_text(f"sha={sha}\nresult={result}\nat=2026-12-25T00:00:00Z\n", encoding="utf-8")


@needs_tools
def test_timing_check_fails_when_state_is_absent(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _gate(repo, "--timing-check", "HEAD", GATE_TIMING_STATE_FILE=str(tmp_path / "absent"))
    assert proc.returncode == 1
    assert "no --timing lane result recorded" in proc.stderr


@needs_tools
def test_timing_check_fails_on_a_recorded_fail(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    state = tmp_path / "state"
    _write_state(state, head, "FAIL")
    proc = _gate(repo, "--timing-check", "HEAD", GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 1
    assert "not PASS" in proc.stderr


@needs_tools
def test_timing_check_passes_on_an_ancestor_sha(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    (repo / "extra.txt").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", "extra"
    )
    tip = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    state = tmp_path / "state"
    _write_state(state, base, "PASS")
    proc = _gate(repo, "--timing-check", tip, GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK" in proc.stdout


@needs_tools
def test_timing_check_passes_when_the_recorded_sha_equals_the_target(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    state = tmp_path / "state"
    _write_state(state, head, "PASS")
    proc = _gate(repo, "--timing-check", head, GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 0


@needs_tools
def test_timing_check_fails_on_an_unrelated_sha(tmp_path: Path) -> None:
    """A recorded PASS for a sha that is NOT an ancestor of the commit being promoted (e.g. a
    sibling branch, or a sha from a different history) must fail -- never a silent PASS."""
    repo = _make_repo(tmp_path)
    base = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    _git(repo, "checkout", "-q", "-b", "sibling")
    (repo / "sibling.txt").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(
        repo,
        "-c",
        "user.email=t@example.test",
        "-c",
        "user.name=t",
        "commit",
        "-q",
        "-m",
        "sibling",
    )
    sibling_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    state = tmp_path / "state"
    _write_state(state, sibling_sha, "PASS")
    proc = _gate(repo, "--timing-check", base, GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 1
    assert "not an ancestor" in proc.stderr


@needs_tools
def test_timing_check_needs_a_target_argument(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _gate(repo, "--timing-check", GATE_TIMING_STATE_FILE=str(tmp_path / "state"))
    assert proc.returncode == 2
    assert "needs a commit-ish argument" in proc.stderr
