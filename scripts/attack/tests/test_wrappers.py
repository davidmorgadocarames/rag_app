"""scripts/attack/tests/test_wrappers.py — T22.0.2's own Gate line ("pytest (wrappers),
shellcheck"). Runs every wrapper with DRY_RUN=1 (no Docker, no network, no live target) and
checks the exact docker command it would build, the RoE guard and the kill switch.

Tonight's note (block 22-A, no-PC-load rule): NOT run via pytest tonight — this worktree's
backend/.venv is not warmed and installing one is itself a heavy step deferred to the orchestrator
(see the block report's "Pending heavy runs"). The equivalent checks were run tonight directly in
bash via `scripts/attack/tests/smoke.sh` (no install needed) and passed; this file is the
committed, gate-integrated version for when `scripts/gate.sh` next runs `--full` on this branch.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ATTACK_DIR = Path(__file__).resolve().parent.parent


def run_wrapper(script: str, *args: str, run_id: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DRY_RUN": "1", "RUN_ID": run_id}
    return subprocess.run(
        [str(ATTACK_DIR / script), *args],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("script", "target", "expected_fragment"),
    [
        ("zap.sh", "http://localhost:3000/", "zap-full-scan.py -t http://localhost:3000/"),
        ("nuclei.sh", "http://127.0.0.1:8000/", "-u http://127.0.0.1:8000/"),
        ("dalfox.sh", "http://secrag-attack-backend:8000/", "url http://secrag-attack-backend:8000/"),
    ],
)
def test_wrapper_dry_run_builds_expected_command(
    script: str, target: str, expected_fragment: str, tmp_path: Path
) -> None:
    result = run_wrapper(script, target, run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert expected_fragment in result.stdout


def test_sqlmap_always_hard_codes_level_and_risk(tmp_path: Path) -> None:
    result = run_wrapper("sqlmap.sh", "http://localhost:8000/api/x", run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert "--level 3 --risk 1" in result.stdout


def test_roe_guard_refuses_an_out_of_scope_target(tmp_path: Path) -> None:
    result = run_wrapper("nuclei.sh", "https://example.com/", run_id=f"test-{tmp_path.name}")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr


def test_kill_switch_stops_an_in_scope_wrapper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_id = f"test-{tmp_path.name}"
    monkeypatch.setenv("SECRAG_ATTACK_RESULTS_DIR", str(tmp_path))
    run_dir = tmp_path / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "KILL").touch()
    env = {**os.environ, "DRY_RUN": "1", "RUN_ID": run_id, "SECRAG_ATTACK_RESULTS_DIR": str(tmp_path)}
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://localhost:3000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "kill switch engaged" in result.stderr


def test_unset_dry_run_defaults_safe(tmp_path: Path) -> None:
    """DA-22-A-5: a wrapper invoked with NO `DRY_RUN` at all (the real-world "forgotten var"
    case) must still only print the command, never attempt a real docker run."""
    env = {k: v for k, v in os.environ.items() if k != "DRY_RUN"}
    env["RUN_ID"] = f"test-{tmp_path.name}"
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://127.0.0.1:8000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("DRY_RUN nuclei:")


def test_unpinned_image_refuses_a_live_run(tmp_path: Path) -> None:
    """DA-22-A-2: nuclei.sh's image has no `@sha256:` pin yet (security-lab/images.lock) — a
    live run (DRY_RUN=0) must refuse before any docker invocation, never actually calling
    `docker run` with an unpinned tag. Safe to set DRY_RUN=0 here because the refusal is
    exactly what is under test (it never reaches the real command)."""
    env = {**os.environ, "DRY_RUN": "0", "RUN_ID": f"test-{tmp_path.name}"}
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://127.0.0.1:8000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "is not pinned by digest" in result.stderr


def test_poll_kill_switch_stops_a_watched_process() -> None:
    """DA-22-A-3: attack_poll_kill_switch's own polling loop, exercised generically (no
    docker) -- a background `sleep` stands in for "the tool container is still running"."""
    script = f"""
    set -euo pipefail
    cd {ATTACK_DIR}
    source lib/common.sh
    sleep 30 &
    sleep_pid=$!
    run_dir=$(mktemp -d)
    attack_poll_kill_switch "$run_dir" "$sleep_pid" kill -TERM "$sleep_pid" &
    watcher_pid=$!
    sleep 0.5
    touch "$run_dir/KILL"
    wait "$watcher_pid" 2>/dev/null || true
    sleep 0.5
    if kill -0 "$sleep_pid" 2>/dev/null; then
      kill -9 "$sleep_pid" 2>/dev/null || true
      echo STILL_ALIVE
      exit 1
    fi
    echo STOPPED
    """
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert "STOPPED" in result.stdout
