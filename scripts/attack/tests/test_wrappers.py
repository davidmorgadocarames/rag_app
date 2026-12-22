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
