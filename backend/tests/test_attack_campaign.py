"""backend/tests/test_attack_campaign.py -- scripts/attack/campaign.sh's own gate ("shellcheck,
dry run"). Moved here (from scripts/attack/tests/) so it is actually picked up by the pytest
gate step, which only runs backend/tests (backend/pyproject.toml's testpaths).

"Unit tests with fakes only": this never invokes the real per-tool wrappers
(``accounts.sh``, ``zap.sh``, ``nuclei.sh``, ``dalfox.sh``, ``sqlmap.sh``). Each test copies
``campaign.sh`` and ``lib/common.sh`` unmodified into a throwaway directory next to trivial
FAKE stand-ins for the five wrappers (each one just appends its own name + args to a log file
and exits 0 -- no tool, no network, no Docker, nothing resembling a scan ever runs), so the
test proves campaign.sh's own chaining/kill-switch/cleanup logic without ever touching a real
attack tool.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ATTACK_DIR = Path(__file__).resolve().parents[2] / "scripts" / "attack"
FAKE_WRAPPERS = ("accounts", "zap", "nuclei", "dalfox", "sqlmap")


@pytest.fixture
def fake_campaign_dir(tmp_path: Path) -> Path:
    campaign_dir = tmp_path / "campaign"
    (campaign_dir / "lib").mkdir(parents=True)
    shutil.copy(ATTACK_DIR / "campaign.sh", campaign_dir / "campaign.sh")
    shutil.copy(ATTACK_DIR / "lib" / "common.sh", campaign_dir / "lib" / "common.sh")
    (campaign_dir / "campaign.sh").chmod(0o755)
    log_path = tmp_path / "calls.log"
    for name in FAKE_WRAPPERS:
        fake = campaign_dir / f"{name}.sh"
        fake.write_text(
            "#!/usr/bin/env bash\n" f'echo "FAKE-{name}.sh $*" >> "{log_path}"\n' "exit 0\n",
            encoding="utf-8",
        )
        fake.chmod(0o755)
    return campaign_dir


def _run(
    campaign_dir: Path, target: str, results_dir: Path, run_id: str
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "DRY_RUN": "1",
        "SECRAG_ATTACK_RESULTS_DIR": str(results_dir),
        "RUN_ID": run_id,
    }
    return subprocess.run(
        [str(campaign_dir / "campaign.sh"), target],
        cwd=campaign_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_campaign_chains_every_wrapper_in_order(fake_campaign_dir: Path, tmp_path: Path) -> None:
    result = _run(fake_campaign_dir, "http://localhost:13000/", tmp_path / "results", "run1")
    assert result.returncode == 0, result.stderr
    log_path = tmp_path / "calls.log"
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert lines == [
        "FAKE-accounts.sh create http://localhost:13000/",
        "FAKE-zap.sh http://localhost:13000/",
        "FAKE-nuclei.sh http://localhost:13000/",
        "FAKE-dalfox.sh http://localhost:13000/",
        "FAKE-sqlmap.sh http://localhost:13000/",
        "FAKE-accounts.sh erase http://localhost:13000/",
    ]


def test_campaign_refuses_an_out_of_scope_target_before_any_step(
    fake_campaign_dir: Path, tmp_path: Path
) -> None:
    result = _run(fake_campaign_dir, "https://example.com/", tmp_path / "results", "run2")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_campaign_stops_before_any_step_when_the_kill_switch_is_already_set(
    fake_campaign_dir: Path, tmp_path: Path
) -> None:
    results_dir = tmp_path / "results"
    run_dir = results_dir / "run3"
    run_dir.mkdir(parents=True)
    (run_dir / "KILL").touch()
    result = _run(fake_campaign_dir, "http://localhost:13000/", results_dir, "run3")
    assert result.returncode != 0
    assert "kill switch engaged" in result.stderr
    assert not (tmp_path / "calls.log").exists()


def test_campaign_stops_mid_chain_when_a_step_sets_the_kill_switch(
    fake_campaign_dir: Path, tmp_path: Path
) -> None:
    """A later step (not the first) can set the kill switch while it runs (simulating an
    operator pulling the switch mid-scan). The next step must never start, and the cleanup
    trap must still run -- but since the switch means "stop everything now", cleanup must
    print the manual erase command instead of erasing anything itself."""
    results_dir = tmp_path / "results"
    run_id = "run4"
    run_dir = results_dir / run_id
    log_path = tmp_path / "calls.log"
    zap_fake = fake_campaign_dir / "zap.sh"
    zap_fake.write_text(
        "#!/usr/bin/env bash\n"
        f'echo "FAKE-zap.sh $*" >> "{log_path}"\n'
        f'mkdir -p "{run_dir}"\n'
        f'touch "{run_dir}/KILL"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    zap_fake.chmod(0o755)
    result = _run(fake_campaign_dir, "http://localhost:13000/", results_dir, run_id)
    assert result.returncode != 0
    assert "kill switch engaged" in result.stderr
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert lines == [
        "FAKE-accounts.sh create http://localhost:13000/",
        "FAKE-zap.sh http://localhost:13000/",
    ]  # nuclei/dalfox/sqlmap/erase never ran
    assert "were NOT auto-erased" in result.stderr  # cleanup ran, but did not erase


def test_campaign_erases_lab_accounts_via_cleanup_trap_when_a_later_step_fails(
    fake_campaign_dir: Path, tmp_path: Path
) -> None:
    """A scanner step failing after accounts were created must still erase them, even though
    the normal "erase lab accounts" chain step is never reached."""
    log_path = tmp_path / "calls.log"
    nuclei_fake = fake_campaign_dir / "nuclei.sh"
    nuclei_fake.write_text(
        "#!/usr/bin/env bash\n" f'echo "FAKE-nuclei.sh $*" >> "{log_path}"\n' "exit 1\n",
        encoding="utf-8",
    )
    nuclei_fake.chmod(0o755)
    result = _run(fake_campaign_dir, "http://localhost:13000/", tmp_path / "results", "run5")
    assert result.returncode != 0
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert lines == [
        "FAKE-accounts.sh create http://localhost:13000/",
        "FAKE-zap.sh http://localhost:13000/",
        "FAKE-nuclei.sh http://localhost:13000/",
        "FAKE-accounts.sh erase http://localhost:13000/",  # cleanup trap, not the normal step
    ]
    assert "erasing lab accounts before exiting" in result.stderr
