"""backend/tests/test_attack_accounts.py -- scripts/attack/accounts.sh's own gate ("dry run").

Proves that neither the account-creation nor the account-erasure dry run ever prints a lab
account's password on any line of stdout/stderr: both HTTP request bodies go to curl over
stdin (never on the command line), so DRY_RUN's shell-quoted argv echo -- the same mechanism
every other wrapper uses -- never includes the password.

Runs only the real accounts.sh under DRY_RUN=1 (never DRY_RUN=0): no tool, no network, no
live HTTP call is ever made by this test.
"""

from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path

ATTACK_DIR = Path(__file__).resolve().parents[2] / "scripts" / "attack"


def _run_dry(
    action: str, target: str, results_dir: Path, run_id: str
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "DRY_RUN": "1",
        "SECRAG_ATTACK_RESULTS_DIR": str(results_dir),
        "RUN_ID": run_id,
    }
    return subprocess.run(
        [str(ATTACK_DIR / "accounts.sh"), action, target],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_create_dry_run_never_prints_the_generated_passwords(tmp_path: Path) -> None:
    result = _run_dry("create", "http://localhost:13000/", tmp_path, "run1")
    assert result.returncode == 0, result.stderr
    creds_file = tmp_path / "run1" / "accounts.env"
    assert creds_file.exists()
    passwords = [
        line.split("=", 1)[1] for line in creds_file.read_text(encoding="utf-8").splitlines()
    ]
    assert len(passwords) == 2
    combined_output = result.stdout + result.stderr
    for password in passwords:
        assert password not in combined_output


def test_erase_dry_run_never_prints_a_password_written_by_a_prior_create(
    tmp_path: Path,
) -> None:
    # A throwaway password built at runtime (never a literal in this file) -- stands in for
    # the one accounts.sh's own `create` action would have written.
    user_password = secrets.token_hex(12)
    admin_password = secrets.token_hex(12)
    run_dir = tmp_path / "run2"
    run_dir.mkdir()
    creds_file = run_dir / "accounts.env"
    creds_file.write_text(
        f"USER_PASSWORD={user_password}\nADMIN_PASSWORD={admin_password}\n", encoding="utf-8"
    )
    creds_file.chmod(0o600)
    result = _run_dry("erase", "http://localhost:13000/", tmp_path, "run2")
    assert result.returncode == 0, result.stderr
    combined_output = result.stdout + result.stderr
    assert user_password not in combined_output
    assert admin_password not in combined_output
