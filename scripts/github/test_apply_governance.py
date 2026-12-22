"""Pytest for scripts/github/apply_governance.sh dry-run mode (T15.12.1, block 15-OSS-gh).

Runs the real script as a subprocess, with a FAKE `gh` on PATH (never the real one, never
network) plus the real `jq`, and parses the exact JSON payloads it prints. The fake `gh`
itself fails the whole run if it is ever asked for a write (``-X POST/PUT/PATCH/DELETE`` or
``--input``) -- so a passing dry-run test already proves "never actually invoked gh api for
a write" is really true for this run, not just that the script *says* "DRY-RUN".

Proves the two shapes the done-when (and R1,
status/proposals/2026-12-22_preparacion-promocion-fase15.md) care about:
  - the branch ruleset's bypass_actors payload names the repository "admin" role, or a
    single-maintainer repo could never merge to `main` again once the ruleset is applied;
  - no `azure-prod` / environment anything appears anywhere in the output (DEC-123, Azure
    frozen -- the environment/federated-credential part was explicitly dropped).

Run directly (no app install, pure subprocess + stdlib + pytest):
    <repo>/backend/.venv/bin/pytest scripts/github/test_apply_governance.py -v
"""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "github" / "apply_governance.sh"

# Only ever asked to read (never write) when the script under test is run in dry-run mode.
# Exits non-zero the moment it sees a write-shaped call, which is what actually proves
# dry-run never writes -- not just that the script printed the word "DRY-RUN".
FAKE_GH = """#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "api" ]; then
  shift
  for a in "$@"; do
    case "$a" in
      -X|--input) echo "fake gh: unexpected WRITE-shaped call: gh api $*" >&2; exit 1 ;;
    esac
  done
  # read-only GET of the rulesets list: pretend none exists yet (empty result).
  exit 0
fi
echo "fake gh: unexpected subcommand: $*" >&2
exit 1
"""


@pytest.fixture()
def fake_path(tmp_path: Path) -> str:
    gh = tmp_path / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    real_jq = shutil.which("jq")
    assert real_jq, "jq not found on PATH -- required by apply_governance.sh"
    real_bash = shutil.which("bash")
    assert real_bash, "bash not found on PATH"
    dirs = {str(tmp_path), str(Path(real_jq).parent), str(Path(real_bash).parent), "/usr/bin", "/bin"}
    return ":".join(dirs)


def run_script(fake_path: str, *extra_args: str) -> str:
    result = subprocess.run(
        ["bash", str(SCRIPT), *extra_args],
        env={"PATH": fake_path, "GH_REPO": "owner/repo"},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"stdout={result.stdout}\nstderr={result.stderr}"
    return result.stdout


def _json_blocks(stdout: str) -> list[dict]:
    """Every DRY-RUN call followed by a jq-pretty-printed JSON body, parsed in order."""
    lines = stdout.splitlines()
    blocks: list[dict] = []
    i = 0
    while i < len(lines):
        if lines[i].startswith("DRY-RUN:") and lines[i].rstrip().endswith("--input -"):
            j = i + 1
            buf = []
            while j < len(lines) and not lines[j].startswith("DRY-RUN:") and lines[j].strip():
                buf.append(lines[j])
                j += 1
            blocks.append(json.loads("\n".join(buf)))
            i = j
        else:
            i += 1
    return blocks


def test_default_mode_is_dry_run(fake_path: str) -> None:
    out = run_script(fake_path)
    assert "DRY-RUN:" in out
    assert "apply_governance: applied" not in out


def test_ruleset_payload_has_the_admin_bypass_actor(fake_path: str) -> None:
    blocks = _json_blocks(run_script(fake_path))
    ruleset = next(b for b in blocks if b.get("name") == "main-ci")
    assert ruleset["bypass_actors"] == [
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}
    ]
    assert ruleset["target"] == "branch"
    assert ruleset["conditions"]["ref_name"]["include"] == ["refs/heads/main"]


def test_ruleset_requires_review_code_owner_and_green_checks(fake_path: str) -> None:
    blocks = _json_blocks(run_script(fake_path))
    ruleset = next(b for b in blocks if b.get("name") == "main-ci")
    rule_types = {r["type"] for r in ruleset["rules"]}
    assert {"deletion", "non_fast_forward", "required_linear_history", "pull_request", "required_status_checks"} <= rule_types

    pr_rule = next(r for r in ruleset["rules"] if r["type"] == "pull_request")
    assert pr_rule["parameters"]["required_approving_review_count"] >= 1
    assert pr_rule["parameters"]["require_code_owner_review"] is True

    checks_rule = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")
    contexts = {c["context"] for c in checks_rule["parameters"]["required_status_checks"]}
    assert "secrag/gate-full" in contexts
    assert len(contexts) >= 6  # the 5 CI jobs + secrag/gate-full


def test_secret_scanning_and_push_protection_enabled(fake_path: str) -> None:
    blocks = _json_blocks(run_script(fake_path))
    repo_patch = next(b for b in blocks if "security_and_analysis" in b)
    sa = repo_patch["security_and_analysis"]
    assert sa["secret_scanning"]["status"] == "enabled"
    assert sa["secret_scanning_push_protection"]["status"] == "enabled"


def test_no_azure_prod_environment_anywhere(fake_path: str) -> None:
    out = run_script(fake_path, "--dry-run")
    assert "azure-prod" not in out
    assert "environment" not in out.lower()
    assert "/environments" not in out
    for block in _json_blocks(out):
        assert "environment" not in json.dumps(block).lower()


def test_never_prints_a_token(fake_path: str) -> None:
    out = run_script(fake_path)
    assert "ghp_" not in out
    assert "gho_" not in out
    assert "Authorization" not in out
