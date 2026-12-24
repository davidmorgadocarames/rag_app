"""Pytest for scripts/github/apply_governance.sh (T15.12.1, block 15-OSS-gh; extended by
main-gate-evidence, CI/supply review 2026-12-23 CI-M2/CI-M3/CI-M5/CI-L8/CI-L9).

Runs the real script as a subprocess, with a FAKE `gh` on PATH (never the real one, never
network) plus the real `jq`, and parses the exact JSON payloads it prints. The fake `gh`
answers the read-only GETs from env vars, records every call in a log file, and fails the
call if it is ever asked for a write (``-X ...`` or ``--input``) -- so a passing dry-run test
proves no write was attempted, not just that the script *says* "DRY-RUN".

What it proves:
  - two rulesets on `main`: "main-ci" (deletion, non_fast_forward, required checks incl.
    `secrag/gate-full`) with NO bypass, and "main-review" (pull_request + linear history)
    whose only bypass is the repository admin role -- so the admin bypass never lifts
    force-push/deletion/checks;
  - two more rulesets (CI-L8): "next-safety" (`refs/heads/next`, no bypass, deletion +
    non_fast_forward) and "tags-immutable" (target `tag`, `phase-*`/`azure-final`/`v*`, no
    bypass, deletion + update -- creation stays allowed);
  - the required checks are exactly the set required today plus the new jobs/status, and
    every context except `secrag/gate-full` is a real job `name:` parsed from
    .github/workflows/ci.yml;
  - actions permissions (main-actions-pin's settings) and the non-provider secret-scanning
    pattern backstop (CI-M3) are both written;
  - a failed ruleset lookup aborts --apply before any write (no duplicate ruleset);
  - a snapshot of every current ruleset is saved and rollback commands are printed first;
  - nothing about deployment targets or Azure (DEC-123), and no token is ever printed.

Run directly (no app install, pure subprocess + stdlib + pytest):
    <repo>/backend/.venv/bin/pytest scripts/github/test_apply_governance.py -v
"""

from __future__ import annotations

import json
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "github" / "apply_governance.sh"
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"

# The contexts "main-ci" requires after main-gate-evidence (CI-M2/CI-M5): the live set
# (read-only GET, 2026-12-22) plus the image/manifests jobs ci.yml already builds and the
# `secrag/gate-full` commit status (CI-M2 -- not a ci.yml job name, checked separately).
JOB_NAME_REQUIRED = {
    "Backend (lint, types, tests incl. DB)",
    "Frontend (lint, types, build)",
    "Jobs image (build, no torch, pg_dump 16, audit)",
    "Backend image (build, reranker baked in, offline rerank)",
    "Ollama image (build, bge-m3 baked in, offline embed)",
    "k8s manifests (kind cluster, Kyverno Audit, stub images)",
    "Secret scan",
    "Gate cheap checks (git modes, shellcheck, venv, dependency-audit, adr-links)",
}
GATE_FULL_STATUS = "secrag/gate-full"
ADMIN_BYPASS = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]

FAKE_GH = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "$FAKE_GH_LOG"
[ "${1:-}" = "api" ] || { echo "fake gh: unexpected subcommand: $*" >&2; exit 1; }
shift
for a in "$@"; do
  case "$a" in
    -X|--input) echo "fake gh: unexpected WRITE-shaped call: gh api $*" >&2; exit 1 ;;
  esac
done
case "$1" in
  */rulesets)
    [ -z "${FAKE_GH_FAIL:-}" ] || { echo "fake gh: HTTP 502" >&2; exit 1; }
    printf '%s\\n' "${FAKE_RULESETS:-[]}" ;;
  */rulesets/*)
    printf '{"id": %s, "rules": [{"type": "deletion"}]}\\n' "${1##*/}" ;;
  *) echo "fake gh: unexpected GET $1" >&2; exit 1 ;;
esac
"""


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, str]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    gh = bindir / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(gh.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    real_jq = shutil.which("jq")
    assert real_jq, "jq not found on PATH -- required by apply_governance.sh"
    real_bash = shutil.which("bash")
    assert real_bash, "bash not found on PATH"
    dirs = [str(bindir), str(Path(real_jq).parent), str(Path(real_bash).parent), "/usr/bin", "/bin"]
    return {
        "PATH": ":".join(dict.fromkeys(dirs)),
        "GH_REPO": "owner/repo",
        "FAKE_GH_LOG": str(tmp_path / "gh.log"),
        "GOVERNANCE_BACKUP_DIR": str(tmp_path / "backups"),
    }


def run(
    env: dict[str, str], *args: str, rc: int = 0, **extra: str
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["bash", str(SCRIPT), *args],
        env={**env, **extra},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == rc, f"stdout={result.stdout}\nstderr={result.stderr}"
    return result


def gh_calls(env: dict[str, str]) -> list[str]:
    log = Path(env["FAKE_GH_LOG"])
    return log.read_text().splitlines() if log.exists() else []


def _json_blocks(stdout: str) -> list[dict]:
    """Every DRY-RUN call followed by a jq-pretty-printed JSON body, parsed in order."""
    lines = stdout.splitlines()
    blocks: list[dict] = []
    i = 0
    while i < len(lines):
        if lines[i].startswith("DRY-RUN:") and lines[i].rstrip().endswith("--input -"):
            j = i + 1
            buf = []
            while (
                j < len(lines)
                and not lines[j].startswith(("DRY-RUN:", "[apply_governance]"))
                and lines[j].strip()
            ):
                buf.append(lines[j])
                j += 1
            blocks.append(json.loads("\n".join(buf)))
            i = j
        else:
            i += 1
    return blocks


def _ruleset(stdout: str, name: str) -> dict:
    return next(b for b in _json_blocks(stdout) if b.get("name") == name)


def _ci_job_names() -> set[str]:
    """Job-level `name:` values (4-space indent) under the top-level `jobs:` key of ci.yml."""
    text = CI_YML.read_text()
    jobs = text[text.index("\njobs:\n") :]
    return {m.strip().strip("'\"") for m in re.findall(r"^    name:\s*(.+)$", jobs, re.M)}


def test_default_mode_is_dry_run(env: dict[str, str]) -> None:
    out = run(env).stdout
    assert "DRY-RUN:" in out
    assert "apply_governance: applied" not in out
    assert not any(c.split()[1:2] == ["-X"] for c in gh_calls(env))


def test_main_ci_keeps_its_controls_with_no_bypass(env: dict[str, str]) -> None:
    ci = _ruleset(run(env).stdout, "main-ci")
    assert ci["bypass_actors"] == []
    assert {r["type"] for r in ci["rules"]} == {
        "deletion",
        "non_fast_forward",
        "required_status_checks",
    }
    assert ci["target"] == "branch"
    assert ci["conditions"]["ref_name"]["include"] == ["refs/heads/main"]
    assert ci["enforcement"] == "active"


def test_main_review_has_review_linear_history_and_only_admin_bypass(env: dict[str, str]) -> None:
    review = _ruleset(run(env).stdout, "main-review")
    assert review["bypass_actors"] == ADMIN_BYPASS
    assert {r["type"] for r in review["rules"]} == {"pull_request", "required_linear_history"}
    assert review["conditions"]["ref_name"]["include"] == ["refs/heads/main"]
    pr_rule = next(r for r in review["rules"] if r["type"] == "pull_request")
    assert pr_rule["parameters"]["required_approving_review_count"] >= 1
    assert pr_rule["parameters"]["require_code_owner_review"] is True


def test_required_checks_are_exactly_todays_set_and_real_ci_job_names(env: dict[str, str]) -> None:
    ci = _ruleset(run(env).stdout, "main-ci")
    rule = next(r for r in ci["rules"] if r["type"] == "required_status_checks")
    contexts = [c["context"] for c in rule["parameters"]["required_status_checks"]]
    assert len(contexts) == len(set(contexts))
    assert GATE_FULL_STATUS in contexts
    job_contexts = set(contexts) - {GATE_FULL_STATUS}
    assert job_contexts == JOB_NAME_REQUIRED
    job_names = _ci_job_names()
    assert len(job_names) >= 8, job_names  # parser sanity: ci.yml has 8 jobs today
    assert job_contexts <= job_names, job_contexts - job_names


def test_next_safety_ruleset_has_no_bypass_and_targets_next(env: dict[str, str]) -> None:
    ns = _ruleset(run(env).stdout, "next-safety")
    assert ns["bypass_actors"] == []
    assert {r["type"] for r in ns["rules"]} == {"deletion", "non_fast_forward"}
    assert ns["target"] == "branch"
    assert ns["conditions"]["ref_name"]["include"] == ["refs/heads/next"]
    assert ns["enforcement"] == "active"


def test_tags_immutable_ruleset_covers_phase_azure_and_v_tags_no_bypass(
    env: dict[str, str],
) -> None:
    tags = _ruleset(run(env).stdout, "tags-immutable")
    assert tags["bypass_actors"] == []
    assert {r["type"] for r in tags["rules"]} == {"deletion", "update"}
    assert tags["target"] == "tag"
    include = tags["conditions"]["ref_name"]["include"]
    assert "refs/tags/phase-*" in include
    assert "refs/tags/azure-final" in include
    assert "refs/tags/v*" in include
    # Creation is never restricted: only deletion/update rule types are present.
    assert "creation" not in {r["type"] for r in tags["rules"]}


def test_actions_permissions_require_sha_pinning_and_selected_actions(env: dict[str, str]) -> None:
    blocks = _json_blocks(run(env).stdout)
    perms = next(b for b in blocks if "allowed_actions" in b)
    assert perms["allowed_actions"] == "selected"
    assert perms["sha_pinning_required"] is True
    selected = next(b for b in blocks if "patterns_allowed" in b)
    assert selected["github_owned_allowed"] is True
    assert "docker/setup-buildx-action@*" in selected["patterns_allowed"]
    assert "docker/build-push-action@*" in selected["patterns_allowed"]


def test_existing_rulesets_are_updated_in_place_never_duplicated(env: dict[str, str]) -> None:
    listing = json.dumps(
        [
            {"id": 111, "name": "main-ci"},
            {"id": 222, "name": "main-review"},
            {"id": 444, "name": "next-safety"},
            {"id": 555, "name": "tags-immutable"},
            {"id": 333, "name": "other"},
        ]
    )
    out = run(env, FAKE_RULESETS=listing).stdout
    calls = [line for line in out.splitlines() if line.startswith("DRY-RUN:")]
    assert "DRY-RUN: gh api -X PUT repos/owner/repo/rulesets/111 --input -" in calls
    assert "DRY-RUN: gh api -X PUT repos/owner/repo/rulesets/222 --input -" in calls
    assert "DRY-RUN: gh api -X PUT repos/owner/repo/rulesets/444 --input -" in calls
    assert "DRY-RUN: gh api -X PUT repos/owner/repo/rulesets/555 --input -" in calls
    assert not any("rulesets" in c and "POST" in c for c in calls)
    assert not any("rulesets/333" in c for c in calls)


def test_lookup_failure_aborts_apply_before_any_write(env: dict[str, str]) -> None:
    res = run(env, "--apply", rc=1, FAKE_GH_FAIL="1")
    assert "ABORT" in res.stderr
    assert gh_calls(env) == ["api repos/owner/repo/rulesets"]  # the one failed GET, no write
    assert not Path(env["GOVERNANCE_BACKUP_DIR"]).exists() or not any(
        Path(env["GOVERNANCE_BACKUP_DIR"]).iterdir()
    )


def test_duplicate_ruleset_name_aborts(env: dict[str, str]) -> None:
    listing = json.dumps([{"id": 1, "name": "main-ci"}, {"id": 2, "name": "main-ci"}])
    res = run(env, "--apply", rc=1, FAKE_RULESETS=listing)
    assert "more than one ruleset named 'main-ci'" in res.stderr
    assert not any(" -X " in f" {c} " for c in gh_calls(env))


def test_snapshot_saved_and_rollback_printed_before_changes(env: dict[str, str]) -> None:
    listing = json.dumps([{"id": 111, "name": "main-ci"}, {"id": 444, "name": "frozen"}])
    out = run(env, FAKE_RULESETS=listing).stdout
    backups = list(Path(env["GOVERNANCE_BACKUP_DIR"]).glob("rulesets-*.json"))
    assert len(backups) == 1
    snap = json.loads(backups[0].read_text())
    assert [s["id"] for s in snap] == [111, 444]
    assert all("rules" in s for s in snap)  # full rulesets, not the rule-less list entries
    rollback = out.index("ROLLBACK")
    assert rollback < out.index("DRY-RUN:")
    assert "select(.id == 111)" in out and str(backups[0]) in out
    assert (
        "gh api -X PUT repos/owner/repo/rulesets/111 --input -"
        in out[rollback : out.index("DRY-RUN:")]
    )
    # main-review/next-safety/tags-immutable are all new here -> disable/delete steps x3.
    assert out.count("enforcement=disabled") == 3
    assert "Enforcement status: Disabled" in out


def test_secret_scanning_and_push_protection_enabled(env: dict[str, str]) -> None:
    repo_patch = next(b for b in _json_blocks(run(env).stdout) if "security_and_analysis" in b)
    sa = repo_patch["security_and_analysis"]
    assert sa["secret_scanning"]["status"] == "enabled"
    assert sa["secret_scanning_push_protection"]["status"] == "enabled"
    # CI-M3 backstop: the server-side non-provider secret pattern scan.
    assert sa["secret_scanning_non_provider_patterns"]["status"] == "enabled"


def test_no_azure_prod_environment_anywhere(env: dict[str, str]) -> None:
    # The snapshot path is pytest's tmp dir, named after this test -- not script output.
    out = run(env, "--dry-run").stdout.replace(env["GOVERNANCE_BACKUP_DIR"], "<backups>")
    assert "azure-prod" not in out
    assert "environment" not in out.lower()
    assert "/environments" not in out
    for block in _json_blocks(out):
        assert "environment" not in json.dumps(block).lower()


def test_never_prints_a_token(env: dict[str, str]) -> None:
    res = run(env)
    for stream in (res.stdout, res.stderr):
        assert "ghp_" not in stream
        assert "gho_" not in stream
        assert "Authorization" not in stream


# CI-L9 (main-gate-evidence): CODEOWNERS must list the supply-chain control files it was
# missing -- every path cited below must actually exist in the tree (F20), and the owned-path
# list must name every one of them.
CODEOWNERS = REPO_ROOT / ".github" / "CODEOWNERS"
CI_L9_PATHS = [
    ".gitleaks.toml",
    ".pre-commit-config.yaml",
    ".githooks/pre-push",
    "scripts/gate.sh",
    ".github/dependabot.yml",
    ".github/CODEOWNERS",
    "backend/Dockerfile",
    "backend/Dockerfile.jobs",
    "frontend/Dockerfile",
    "ollama/Dockerfile",
    "backend/requirements.lock.txt",
    "backend/requirements-dev.lock.txt",
    "backend/requirements-torch.lock.txt",
    "frontend/package-lock.json",
    "scripts/prereqs/install.sh",
    "scripts/k8s/install-tools.sh",
    "backend/src/rag_app/devtools/dependency_audit.py",
]


def _codeowners_paths() -> list[str]:
    """Every `/path ...` entry's path column (leading `/`, trailing whitespace stripped)."""
    paths = []
    for line in CODEOWNERS.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        paths.append(line.split()[0].lstrip("/"))
    return paths


def test_codeowners_lists_the_supply_chain_control_files_and_they_all_exist() -> None:
    owned = _codeowners_paths()
    for rel in CI_L9_PATHS:
        assert any(
            rel == owned_path or rel.startswith(owned_path) for owned_path in owned
        ), f"{rel} is not an owned CODEOWNERS zone"
        target = REPO_ROOT / rel
        assert target.exists(), f"CODEOWNERS cites {rel}, which does not exist at {target}"
