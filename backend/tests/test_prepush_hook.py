"""The pre-push hook picks the gate mode from the pushed refs (T11.0.5, F-2026-09-27-3)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK = REPO_ROOT / ".githooks" / "pre-push"
ZERO = "0" * 40
SHA_A = "a" * 40
SHA_B = "b" * 40

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or not (REPO_ROOT / ".git").exists(),
    reason="needs bash and a git checkout",
)


def _hook(stdin: str, dry_run: bool = True) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "SECRAG_PREPUSH_DRY_RUN": "1" if dry_run else "0"}
    return subprocess.run(
        ["bash", str(HOOK), "origin", "git@github.com:x/y.git"],
        cwd=REPO_ROOT,
        input=stdin,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_only_deletions_do_nothing_even_without_dry_run() -> None:
    proc = _hook(f"(delete) {ZERO} refs/heads/old-branch {SHA_A}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "only deletions pushed" in proc.stdout
    assert "gate" in proc.stdout and "worktree" not in proc.stdout


def test_empty_stdin_does_nothing() -> None:
    proc = _hook("", dry_run=False)
    assert proc.returncode == 0
    assert "only deletions pushed" in proc.stdout


DRY_RUN_RC = 10  # never 0: a forgotten SECRAG_PREPUSH_DRY_RUN blocks the push (DA-B-11)


def test_phase_branch_push_runs_fast() -> None:
    proc = _hook(f"refs/heads/phase-11a {SHA_A} refs/heads/phase-11a {SHA_B}\n")
    assert proc.returncode == DRY_RUN_RC
    assert f"plan: gate --fast on {SHA_A}" in proc.stdout
    assert "push BLOCKED" in proc.stderr


def test_push_to_main_runs_full_and_skips_deletions() -> None:
    stdin = (
        f"(delete) {ZERO} refs/heads/tmp {SHA_B}\n"
        f"refs/heads/main {SHA_A} refs/heads/main {SHA_B}\n"
        f"refs/heads/phase-11a {SHA_A} refs/heads/phase-11a {SHA_B}\n"
    )
    proc = _hook(stdin)
    assert proc.returncode == DRY_RUN_RC
    assert f"plan: gate --full on {SHA_A}\n" in proc.stdout  # one SHA, checked once
    assert "refs/heads/tmp: deletion" in proc.stdout


# A push to `refs/heads/main` is never skipped just because the SHA is "already known on a
# remote ref" (a promotion's SHA is always already on `origin/next`) -- it is skipped only
# when `scripts/cd/gate_status.sh verify <sha>` (no --wait) confirms a `secrag/gate-full`
# success status for that EXACT sha. These tests use a throwaway repo (never the real clone's
# hook or `.gate/` state) with a stub `scripts/cd/gate_status.sh`, same pattern as
# `test_prepush_remote_skip.py`'s `_make_repo`.

GATE_STATUS_VERIFIED = """#!/usr/bin/env bash
echo "gate_status: secrag/gate-full=success for $2 (posted by owner) -- deploy allowed"
exit 0
"""

GATE_STATUS_REFUSED = """#!/usr/bin/env bash
echo "gate_status: REFUSED -- no secrag/gate-full status for $2." >&2
exit 1
"""


def _make_main_repo(
    tmp_path: Path, gate_status_script: str | None, gate_sh_script: str | None = None
) -> Path:
    repo = tmp_path / "mainrepo"
    (repo / "scripts" / "cd").mkdir(parents=True)
    (repo / ".githooks").mkdir()
    (repo / "scripts" / "gate.sh").write_text(
        gate_sh_script or "#!/usr/bin/env bash\nexit 0\n", encoding="utf-8"
    )
    shutil.copy(HOOK, repo / ".githooks" / "pre-push")
    chmod_paths = [repo / "scripts" / "gate.sh", repo / ".githooks" / "pre-push"]
    if gate_status_script is not None:
        status_path = repo / "scripts" / "cd" / "gate_status.sh"
        status_path.write_text(gate_status_script, encoding="utf-8")
        chmod_paths.append(status_path)
    for path in chmod_paths:
        path.chmod(0o755)
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    return repo


def _rev_parse(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def _run_repo_hook(repo: Path, stdin: str, dry_run: bool) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "SECRAG_PREPUSH_DRY_RUN": "1" if dry_run else "0"}
    return subprocess.run(
        ["bash", str(repo / ".githooks" / "pre-push"), "origin", "git@github.com:x/y.git"],
        cwd=repo,
        input=stdin,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_main_push_without_a_verified_status_runs_full_even_if_known_on_origin_next(
    tmp_path: Path,
) -> None:
    """Done-when (a): a main-bound SHA that is already an ancestor of `origin/next` (the
    normal promotion shape) must still run the full gate when no verified `secrag/gate-full`
    status exists for it -- "already known" is never a reason to skip `main`."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_REFUSED)
    sha = _rev_parse(repo)
    subprocess.run(
        ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/next", sha], check=True
    )
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout  # the gate actually ran
    assert "already present on a known remote ref" not in proc.stdout
    assert "verified" not in proc.stdout


def test_main_push_with_a_verified_status_skips_and_names_it(tmp_path: Path) -> None:
    """Done-when (b): with a verified `secrag/gate-full` status for the exact SHA, the push
    is skipped, and the printed line names the verified status (not "already known")."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" not in proc.stdout  # the gate was never entered
    assert "verified" in proc.stdout
    assert "secrag/gate-full=success" in proc.stdout
    assert "already present on a known remote ref" not in proc.stdout


def test_main_push_dry_run_plan_matches_the_real_decision(tmp_path: Path) -> None:
    """Done-when (c): SECRAG_PREPUSH_DRY_RUN=1 prints the same skip/run decision as a real
    push, for both the verified and the unverified case."""
    verified_repo = _make_main_repo(tmp_path / "v", GATE_STATUS_VERIFIED)
    sha_v = _rev_parse(verified_repo)
    stdin_v = f"refs/heads/main {sha_v} refs/heads/main {ZERO}\n"
    plan = _run_repo_hook(verified_repo, stdin_v, dry_run=True)
    assert "verified" in plan.stdout
    assert "secrag/gate-full=success" in plan.stdout

    refused_repo = _make_main_repo(tmp_path / "r", GATE_STATUS_REFUSED)
    sha_r = _rev_parse(refused_repo)
    stdin_r = f"refs/heads/main {sha_r} refs/heads/main {ZERO}\n"
    plan2 = _run_repo_hook(refused_repo, stdin_r, dry_run=True)
    assert f"plan: gate --full on {sha_r}" in plan2.stdout
    assert "verified" not in plan2.stdout


def test_main_push_with_no_gh_or_network_never_skips(tmp_path: Path) -> None:
    """Missing gh/network (here: no scripts/cd/gate_status.sh at all) must run the gate, never
    skip it."""
    repo = _make_main_repo(tmp_path, None)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout


# A push to `refs/heads/main` also needs `scripts/gate.sh --timing-check <sha>` to succeed (the
# dedicated, load-controlled timing lane's last PASS, an ancestor of or equal to the pushed
# SHA) -- independent of the `secrag/gate-full` status check above. These stubs make the
# throwaway repo's own `scripts/gate.sh` respond to `--timing-check` without running anything
# real; any other argument (the actual `--full`/`--fast` gate run) still exits 0.

GATE_SH_TIMING_ABSENT = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "FAIL: no --timing lane result recorded (~/.cache/secrag/timing-lane.state)" >&2
  exit 1
fi
exit 0
"""

GATE_SH_TIMING_PASS = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "OK: --timing lane PASS at deadbeef, an ancestor of $2"
  exit 0
fi
exit 0
"""

GATE_SH_TIMING_STALE = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "FAIL: last --timing lane PASS (deadbeef) is not an ancestor of $2" >&2
  exit 1
fi
exit 0
"""


def test_main_push_without_a_recorded_timing_pass_is_refused(tmp_path: Path) -> None:
    """No `--timing` lane result at all -- the push is refused before the gate even runs,
    regardless of the `secrag/gate-full` status (here: verified, which on its own would let
    the push through)."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED, GATE_SH_TIMING_ABSENT)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode != 0
    assert "no --timing lane result recorded" in proc.stderr
    assert "scripts/gate.sh --timing" in proc.stderr
    assert "(worktree" not in proc.stdout  # the gate was never entered


def test_main_push_with_a_recorded_timing_pass_for_the_exact_sha_is_allowed(
    tmp_path: Path,
) -> None:
    """A recorded `--timing` lane PASS covering this SHA lets the push through and the real
    gate still runs (here: `secrag/gate-full` refused, so only the timing check lets it pass
    this far, and the `--full` gate below must still run for real)."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_REFUSED, GATE_SH_TIMING_PASS)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "timing lane PASS" in proc.stdout
    assert "(worktree" in proc.stdout  # the --full gate still ran for real


def test_main_push_with_a_stale_timing_pass_for_another_sha_is_refused(tmp_path: Path) -> None:
    """A recorded `--timing` lane PASS that is NOT an ancestor of (nor equal to) the pushed SHA
    -- e.g. an unrelated or older commit -- refuses the push just like an absent result."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED, GATE_SH_TIMING_STALE)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode != 0
    assert "not an ancestor of" in proc.stderr
    assert "(worktree" not in proc.stdout


def test_non_main_push_is_unaffected_by_the_timing_lane_requirement(tmp_path: Path) -> None:
    """A push to a branch other than `main` never calls `--timing-check` at all -- a stub that
    would refuse ANY `--timing-check` call still lets the push through and the (fast) gate
    still runs for real."""
    repo = _make_main_repo(tmp_path, None, GATE_SH_TIMING_ABSENT)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(
        repo, f"refs/heads/phase-11a {sha} refs/heads/phase-11a {ZERO}\n", dry_run=False
    )
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout
    assert "timing lane" not in proc.stdout
    assert "timing lane" not in proc.stderr


def test_main_push_dry_run_plan_matches_the_real_decision_for_timing_too(
    tmp_path: Path,
) -> None:
    """The dry-run plan must call the real timing-lane check for a push to `main`, not print a
    static line -- same parity goal as `test_main_push_dry_run_plan_matches_the_real_decision`
    above, but for the timing dimension this fix round added (an absent/refused result must say
    so in the plan; a PASS for the exact SHA must say so too)."""
    absent_repo = _make_main_repo(tmp_path / "absent", GATE_STATUS_VERIFIED, GATE_SH_TIMING_ABSENT)
    sha_absent = _rev_parse(absent_repo)
    plan_absent = _run_repo_hook(
        absent_repo, f"refs/heads/main {sha_absent} refs/heads/main {ZERO}\n", dry_run=True
    )
    assert "would refuse this push" in plan_absent.stdout
    assert "timing lane PASS" not in plan_absent.stdout

    pass_repo = _make_main_repo(tmp_path / "pass", GATE_STATUS_REFUSED, GATE_SH_TIMING_PASS)
    sha_pass = _rev_parse(pass_repo)
    plan_pass = _run_repo_hook(
        pass_repo, f"refs/heads/main {sha_pass} refs/heads/main {ZERO}\n", dry_run=True
    )
    assert "timing lane PASS" in plan_pass.stdout
    assert "would refuse this push" not in plan_pass.stdout


# A push to `refs/heads/main` also runs `scripts/gate.sh --timing-trend` live (the SHORT,
# per-push trend check) -- independent of the age-based `--timing-check` above (no expiry was
# ever added there; this is the separate, always-live check instead). These stubs make the
# throwaway repo's own `scripts/gate.sh` respond to `--timing-trend` without running
# anything real; `--timing-check` keeps answering PASS so each test isolates the trend
# dimension on its own.

GATE_SH_TREND_PASS = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "OK: --timing lane PASS at deadbeef, an ancestor of $2"
  exit 0
fi
if [ "$1" = "--timing-trend" ]; then
  echo "GATE: PASS"
  exit 0
fi
exit 0
"""

GATE_SH_TREND_BLOCK = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "OK: --timing lane PASS at deadbeef, an ancestor of $2"
  exit 0
fi
if [ "$1" = "--timing-trend" ]; then
  echo "BLOCK: step 'latency' took 42s, more than 1.2x the 30.00s mean of the last 5 good runs" >&2
  exit 1
fi
exit 0
"""

GATE_SH_TREND_INCONCLUSIVE = """#!/usr/bin/env bash
if [ "$1" = "--timing-check" ]; then
  echo "OK: --timing lane PASS at deadbeef, an ancestor of $2"
  exit 0
fi
if [ "$1" = "--timing-trend" ]; then
  echo "INCONCLUSIVE: 1-min load average stayed above the threshold for 3 attempts" >&2
  exit 4
fi
exit 0
"""


def test_main_push_blocked_by_a_timing_trend_regression_names_the_step_and_baseline(
    tmp_path: Path,
) -> None:
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED, GATE_SH_TREND_BLOCK)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode != 0
    assert "timing-trend check refused the push" in proc.stderr
    assert "step 'latency' took 42s" in proc.stderr
    assert "30.00s mean of the last 5 good runs" in proc.stderr
    assert "scripts/gate.sh --timing-trend" in proc.stderr
    assert "(worktree" not in proc.stdout  # the gate was never entered


def test_main_push_with_an_inconclusive_timing_trend_is_refused_never_treated_as_pass(
    tmp_path: Path,
) -> None:
    """INCONCLUSIVE (load never settled) refuses the push the same way a real regression
    does -- fail-closed, never a silent PASS."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED, GATE_SH_TREND_INCONCLUSIVE)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode != 0
    assert "INCONCLUSIVE" in proc.stderr
    assert "(worktree" not in proc.stdout


def test_main_push_with_a_passing_timing_trend_check_still_runs_the_real_gate(
    tmp_path: Path,
) -> None:
    repo = _make_main_repo(tmp_path, GATE_STATUS_REFUSED, GATE_SH_TREND_PASS)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=False)
    assert proc.returncode == 0, proc.stderr
    assert "timing-trend check PASS" in proc.stdout
    assert "(worktree" in proc.stdout  # the --full gate still ran for real


def test_non_main_push_is_unaffected_by_the_timing_trend_requirement(tmp_path: Path) -> None:
    """A push to a branch other than `main` never calls `--timing-trend` at all -- a stub
    that would BLOCK any `--timing-trend` call still lets the push through."""
    repo = _make_main_repo(tmp_path, None, GATE_SH_TREND_BLOCK)
    sha = _rev_parse(repo)
    proc = _run_repo_hook(
        repo, f"refs/heads/phase-11a {sha} refs/heads/phase-11a {ZERO}\n", dry_run=False
    )
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout
    assert "timing-trend" not in proc.stdout
    assert "timing-trend" not in proc.stderr


def test_main_push_dry_run_plan_never_actually_runs_timing_trend(tmp_path: Path) -> None:
    """A dry run only reports that a live `--timing-trend` check will be required -- it never
    actually invokes it (that would be a real ~5 min run writing to the shared history)."""
    repo = _make_main_repo(tmp_path, GATE_STATUS_VERIFIED, GATE_SH_TREND_BLOCK)
    sha = _rev_parse(repo)
    plan = _run_repo_hook(repo, f"refs/heads/main {sha} refs/heads/main {ZERO}\n", dry_run=True)
    assert "will be required (not run in a dry run)" in plan.stdout
    assert "BLOCK" not in plan.stdout
    assert "timing-trend check refused" not in plan.stdout
