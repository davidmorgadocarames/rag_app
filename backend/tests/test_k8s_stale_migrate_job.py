"""Static ordering test for ``scripts/k8s/deploy-local.sh``'s ``stage_migrate_job()``: a
leftover ``migrate`` Job must be deleted before the manifest is (re-)applied -- the same
pattern ``stage_roles_job()`` already uses for its own ``STALE_ROLES_JOB`` delete (see
``test_k8s_roles_admin_repair.py``).

This test fails on the pre-fix code: before this block, ``stage_migrate_job()`` had no deletion
at all, just ``do_apply``/``do_check``. Because Job specs are immutable and a Job whose pod can
never start never reaches a terminal condition, a stale ``migrate`` Job left by a concurrent
block/train on the shared k3d cluster made every later ``deploy-local.sh`` run just wait out
``MIGRATE_TIMEOUT`` against the SAME stuck object (confirmed live: 95 minutes, two unrelated
gate runs fail-closed, before a human deleted it by hand)."""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_LOCAL = REPO_ROOT / "scripts" / "k8s" / "deploy-local.sh"


def _stage_migrate_job_body() -> str:
    src = DEPLOY_LOCAL.read_text(encoding="utf-8")
    match = re.search(r"\nstage_migrate_job\(\)\s*\{(.*?)\n\}\n", src, re.DOTALL)
    assert match, "stage_migrate_job() not found in deploy-local.sh"
    return match.group(1)


def test_stage_migrate_job_deletes_the_stale_job_before_applying() -> None:
    body = _stage_migrate_job_body()
    assert "delete job migrate" in body, body
    assert "do_apply MIGRATE_JOB" in body, body

    delete_pos = body.index("delete job migrate")
    apply_pos = body.index("do_apply MIGRATE_JOB")
    assert (
        delete_pos < apply_pos
    ), f"expected delete stale job ({delete_pos}) < apply MIGRATE_JOB ({apply_pos})"


def test_stale_job_delete_ignores_a_missing_job_first_run() -> None:
    """Edge case: the Job does not exist yet (first run ever against a fresh cluster) --
    `--ignore-not-found` must be set so this is a no-op, not a failure."""
    body = _stage_migrate_job_body()
    delete_pos = body.index("delete job migrate")
    line = body[delete_pos : delete_pos + 120]
    assert "--ignore-not-found" in line, f"stale-job delete does not ignore a missing Job:\n{line}"


def test_stale_job_delete_fails_closed_on_a_real_kubectl_error() -> None:
    """A failed delete (e.g. a stuck finalizer, an API timeout) must stop the stage via
    `fail_closed` with a clear message, not fall through to `do_apply MIGRATE_JOB` and fail
    later with kubectl's generic "field is immutable" error."""
    body = _stage_migrate_job_body()
    delete_pos = body.index("delete job migrate")
    tail = body[delete_pos : delete_pos + 200]
    assert "fail_closed" in tail, f"stale-job delete does not fail closed:\n{tail}"


def test_stale_job_delete_is_guarded_by_dry_run() -> None:
    """The delete call must stay inside `[ "$DRY_RUN" -eq 0 ]`, same convention every other
    stage already uses -- --dry-run must still need no cluster at all."""
    body = _stage_migrate_job_body()
    idx = body.index("delete job migrate")
    guard = body.rindex('[ "$DRY_RUN" -eq 0 ]', 0, idx)
    assert guard != -1 and guard < idx, "'delete job migrate' is not guarded by a DRY_RUN check"


def test_dry_run_still_needs_no_cluster_with_the_fix_in_place() -> None:
    """Regression guard, run end-to-end (not just a static body check): --dry-run must still
    exit 0 with no kubectl calls attempted at all, now that stage_migrate_job() has a delete
    step guarded by the same DRY_RUN check as the rest of the stage."""
    with tempfile.TemporaryDirectory() as tmp:
        trace_file = Path(tmp) / "trace.txt"
        result = subprocess.run(
            ["bash", str(DEPLOY_LOCAL), "--dry-run", "--trace", str(trace_file)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, (
            f"--dry-run exited {result.returncode}\nstdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}"
        )
        assert "APPLY_MIGRATE_JOB" in trace_file.read_text(encoding="utf-8")
