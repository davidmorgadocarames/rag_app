"""Apply-ordering test for ``scripts/k8s/deploy-local.sh`` (DA-16-B-1 fix, T16.1.1/T16.1.6 Done-
when: "migration Job before the backend rollout"). Runs the script's own ``--dry-run --trace``
mode -- no cluster, no kustomize binary needed (CI has neither) -- and asserts the recorded
sequence proves the backend/frontend Deployments are never applied until after the migrate Job
is checked complete, which is itself gated behind the roles Job and the CNPG Cluster being
healthy.

This test fails on the pre-fix code: before this block, ``scripts/k8s/deploy-local.sh`` did not
exist at all (DA-16-B.md's blocker -- the manifests' own comments promised it, but
``smoke-16-1-cluster.sh`` did a single flat ``kustomize build | kubectl apply`` with no
ordering). Wired into the ``pytest`` gate step (no ``db`` marker, no cluster dependency).

``CHECK_CNPG_ROLES_RECONCILED`` (DEBT-078, T16.7.12) added between the Cluster being Ready and
the roles Job being applied: CNPG's `Ready` condition and its `managed.roles` reconciliation run
on separate loops, so the roles Job could previously run before `rag` actually had CREATEROLE --
and PG16 has no SQL-level way to repair a role created without the self-granted ADMIN OPTION
(verified live against a real k3d cluster: a CREATEROLE holder cannot GRANT/ALTER/DROP a role it
did not itself create, even with CREATEROLE). This test fails on the pre-fix code because that
keyword is simply absent from the trace.

``ENSURE_BACKUP_BUCKET`` (k8s-tooling-fix, 2026-12-17: 16a-s3-auth residual (b)) added between
APPLY_FOUNDATION and APPLY_CNPG: the real `secrag-backups` bucket lives on SeaweedFS `emptyDir`
storage and does not survive a pod restart, so every real bring-up -- not only a `gate.sh --k8s`
run -- must idempotently re-create it (admin identity) before CNPG's Cluster starts archiving
WAL into it. Moved here from `scripts/gate.sh`'s `k8s_ensure_backup_bucket()` (16a-s3-auth fix
round 2). These tests fail on the pre-fix code because that keyword is simply absent from the
trace.

``REPAIR_ROLES_ADMIN`` / ``DELETE_STALE_ROLES_JOB`` added right before ``APPLY_ROLES_JOB``
(no network superuser, by user decision): the cluster owner can never repair a secrag_* role
it did not itself create (see ``deploy/k8s/base/cnpg/cluster.yaml``'s own comment), so a
local-socket repair (``scripts/k8s/roles-admin-repair.sh``) re-asserts the owner's ADMIN on
every already-existing secrag_* role before every roles Job run, and a leftover
finished/failed ``roles`` Job left by a concurrent block on the shared cluster is deleted
first (``kubectl apply`` otherwise rejects it with "field is immutable"). These two keywords
are simply absent from the trace on the pre-fix code."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "k8s" / "deploy-local.sh"

EXPECTED_ORDER = [
    "APPLY_NAMESPACE",
    "CHECK_CONTROLLERS_READY",
    "APPLY_FOUNDATION",
    "ENSURE_BACKUP_BUCKET",
    "APPLY_CNPG",
    "CHECK_CNPG_HEALTHY",
    "CHECK_CNPG_ROLES_RECONCILED",
    "REPAIR_ROLES_ADMIN",
    "DELETE_STALE_ROLES_JOB",
    "APPLY_ROLES_JOB",
    "CHECK_ROLES_JOB_COMPLETE",
    "APPLY_MIGRATE_JOB",
    "CHECK_MIGRATE_JOB_COMPLETE",
    "APPLY_APPS",
    "CHECK_ROLLOUT_BACKEND",
    "CHECK_ROLLOUT_FRONTEND",
]


def _run_trace() -> list[str]:
    assert SCRIPT.exists(), f"{SCRIPT} does not exist -- the DA-16-B-1 fix is missing"
    with tempfile.TemporaryDirectory() as tmp:
        trace_file = Path(tmp) / "trace.txt"
        result = subprocess.run(
            ["bash", str(SCRIPT), "--dry-run", "--trace", str(trace_file)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        msg = (
            f"--dry-run exited {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
        assert result.returncode == 0, msg
        return trace_file.read_text(encoding="utf-8").splitlines()


def test_dry_run_trace_matches_the_exact_expected_order() -> None:
    assert _run_trace() == EXPECTED_ORDER


def test_migrate_job_is_checked_complete_before_apps_are_applied() -> None:
    """The Done-when this whole fix exists for: a backend/frontend rollout cannot start before
    the migrate Job is confirmed complete."""
    trace = _run_trace()
    assert trace.index("CHECK_MIGRATE_JOB_COMPLETE") < trace.index("APPLY_APPS")


def test_roles_job_is_checked_complete_before_migrate_job_is_applied() -> None:
    trace = _run_trace()
    assert trace.index("CHECK_ROLES_JOB_COMPLETE") < trace.index("APPLY_MIGRATE_JOB")


def test_cnpg_cluster_is_checked_healthy_before_roles_job_is_applied() -> None:
    trace = _run_trace()
    assert trace.index("CHECK_CNPG_HEALTHY") < trace.index("APPLY_ROLES_JOB")


def test_cnpg_roles_are_checked_reconciled_before_roles_job_is_applied() -> None:
    """DEBT-078: `rag` must be a reconciled managed role (CREATEROLE granted) before the roles
    Job runs, or PG16 leaves no way to repair the missing ADMIN OPTION afterwards."""
    trace = _run_trace()
    assert trace.index("CHECK_CNPG_HEALTHY") < trace.index("CHECK_CNPG_ROLES_RECONCILED")
    assert trace.index("CHECK_CNPG_ROLES_RECONCILED") < trace.index("APPLY_ROLES_JOB")


def test_roles_admin_is_repaired_and_the_stale_job_deleted_before_roles_job_is_applied() -> None:
    """No network superuser: the repair (local-socket `kubectl exec` into the CNPG primary) and
    the stale-Job cleanup must both run on every deploy, strictly before the roles Job is
    (re-)applied -- otherwise a leftover Job from a concurrent block/train on the shared
    cluster can reject the apply ("field is immutable"), or a role that lost ADMIN stays
    unrepaired."""
    trace = _run_trace()
    assert trace.index("CHECK_CNPG_ROLES_RECONCILED") < trace.index("REPAIR_ROLES_ADMIN")
    assert trace.index("REPAIR_ROLES_ADMIN") < trace.index("DELETE_STALE_ROLES_JOB")
    assert trace.index("DELETE_STALE_ROLES_JOB") < trace.index("APPLY_ROLES_JOB")


def test_backup_bucket_is_ensured_after_foundation_is_applied() -> None:
    """k8s-tooling-fix: the `seaweedfs-admin-credentials` SealedSecret and the `seaweedfs`
    Service/Deployment are applied as part of APPLY_FOUNDATION -- the bucket-ensure step needs
    them to already exist, so it must run strictly after."""
    trace = _run_trace()
    assert trace.index("APPLY_FOUNDATION") < trace.index("ENSURE_BACKUP_BUCKET")


def test_backup_bucket_is_ensured_before_cnpg_is_applied() -> None:
    """The Done-when this fix exists for: CNPG's Cluster must never be applied (and start
    archiving WAL) before the real backup bucket has been idempotently re-created."""
    trace = _run_trace()
    assert trace.index("ENSURE_BACKUP_BUCKET") < trace.index("APPLY_CNPG")


def test_dry_run_never_touches_a_cluster_or_needs_kustomize() -> None:
    """Regression guard for the real bug this test suite caught while writing it: `trace()`
    returning the status of a bare `[ -n "$TRACE_FILE" ] && …` aborted the whole script under
    `set -e` whenever TRACE_FILE was unset -- --dry-run always sets it, so this specific bug
    could only have been caught by a real (non-dry-run) run; asserted here as a second line of
    defence by running --dry-run WITHOUT --trace at all (stdout-only) and checking it still
    exits 0."""
    result = subprocess.run(
        ["bash", str(SCRIPT), "--dry-run"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
