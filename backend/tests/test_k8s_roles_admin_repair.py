"""Static ordering test for ``scripts/k8s/deploy-local.sh``'s ``stage_roles_job`` (no network
superuser): the local-socket repair must run, and a leftover ``roles`` Job must be deleted,
strictly before the ``roles`` Job manifest is (re-)applied -- see
``docs/adr/adr_phase16_kubernetes.md`` for why: the cluster owner can never repair a secrag_*
role it did not itself create, and a leftover Job from a concurrent block/train on the shared
k3d cluster makes ``kubectl apply`` reject the new one ("field is immutable").

This test fails on the pre-fix code: before this round, ``stage_roles_job`` neither called
``scripts/k8s/roles-admin-repair.sh`` nor deleted a stale ``roles`` Job at all.

Also covers a follow-up finding: the stale-Job delete itself must fail closed (not just the
repair step) -- a failed delete previously fell through silently to ``do_apply ROLES_JOB``,
which then failed later with kubectl's generic "field is immutable" instead of a clear
``FAIL-CLOSED`` message naming the real cause.

Also covers a review finding on ``roles-admin-repair.sh`` itself: an empty ``currentPrimary``
must fail closed (the cluster is already confirmed Ready + reconciled by the time this script
runs, so an empty value is an anomaly, not a normal "nothing to do yet" case -- the caller
already `fail_closed`s on a nonzero exit), and a real `kubectl exec`/`psql` failure while
checking a role's existence must never be swallowed the same way as "the role does not exist"
(no blanket ``|| true`` around that check).
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_LOCAL = REPO_ROOT / "scripts" / "k8s" / "deploy-local.sh"
REPAIR_SCRIPT = REPO_ROOT / "scripts" / "k8s" / "roles-admin-repair.sh"


def _stage_roles_job_body() -> str:
    src = DEPLOY_LOCAL.read_text(encoding="utf-8")
    match = re.search(r"\nstage_roles_job\(\)\s*\{(.*?)\n\}\n", src, re.DOTALL)
    assert match, "stage_roles_job() not found in deploy-local.sh"
    return match.group(1)


def test_repair_script_exists_and_is_executable() -> None:
    assert REPAIR_SCRIPT.exists(), f"{REPAIR_SCRIPT} does not exist"
    assert REPAIR_SCRIPT.stat().st_mode & 0o111, f"{REPAIR_SCRIPT} is not executable"


def test_stage_roles_job_repairs_admin_before_deleting_the_stale_job_before_applying() -> None:
    body = _stage_roles_job_body()
    assert "roles-admin-repair.sh" in body, body
    assert "delete job roles" in body, body
    assert "do_apply ROLES_JOB" in body, body

    repair_pos = body.index("roles-admin-repair.sh")
    delete_pos = body.index("delete job roles")
    apply_pos = body.index("do_apply ROLES_JOB")
    assert repair_pos < delete_pos < apply_pos, (
        f"expected repair ({repair_pos}) < delete stale job ({delete_pos})"
        f" < apply ROLES_JOB ({apply_pos})"
    )


def test_stale_job_delete_fails_closed_on_a_real_kubectl_error() -> None:
    """A previous `roles` Job left by a concurrent block/train on the shared cluster is deleted
    before re-applying -- but if that delete itself fails (e.g. a stuck finalizer, an API
    timeout), the stage must stop via `fail_closed` with a clear message, not fall through to
    `do_apply ROLES_JOB` and fail later with kubectl's generic "field is immutable" error (which
    does point at the right symptom but not the right cause)."""
    body = _stage_roles_job_body()
    delete_pos = body.index("delete job roles")
    tail = body[delete_pos : delete_pos + 200]
    assert "fail_closed" in tail, f"stale-job delete does not fail closed:\n{tail}"


def test_stage_roles_job_never_touches_a_cluster_in_dry_run_mode() -> None:
    """The repair/delete calls must stay inside `[ "$DRY_RUN" -eq 0 ]` guards, same convention
    every other stage already uses -- --dry-run must still need no cluster at all."""
    body = _stage_roles_job_body()
    for needle in ("roles-admin-repair.sh", "delete job roles"):
        idx = body.index(needle)
        guard = body.rindex('[ "$DRY_RUN" -eq 0 ]', 0, idx)
        assert guard != -1 and guard < idx, f"{needle!r} is not guarded by a DRY_RUN check"


def test_empty_primary_fails_closed_instead_of_silently_skipping() -> None:
    """Review finding: a cluster that is already confirmed Ready + reconciled by the time this
    script runs should always report a currentPrimary -- an empty value is an anomaly and must
    exit 1 (the caller's `|| fail_closed` already handles that), never exit 0."""
    src = REPAIR_SCRIPT.read_text(encoding="utf-8")
    assert "exit 0" not in src, "roles-admin-repair.sh must never silently succeed"

    marker = 'if [ -z "$primary" ]'
    assert marker in src, src
    idx = src.index(marker)
    block = src[idx : idx + 200]
    assert "exit 1" in block, f"empty-primary branch does not fail closed:\n{block}"


def test_per_role_existence_check_never_swallows_a_real_command_failure() -> None:
    """Review finding: a real `kubectl exec`/`psql` failure while checking a role's existence
    must be reported (exit 1), never treated the same as the query running fine and finding no
    matching role."""
    src = REPAIR_SCRIPT.read_text(encoding="utf-8")
    assert "|| true" not in src, (
        "a blanket `|| true` would treat a real kubectl exec/psql failure the same as"
        " 'the role does not exist'"
    )

    marker = 'if ! exists="$('
    assert marker in src, src
    idx = src.index(marker)
    block = src[idx : idx + 400]
    assert "exit 1" in block, f"existence-check failure does not fail closed:\n{block}"
