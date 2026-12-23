"""Static ordering test for ``scripts/k8s/deploy-local.sh``'s ``stage_roles_job`` (no network
superuser): the local-socket repair must run, and a leftover ``roles`` Job must be deleted,
strictly before the ``roles`` Job manifest is (re-)applied -- see
``docs/adr/adr_phase16_kubernetes.md`` for why: the cluster owner can never repair a secrag_*
role it did not itself create, and a leftover Job from a concurrent block/train on the shared
k3d cluster makes ``kubectl apply`` reject the new one ("field is immutable").

This test fails on the pre-fix code: before this round, ``stage_roles_job`` neither called
``scripts/k8s/roles-admin-repair.sh`` nor deleted a stale ``roles`` Job at all.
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


def test_stage_roles_job_never_touches_a_cluster_in_dry_run_mode() -> None:
    """The repair/delete calls must stay inside `[ "$DRY_RUN" -eq 0 ]` guards, same convention
    every other stage already uses -- --dry-run must still need no cluster at all."""
    body = _stage_roles_job_body()
    for needle in ("roles-admin-repair.sh", "delete job roles"):
        idx = body.index(needle)
        guard = body.rindex('[ "$DRY_RUN" -eq 0 ]', 0, idx)
        assert guard != -1 and guard < idx, f"{needle!r} is not guarded by a DRY_RUN check"
