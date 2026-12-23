"""The k8s ``roles`` Job connects as CNPG's superuser, never as the ``rag`` owner --
root-cause fix for a class of failure confirmed live against a real cluster.

``rag``'s own ``CREATEROLE`` (``deploy/k8s/base/cnpg/cluster.yaml``'s ``managed.roles``) only
lets it CREATE a ``secrag_*`` role; PG16 self-grants ADMIN OPTION only to the role that itself
runs ``CREATE ROLE``, so ``rag`` can never repair a ``secrag_*`` role that already exists for
any other reason -- confirmed with no SQL-level fix by
``test_apply_roles_owner_without_admin.py`` (a real PG16). A real incident
(``job/roles`` logged ``roles.sql applied`` then ``permission denied to alter role``) is exactly
that: once broken, ``db/roles.sql``'s ``CREATE ROLE IF NOT EXISTS`` can never retry the grant,
so the gap survives every future redeploy. The fix is the Job's connection identity: CNPG's own
``postgres`` superuser (``enableSuperuserAccess: true`` -> the ``secrag-pg-superuser`` Secret)
never needs CREATEROLE/ADMIN for CREATE or ALTER ROLE, closing the whole class of failure, not
only the first-creation ordering race an earlier fix (``deploy-local.sh``'s
``check_cnpg_roles_reconciled``) already closes.

These tests fail on the pre-fix manifests: before this block, ``cluster.yaml`` had no
``enableSuperuserAccess`` key and ``roles-job.yaml``'s ``DATABASE_URL`` sourced the ``rag``
owner's ``secrag-db-credentials`` secret."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CLUSTER_YAML = REPO_ROOT / "deploy" / "k8s" / "base" / "cnpg" / "cluster.yaml"
ROLES_JOB_YAML = REPO_ROOT / "deploy" / "k8s" / "base" / "jobs" / "roles-job.yaml"


def test_cnpg_cluster_enables_superuser_access() -> None:
    doc = yaml.safe_load(CLUSTER_YAML.read_text(encoding="utf-8"))
    assert doc["spec"]["enableSuperuserAccess"] is True


def _roles_job_env() -> list[dict[str, object]]:
    doc = yaml.safe_load(ROLES_JOB_YAML.read_text(encoding="utf-8"))
    containers = doc["spec"]["template"]["spec"]["containers"]
    assert len(containers) == 1
    env = containers[0].get("env", [])
    assert isinstance(env, list)
    return env


def _env_value(env: list[dict[str, object]], name: str) -> dict[str, object]:
    for item in env:
        if item.get("name") == name:
            return item
    raise AssertionError(f"no env entry named {name!r} in the roles Job")


def test_roles_job_database_url_is_the_superuser_not_the_rag_owner() -> None:
    env = _roles_job_env()
    database_url = _env_value(env, "DATABASE_URL")
    # A literal value (no password segment), never the rag-owner secretKeyRef this Job
    # originally used -- the owner connection is exactly what cannot self-repair an
    # already-existing secrag_* role (see this module's docstring).
    assert "valueFrom" not in database_url, database_url
    url = str(database_url["value"])
    assert url.startswith("postgresql://postgres@"), url
    assert ":" not in url.split("@", 1)[0].removeprefix("postgresql://"), (
        "DATABASE_URL must carry no embedded password -- PGPASSWORD comes from the"
        " superuser Secret instead"
    )


def test_roles_job_pgpassword_comes_from_the_cnpg_superuser_secret() -> None:
    env = _roles_job_env()
    pgpassword = _env_value(env, "PGPASSWORD")
    secret_ref = pgpassword["valueFrom"]["secretKeyRef"]
    assert secret_ref["name"] == "secrag-pg-superuser"
    assert secret_ref["key"] == "password"
