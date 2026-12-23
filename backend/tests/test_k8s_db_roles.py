"""Static least-privilege guard for ``deploy/k8s/base``'s Deployments/Jobs/CronJobs (review
H1+M3+M8): no long-running workload (or any other one-shot Job besides the two that genuinely
need owner privileges) may read the DB owner's ``secrag-db-credentials`` secret, and the backend
container must never receive the whole ``app-secrets`` Secret via a blanket ``envFrom``. Pure
YAML parsing, no cluster needed -- wired into the ``pytest`` gate step (no ``db`` marker, runs
under ``--fast`` and CI).

Fails on the pre-fix manifests (confirmed by checking out this block's base commit and
re-running): the backend Deployment's ``DATABASE_URL`` read ``secrag-db-credentials.database-
url`` (the DB owner, never a least-privilege role) and also carried a blanket ``envFrom:
secretRef: app-secrets`` (every key in that Secret, regardless of whether the backend's own code
reads it by that name); the audit-retention CronJob's ``DATABASE_URL`` read the same owner
secret; and ``roles-job.yaml`` had no ``SECRAG_APP_PASSWORD`` entry, so ``secrag_app`` could
never get ``LOGIN`` no matter what was sealed into ``app-secrets``."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
K8S_BASE = REPO_ROOT / "deploy" / "k8s" / "base"

OWNER_SECRET = "secrag-db-credentials"
# Only these two Jobs genuinely need the DB owner: ALTER ROLE / ALTER DEFAULT PRIVILEGES
# (roles-job.yaml) and CREATE SCHEMA/TABLE via alembic (migrate-job.yaml, which must run as the
# same owner that will later own the objects). Every other workload must use a least-privilege
# role instead.
OWNER_ALLOWED = {"roles-job.yaml", "migrate-job.yaml"}


def _load_all(path: Path) -> list[dict]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc]


def _all_base_yaml_files() -> list[Path]:
    return sorted(K8S_BASE.glob("**/*.yaml")) + sorted(K8S_BASE.glob("**/*.yml"))


def _containers(doc: dict) -> list[dict]:
    kind = doc.get("kind")
    if kind in ("Deployment", "Job"):
        return doc["spec"]["template"]["spec"]["containers"]
    if kind == "CronJob":
        return doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"]
    return []


def _env_refs_secret(container: dict, secret_name: str) -> bool:
    for env in container.get("env", []):
        ref = env.get("valueFrom", {}).get("secretKeyRef", {})
        if ref.get("name") == secret_name:
            return True
    return False


def _backend_deployment() -> dict:
    docs = [
        d
        for d in _load_all(K8S_BASE / "backend" / "deployment.yaml")
        if d.get("kind") == "Deployment"
    ]
    assert len(docs) == 1
    return docs[0]


def _first_container(doc: dict) -> dict:
    containers = _containers(doc)
    assert len(containers) == 1
    return containers[0]


def test_only_roles_and_migrate_jobs_reference_the_db_owner_secret() -> None:
    """The H1 guard: no long-running workload or other one-shot Job may read
    ``secrag-db-credentials`` -- only the two Jobs that genuinely need owner privileges."""
    offenders = []
    for path in _all_base_yaml_files():
        for doc in _load_all(path):
            for container in _containers(doc):
                if _env_refs_secret(container, OWNER_SECRET) and path.name not in OWNER_ALLOWED:
                    offenders.append(f"{path.relative_to(REPO_ROOT)}:{container.get('name')}")
    assert not offenders, (
        f"these containers reference the DB owner secret {OWNER_SECRET!r} but are not in "
        f"{sorted(OWNER_ALLOWED)}: {offenders}"
    )


def test_backend_database_url_uses_the_least_privilege_app_role() -> None:
    container = _first_container(_backend_deployment())
    for env in container["env"]:
        if env["name"] == "DATABASE_URL":
            ref = env["valueFrom"]["secretKeyRef"]
            assert ref["name"] == "app-secrets"
            assert ref["key"] == "SECRAG_APP_DATABASE_URL"
            return
    raise AssertionError("backend container has no DATABASE_URL env entry")


def test_backend_never_gets_a_blanket_envfrom_of_app_secrets() -> None:
    container = _first_container(_backend_deployment())
    for entry in container.get("envFrom", []):
        assert "secretRef" not in entry, (
            f"backend container envFrom entry {entry!r} is a blanket secretRef -- it must "
            "receive app-secrets keys only through named env: entries"
        )


def test_backend_never_receives_the_dead_jwt_secret_key() -> None:
    """``JWT_SECRET`` was removed from the backend entirely (T15.2.5, ``rag_app.config``) --
    it must never be one of the backend's named env entries (that would reproduce the M3
    problem -- an unused secret value reaching a container for no functional reason -- for a
    different key)."""
    container = _first_container(_backend_deployment())
    names = {env["name"] for env in container.get("env", [])}
    assert "JWT_SECRET" not in names


def test_roles_job_can_grant_login_to_secrag_app() -> None:
    doc = next(d for d in _load_all(K8S_BASE / "jobs" / "roles-job.yaml") if d.get("kind") == "Job")
    container = _first_container(doc)
    names = {env["name"] for env in container["env"]}
    assert "SECRAG_APP_PASSWORD" in names


def test_audit_retention_database_url_uses_the_least_privilege_retention_role() -> None:
    doc = next(
        d
        for d in _load_all(K8S_BASE / "jobs" / "audit-retention-cronjob.yaml")
        if d.get("kind") == "CronJob"
    )
    container = _first_container(doc)
    for env in container["env"]:
        if env["name"] == "DATABASE_URL":
            ref = env["valueFrom"]["secretKeyRef"]
            assert ref["name"] == "app-secrets"
            assert ref["key"] == "SECRAG_RETENTION_DATABASE_URL"
            return
    raise AssertionError("audit-retention container has no DATABASE_URL env entry")
