"""docker-compose.yml hygiene (T11.0.11/T11.0.12/T11.0.13): loopback-only ports, native Ollama
by default (containerised one only in the `ci` profile), roles before the backend starts;
fixed external dev volume (T11.2.1), migrate one-shot + slim jobs image (T11.2.5, T11.2.12).
Also deploy/backup/compose.backup.yml hygiene (DEC-147 A3, backup-net-docker): the backup
object store sits on its own dedicated, non-internal compose network. DEC-150
(backup-jobs-in-net): `backup-store` has NO host port at all any more -- push.sh/drill.sh/
init_bucket.sh reach it only via a one-shot `objlock-job` container on `backup-net`."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"
BACKUP_COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "backup" / "compose.backup.yml"


@pytest.fixture(scope="module")
def services() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]


def test_every_published_port_is_loopback_only(services: dict) -> None:
    published = {name: s.get("ports", []) for name, s in services.items()}
    # T13.20.8/Par-C-app: every dev-stack host port is now overridable (DEV_*_PORT, default
    # unchanged) so a linked worktree can pick its own block (scripts/dev/worktree_env.sh) --
    # the literal string still carries the SAME default value as before.
    assert published["db"] == ["127.0.0.1:${DEV_DB_PORT:-5432}:5432"]
    assert published["backend"] == ["127.0.0.1:${DEV_BACKEND_PORT:-8000}:8000"]
    assert published["frontend"] == ["127.0.0.1:${DEV_FRONTEND_PORT:-3000}:3000"]
    assert published["ollama"] == ["127.0.0.1:11434:11434"]  # ci profile only, shared native
    for ports in published.values():
        assert all(str(p).startswith("127.0.0.1:") for p in ports)


def test_metrics_port_is_never_published_to_the_host(services: dict) -> None:
    """T11.3.2/TF4: the backend's metrics port is compose-network-internal only (reachable
    by `prometheus`), never published to 127.0.0.1 like the API port is."""
    backend = services["backend"]
    assert backend["ports"] == ["127.0.0.1:${DEV_BACKEND_PORT:-8000}:8000"]  # the API port only
    assert backend["expose"] == ["${METRICS_PORT:-9100}"]
    assert backend["environment"]["METRICS_PORT"] == "${METRICS_PORT:-9100}"


def test_prometheus_scrapes_the_metrics_port_with_7_day_retention_on_loopback(
    services: dict,
) -> None:
    """T11.3.3: image pinned by digest (X1), 7-day retention, UI on 127.0.0.1 only."""
    prom = services["prometheus"]
    assert prom["image"].split("@", 1)[0] == "prom/prometheus"
    assert prom["image"].split("@", 1)[1].startswith("sha256:")
    assert "--storage.tsdb.retention.time=7d" in prom["command"]
    assert prom["ports"] == ["127.0.0.1:${DEV_PROMETHEUS_PORT:-9090}:9090"]
    config = yaml.safe_load(
        (COMPOSE.parent / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8")
    )
    targets = [t for job in config["scrape_configs"] for t in job["static_configs"][0]["targets"]]
    # DEC-145 = A (2026-12-16, block gaps-ops): node-exporter:9100 joined the backend's own
    # metrics port -- the Docker-mode backup/drill signal (see test_prometheus_alerting.py).
    assert targets == ["backend:9100", "node-exporter:9100"]


def test_containerised_ollama_is_only_in_the_ci_profile(services: dict) -> None:
    assert services["ollama"]["profiles"] == ["ci"]
    dep = services["backend"]["depends_on"]["ollama"]
    assert dep == {"condition": "service_started", "required": False}


def test_backend_uses_the_native_ollama_by_default(services: dict) -> None:
    env = services["backend"]["environment"]
    assert env["OLLAMA_HOST"] == "${CONTAINER_OLLAMA_HOST:-http://host.docker.internal:11434}"
    assert "host.docker.internal:host-gateway" in services["backend"]["extra_hosts"]
    assert env["ENV"] == "${ENV:-prod}"  # fail-closed default; the root .env sets dev


def test_roles_run_before_the_backend(services: dict) -> None:
    roles = services["db-roles"]
    assert roles["entrypoint"] == ["bash", "/secrag/scripts/db/apply_roles.sh"]
    assert roles["depends_on"] == {"db": {"condition": "service_healthy"}}
    assert services["backend"]["depends_on"]["db-roles"] == {
        "condition": "service_completed_successfully"
    }


def test_the_dev_volume_is_the_fixed_external_one() -> None:
    """T11.2.1: never a project-derived name again; compose never creates/removes it. The
    DEV_PGDATA_VOLUME override (T13.20.8) still defaults to EXACTLY the old fixed name, so
    the main checkout (which never sets it) is unaffected."""
    volumes = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["volumes"]
    assert volumes["pgdata"] == {
        "name": "${DEV_PGDATA_VOLUME:-rag_ia_pgdata}",
        "external": True,
    }


def test_migrate_one_shot_runs_after_the_roles_and_before_the_backend(services: dict) -> None:
    """T11.2.5: compose migrates once per `up`, from the jobs image, never the backend."""
    migrate = services["migrate"]
    assert migrate["build"] == {
        "context": "./backend",
        "dockerfile": "Dockerfile.jobs",
        "additional_contexts": {"dbscripts": "./scripts/db"},  # backup.sh (T11.2.10)
    }
    assert migrate["command"] == ["alembic", "upgrade", "head"]
    assert migrate["depends_on"] == {
        "db": {"condition": "service_healthy"},
        "db-roles": {"condition": "service_completed_successfully"},
    }
    assert migrate["restart"] == "no"
    assert set(migrate["environment"]) == {"DATABASE_URL", "ENV"}  # no API secrets
    assert services["backend"]["depends_on"]["migrate"] == {
        "condition": "service_completed_successfully"
    }


# T15.11.3 (15-H-containers): read-only root FS where possible, with an explicit tmpfs/
# volume only where a service actually needs to write. The old compose file (before this
# block) set none of this -- every one of these services ran with a fully writable root FS.
@pytest.mark.parametrize(
    "name,expected_tmpfs",
    [
        ("backend", ["/tmp"]),
        ("frontend", ["/tmp"]),
        ("migrate", ["/tmp"]),
        ("purger", ["/tmp"]),
        ("audit-retention", ["/tmp"]),
    ],
)
def test_read_only_root_fs_with_an_explicit_tmpfs(
    services: dict, name: str, expected_tmpfs: list[str]
) -> None:
    service = services[name]
    assert service["read_only"] is True
    assert service["tmpfs"] == expected_tmpfs


def test_db_roles_is_read_only_and_runs_as_the_images_own_non_root_postgres_user(
    services: dict,
) -> None:
    """db-roles overrides the pgvector image's own entrypoint (which normally re-execs
    itself as `postgres` via gosu) with a plain `bash` call -- without an explicit `user:`
    it would run the whole script AS ROOT. The script itself never writes to disk (psql +
    a client-side SCRAM verifier only), so no tmpfs is needed."""
    roles = services["db-roles"]
    assert roles["user"] == "postgres"
    assert roles["read_only"] is True
    assert "tmpfs" not in roles


def _dockerfile_text(relative: str) -> str:
    return (COMPOSE.parent / relative).read_text(encoding="utf-8")


def test_backend_dockerfile_never_runs_as_root() -> None:
    text = _dockerfile_text("backend/Dockerfile")
    assert "USER 10001" in text
    user_idx = text.index("USER 10001")
    useradd_idx = text.index("useradd")
    expose_idx = text.index("EXPOSE 8000")
    # The switch happens before EXPOSE/CMD, and only after the user actually exists.
    assert useradd_idx < user_idx < expose_idx


def test_frontend_dockerfile_never_runs_as_root() -> None:
    """DA-15-H-containers-3: the USER must be NUMERIC -- with k8s `runAsNonRoot: true`
    (T16.4.2) the kubelet refuses a named user it cannot map to a uid ("image has non-numeric
    user, cannot verify user is non-root"), as kube-state-metrics already hit here."""
    text = _dockerfile_text("frontend/Dockerfile")
    users = [line for line in text.splitlines() if line.startswith("USER")]
    assert users == ["USER 1000:1000"], users
    runner_idx = text.index("AS runner")
    user_idx = text.index("USER 1000:1000")
    cmd_idx = text.index('CMD ["node", "server.js"]')
    assert runner_idx < user_idx < cmd_idx


def _docker_ready() -> bool:
    if shutil.which("docker") is None or shutil.which("bash") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_create_dev_volume_creates_once_and_never_recreates() -> None:
    """T11.2.1 "created once by a script" — on a throwaway volume name (test override)."""
    script = COMPOSE.parent / "scripts" / "dev" / "create_dev_volume.sh"
    name = f"secrag-cdv-test-{uuid.uuid4().hex[:8]}"
    env = {**os.environ, "SECRAG_DEV_VOLUME": name, "SECRAG_STRAY_VOLUME": f"{name}-none"}

    def created_at() -> str:
        return subprocess.run(
            ["docker", "volume", "inspect", "-f", "{{.CreatedAt}}", name],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    try:
        first = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
        assert first.returncode == 0 and "created" in first.stdout, first.stderr
        before = created_at()
        second = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
        assert second.returncode == 0, second.stderr
        assert "exists" in second.stdout and "nothing to do" in second.stdout
        assert created_at() == before
    finally:
        subprocess.run(["docker", "volume", "rm", "-f", name], capture_output=True)


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_create_dev_volume_honours_dev_pgdata_volume_over_the_legacy_override() -> None:
    """T13.20.8: DEV_PGDATA_VOLUME (the SAME var docker-compose.yml's `pgdata` reads) wins
    over the legacy SECRAG_DEV_VOLUME when both are set -- proves the two scripts/compose
    actually share one name, not two independently-overridable ones."""
    script = COMPOSE.parent / "scripts" / "dev" / "create_dev_volume.sh"
    name = f"secrag-cdv-devpv-{uuid.uuid4().hex[:8]}"
    legacy_name = f"secrag-cdv-legacy-{uuid.uuid4().hex[:8]}"
    env = {
        **os.environ,
        "DEV_PGDATA_VOLUME": name,
        "SECRAG_DEV_VOLUME": legacy_name,
        "SECRAG_STRAY_VOLUME": f"{name}-none",
    }
    try:
        proc = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
        assert proc.returncode == 0 and "created" in proc.stdout, proc.stderr
        assert name in proc.stdout
        assert legacy_name not in proc.stdout
        assert (
            subprocess.run(["docker", "volume", "inspect", name], capture_output=True).returncode
            == 0
        )
        assert (
            subprocess.run(
                ["docker", "volume", "inspect", legacy_name], capture_output=True
            ).returncode
            != 0
        )
    finally:
        subprocess.run(["docker", "volume", "rm", "-f", name], capture_output=True)


# --- scripts/dev/worktree_env.sh (T13.20.8/Par-C-app) ------------------------------------


def _worktree_env(repo: Path) -> subprocess.CompletedProcess[str]:
    """Copies the REAL script into `repo` first: worktree_env.sh resolves its own repo root
    from its OWN file location (the same BASH_SOURCE convention scripts/gate.sh uses), so a
    synthetic test repo needs its own copy of the file -- exactly like a real worktree,
    which is a tracked file present in every linked worktree's own tree after a merge."""
    real_script = COMPOSE.parent / "scripts" / "dev" / "worktree_env.sh"
    script_dir = repo / "scripts" / "dev"
    script_dir.mkdir(parents=True, exist_ok=True)
    script = script_dir / "worktree_env.sh"
    shutil.copy(real_script, script)
    script.chmod(0o755)
    return subprocess.run(
        ["bash", str(script)], cwd=repo, capture_output=True, text=True, timeout=15
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_worktree_env_prints_nothing_for_the_main_checkout(tmp_path: Path) -> None:
    repo = tmp_path / "main"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    proc = _worktree_env(repo)
    assert proc.returncode == 0
    assert proc.stdout.strip() == ""


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_worktree_env_derives_a_different_volume_and_project_for_a_linked_worktree(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "main"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    (repo / "f.txt").write_text("x")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "worktree",
            "add",
            "-q",
            "-b",
            "blk/example",
            str(tmp_path / "example"),
        ],
        check=True,
    )

    out_main = _worktree_env(repo).stdout
    out_wt = _worktree_env(tmp_path / "example").stdout
    assert out_main.strip() == ""
    assert "DEV_PGDATA_VOLUME=rag_ia_pgdata_example" in out_wt
    assert "COMPOSE_PROJECT_NAME=rag_ia_example" in out_wt
    assert "rag_ia_pgdata" not in out_main  # never prints the shared name for a worktree
    for var in (
        "DEV_DB_PORT",
        "DEV_BACKEND_PORT",
        "DEV_FRONTEND_PORT",
        "DEV_MAILPIT_WEB_PORT",
        "DEV_MAILPIT_SMTP_PORT",
        "DEV_PROMETHEUS_PORT",
    ):
        assert f"export {var}=" in out_wt


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_worktree_env_is_deterministic_and_differs_for_a_different_worktree_name(
    tmp_path: Path,
) -> None:
    """Re-running for the SAME worktree yields the same vars (determinism); a worktree
    with a DIFFERENT name yields a different volume -- the two never collide."""
    repo = tmp_path / "main"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    (repo / "f.txt").write_text("x")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    for name in ("worktree-alpha", "worktree-beta"):
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "worktree",
                "add",
                "-q",
                "-b",
                f"blk/{name}",
                str(tmp_path / name),
            ],
            check=True,
        )

    first = _worktree_env(tmp_path / "worktree-alpha").stdout
    second = _worktree_env(tmp_path / "worktree-alpha").stdout
    assert first == second  # deterministic for the same worktree

    other = _worktree_env(tmp_path / "worktree-beta").stdout
    assert first != other


def _cmd(dockerfile: str) -> str:
    lines = (COMPOSE.parent / "backend" / dockerfile).read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.startswith("CMD ")][-1]


def test_the_backend_image_never_migrates() -> None:
    cmd = _cmd("Dockerfile")
    assert "alembic" not in cmd and "uvicorn" in cmd


def test_the_backend_and_jobs_images_pin_the_same_base_by_digest() -> None:
    """DEC-020: `backend/Dockerfile`'s base, like the jobs/frontend images, is pinned by
    digest (X1) rather than the mutable `python:3.12-slim` tag — and, since both images build
    from the same `python:3.12-slim`, the same digest (bumped in both files together)."""
    backend = COMPOSE.parent / "backend"
    bases = {}
    for name in ("Dockerfile", "Dockerfile.jobs"):
        lines = [
            line
            for line in (backend / name).read_text(encoding="utf-8").splitlines()
            if line.startswith("FROM ")
        ]
        assert len(lines) == 1 and "@sha256:" in lines[0]  # base pinned by digest
        bases[name] = lines[0]
    assert bases["Dockerfile"] == bases["Dockerfile.jobs"]


def test_the_jobs_image_is_slim_pinned_and_migrates() -> None:
    backend = COMPOSE.parent / "backend"
    dockerfile = (backend / "Dockerfile.jobs").read_text(encoding="utf-8")
    base = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert len(base) == 1 and "@sha256:" in base[0]  # base pinned by digest
    assert "torch" not in dockerfile.split("RUN pip install")[1]
    assert "postgresql-client-${PG_MAJOR}" in dockerfile and "ARG PG_MAJOR=16" in dockerfile
    assert " age" in dockerfile and "USER 10001" in dockerfile
    assert _cmd("Dockerfile.jobs") == 'CMD ["alembic", "upgrade", "head"]'


def _pins(path: Path) -> dict[str, str]:
    # DEBT-008: a hash-locked file's top-level pin line ends in " \" (continued by indented
    # "--hash=sha256:…" lines, which never contain "==" and are already skipped below) --
    # strip that continuation marker before splitting on "==" or the version keeps a stray
    # trailing backslash and never matches the plain requirements.txt's clean version.
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().rstrip("\\").strip()
        if "==" in line:
            name, version = line.split("==", 1)
            pins[name.split("[")[0].strip().lower().replace("_", "-")] = version.strip()
    return pins


def test_jobs_requirements_are_pinned_like_the_backend_and_have_no_torch() -> None:
    backend = COMPOSE.parent / "backend"
    jobs = _pins(backend / "requirements-jobs.txt")
    runtime = _pins(backend / "requirements.txt")
    for heavy in ("torch", "sentence-transformers", "transformers", "fastapi", "uvicorn"):
        assert heavy not in jobs, heavy
    shared = set(jobs) & set(runtime)
    assert {"sqlalchemy", "alembic", "psycopg", "cryptography", "pydantic"} <= shared
    assert {name: jobs[name] for name in shared} == {name: runtime[name] for name in shared}
    # Regression guard: the Blob backup path was removed from next, so these packages must
    # never come back into the jobs lockfile.
    assert {"azure-storage-blob", "azure-identity"}.isdisjoint(jobs)


# --- deploy/backup/compose.backup.yml (DEC-147 A3, backup-net-docker) -----------------------
#
# The backup object store (backup-net-docker block, 2026-12-18): real network isolation, not
# a doc-only note. Pinned digest matches the throwaway probe the senior used to prove this live
# before writing the fix (see compose.backup.yml's own header comment for the full finding,
# including the Docker-Desktop host.docker.internal self-reported boundary).
BACKUP_PROBE_IMAGE = (
    "curlimages/curl@sha256:83a505ba2ba62f208ed6e410c268b7b9aa48f0f7b403c8108b9773b44199dbba"
)


@pytest.fixture(scope="module")
def backup_services() -> dict:
    return yaml.safe_load(BACKUP_COMPOSE.read_text(encoding="utf-8"))["services"]


def test_backup_store_is_on_its_own_dedicated_non_internal_network(backup_services: dict) -> None:
    """DEC-147 A3: an explicit, dedicated boundary -- not the implicit per-project default.
    DEC-150 (backup-jobs-in-net): `backup-net` stays NOT `internal: true` on purpose -- the
    one-shot `objlock-job` service (added by this block) must also be able to reach an
    operator-chosen EXTERNAL S3 endpoint (NAS/cloud), which `internal: true` would block (see
    compose.backup.yml's header for the full reasoning)."""
    doc = yaml.safe_load(BACKUP_COMPOSE.read_text(encoding="utf-8"))
    assert backup_services["backup-store"]["networks"] == ["backup-net"]
    assert backup_services["objlock-job"]["networks"] == ["backup-net"]
    assert doc["networks"] == {"backup-net": {}}
    assert set(backup_services) == {"backup-store", "objlock-job"}


def test_backup_store_has_no_host_port(backup_services: dict) -> None:
    """DEC-150 (backup-jobs-in-net): closes DA-backup-net-docker-1 fully -- `backup-store` used
    to publish a loopback-only host port (needed because push.sh/drill.sh/init_bucket.sh ran as
    plain host scripts); it does not any more, because those scripts now reach it only through
    the `objlock-job` one-shot container on `backup-net` (no host port involved at all)."""
    assert "ports" not in backup_services["backup-store"]


def test_objlock_job_is_a_one_shot_container_never_started_by_bare_up(
    backup_services: dict,
) -> None:
    """DEC-150: pure-stdlib s3_objlock.py bind-mounted read-only (no new image to build/
    maintain), pinned to the SAME base image/digest as backend/Dockerfile.jobs (X1 parity), and
    `restart: "no"` -- it is only ever meant to be invoked via `docker compose run --rm
    objlock-job <cmd> ...` from push.sh/drill.sh/init_bucket.sh, never by a bare `up`."""
    job = backup_services["objlock-job"]
    assert job["image"].split("@", 1)[0] == "python:3.12-slim"
    assert job["image"].split("@", 1)[1].startswith("sha256:")
    assert job["entrypoint"] == ["python3", "/s3_objlock.py"]
    assert job["restart"] == "no"
    assert job["volumes"] == ["../../scripts/backup/local/s3_objlock.py:/s3_objlock.py:ro"]
    # X12 parity (X1): same pinned base image as the slim `jobs` image -- no second image to
    # track/rebuild separately.
    backend_dir = BACKUP_COMPOSE.parent.parent.parent / "backend"
    dockerfile_jobs = (backend_dir / "Dockerfile.jobs").read_text(encoding="utf-8")
    jobs_pin = next(
        line.split("FROM ", 1)[1].strip()
        for line in dockerfile_jobs.splitlines()
        if line.startswith("FROM ")
    )
    assert job["image"] == jobs_pin


def test_backup_store_env_never_forces_compose_wide_interpolation(backup_services: dict) -> None:
    """`backup-store`'s `environment:` used to be
    `${VAR:?message}` for all four keys (admin included). Compose v2 interpolates the WHOLE
    file -- every service's `environment:`/`${...}` -- before it even looks at which service
    was asked for, so `docker compose run objlock-job ...` (push.sh/drill.sh, write pair
    only) aborted on the missing admin pair, and `init_bucket.sh` (admin pair only) aborted
    the other way round. Fixed: bare env names here (Compose only forwards what the host
    has); the real "all four required" check moved into the service's own startup shell
    (`command:`, verified by the next test)."""
    env = backup_services["backup-store"]["environment"]
    assert env == [
        "BACKUP_OBJLOCK_ACCESS_KEY_ID",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY",
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY",
    ]
    for entry in env:
        assert "${" not in entry, f"{entry} must be a bare name, not a compose-interpolated one"


def test_backup_store_command_validates_all_four_keys_itself(backup_services: dict) -> None:
    command = "\n".join(backup_services["backup-store"]["command"])
    for var in (
        "BACKUP_OBJLOCK_ACCESS_KEY_ID",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY",
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY",
    ):
        assert f'"$${{{var}:?' in command, f"missing an in-shell required check for {var}"


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_push_and_drill_run_with_the_write_identity_alone_live() -> None:
    """Live proof: `docker compose ... config` must succeed with ONLY the write pair set
    (push.sh/drill.sh's own documented env) and, separately, with ONLY the admin pair set
    (init_bucket.sh's own documented env) -- never both required together. No state change
    (`config`, not `up`)."""
    write_only = {
        **{k: v for k, v in os.environ.items() if not k.startswith("BACKUP_OBJLOCK_ADMIN")},
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": "e2e-writer",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": "e2e-writer-secret",
    }
    write_only.pop("BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID", None)
    write_only.pop("BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY", None)
    proc = subprocess.run(
        ["docker", "compose", "-f", str(BACKUP_COMPOSE), "config", "--services"],
        env=write_only,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr

    admin_only = {
        **{
            k: v
            for k, v in os.environ.items()
            if not k.startswith("BACKUP_OBJLOCK_") or k.startswith("BACKUP_OBJLOCK_ADMIN")
        },
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": "e2e-admin",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": "e2e-admin-secret",
    }
    admin_only.pop("BACKUP_OBJLOCK_ACCESS_KEY_ID", None)
    admin_only.pop("BACKUP_OBJLOCK_SECRET_ACCESS_KEY", None)
    proc2 = subprocess.run(
        ["docker", "compose", "-f", str(BACKUP_COMPOSE), "config", "--services"],
        env=admin_only,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc2.returncode == 0, proc2.stderr


def test_backup_scripts_never_put_the_credential_value_on_the_docker_compose_run_argv() -> None:
    """DA-backup-jobs-in-net-1 (blocker): `-e NAME=value` puts the secret in THIS process's own
    argv, visible to any other user on the host via `ps` -- a regression vs. the pre-DEC-150
    env-prefix form (`ACCESS_KEY_ID="$X" python3 ...`), which never put the value in argv
    either. push.sh/drill.sh/init_bucket.sh must `export` the two credential variables and pass
    a BARE `-e NAME` (no `=`) to `docker compose run`, which forwards the value from this
    process's own environment instead."""
    scripts_dir = BACKUP_COMPOSE.parent.parent.parent / "scripts" / "backup" / "local"
    for name in ("push.sh", "drill.sh", "init_bucket.sh"):
        text = (scripts_dir / name).read_text(encoding="utf-8")
        for var in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY"):
            assert f"-e {var}=" not in text, f"{name}: -e {var}= would expose the value via ps"
            assert f"-e {var}" in text, f"{name}: expected a bare `-e {var}` flag"
            assert f"export {var}=" in text, f"{name}: expected `export {var}=...` before the run"


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_backup_store_network_isolation_live() -> None:
    """DEC-147 A3, live proof: a container joined to `backup-net` opens a TCP connection to
    `backup-store:8333` by its Compose DNS name (gets a reply -- S3 auth, fixed in 16a-s3-auth,
    is a separate layer); a container that is NOT a member of that network cannot even resolve
    the name. Throwaway project + credentials, no project volume, everything removed afterwards.

    DEC-150 (backup-jobs-in-net) removed the host port entirely -- see
    test_backup_store_has_no_host_port_and_host_docker_internal_cannot_reach_it_live below for
    the proof that the `host.docker.internal` bypass this test's own docstring used to flag
    (DA-backup-net-docker-2) is now gone, not merely narrowed."""
    project = f"secrag-backup-nettest-{uuid.uuid4().hex[:8]}"
    network = f"{project}_backup-net"
    container = f"{project}-backup-store-1"
    env = {
        **os.environ,
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": "nettest-write",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": "nettest-write-secret",
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": "nettest-admin",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": "nettest-admin-secret",
    }
    compose_cmd = ["docker", "compose", "-p", project, "-f", str(BACKUP_COMPOSE)]
    try:
        up = subprocess.run(
            [*compose_cmd, "up", "-d", "backup-store"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert up.returncode == 0, up.stderr

        deadline = time.monotonic() + 40
        started = False
        while time.monotonic() < deadline:
            # SeaweedFS's glog writes to the container's STDERR, not stdout (confirmed live --
            # checking .stdout alone never matches); merge both like `docker logs 2>&1` does.
            proc = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            if "Start Seaweed S3 API Server" in proc.stdout + proc.stderr:
                started = True
                break
            time.sleep(1)
        assert started, "backup-store did not start within 40s"

        on_net = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                network,
                BACKUP_PROBE_IMAGE,
                "-sS",
                "-m",
                "3",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://backup-store:8333/",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert on_net.returncode == 0 and on_net.stdout.strip() == "403", on_net.stderr

        off_net = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                BACKUP_PROBE_IMAGE,
                "-sS",
                "-m",
                "3",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://backup-store:8333/",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert off_net.returncode != 0  # DNS resolution fails -- not a network member
    finally:
        subprocess.run(
            [*compose_cmd, "down", "-v"], env=env, capture_output=True, text=True, timeout=60
        )


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_backup_store_has_no_host_port_and_host_docker_internal_cannot_reach_it_live() -> None:
    """DEC-150 (backup-jobs-in-net), proof (a): closes DA-backup-net-docker-1 fully, not just
    the Compose-DNS-name half backup-net-docker built. The predecessor block found that ANY
    container on the host -- on Docker Desktop, with or without `extra_hosts` -- reached
    `backup-store`'s loopback-published port via `http://host.docker.internal:8333/` and got a
    403 (TCP-reachable, no opt-in needed). That port is gone now: even a container that
    EXPLICITLY opts in (`--add-host host.docker.internal:host-gateway`, the worst case, so this
    also holds on a native-Linux runner where Docker Desktop's automatic vpnkit proxying does
    not exist) gets a connection failure, not a reply -- while `backup-store` is up and running
    throughout (not merely absent)."""
    project = f"secrag-backup-noportest-{uuid.uuid4().hex[:8]}"
    container = f"{project}-backup-store-1"
    env = {
        **os.environ,
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": "noport-write",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": "noport-write-secret",
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": "noport-admin",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": "noport-admin-secret",
    }
    compose_cmd = ["docker", "compose", "-p", project, "-f", str(BACKUP_COMPOSE)]
    try:
        up = subprocess.run(
            [*compose_cmd, "up", "-d", "backup-store"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert up.returncode == 0, up.stderr

        deadline = time.monotonic() + 40
        started = False
        while time.monotonic() < deadline:
            proc = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            if "Start Seaweed S3 API Server" in proc.stdout + proc.stderr:
                started = True
                break
            time.sleep(1)
        assert started, "backup-store did not start within 40s"

        probe = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--add-host",
                "host.docker.internal:host-gateway",
                BACKUP_PROBE_IMAGE,
                "-sS",
                "-m",
                "3",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "http://host.docker.internal:8333/",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert probe.returncode != 0, (
            "host.docker.internal:8333 should refuse the connection -- no host port exists "
            f"any more; got exit {probe.returncode}, stdout {probe.stdout!r}, "
            f"stderr {probe.stderr!r}"
        )
    finally:
        subprocess.run(
            [*compose_cmd, "down", "-v"], env=env, capture_output=True, text=True, timeout=60
        )


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_objlock_job_push_and_drill_work_end_to_end_via_compose_run(tmp_path: Path) -> None:
    """Proof: init-bucket -> push -> drill ->
    check-latest-backup all run as one-shot `docker compose run --rm
    objlock-job ...` containers on `backup-net` -- the exact invocation shape push.sh/
    drill.sh/init_bucket.sh now use internally (see their own diffs) -- and the full WORM
    lifecycle still works end to end with no host port at all.

    Live proof: `init-bucket` runs with ONLY the admin pair in the
    calling process's own environment (no write pair at all); `push`/`drill`/
    `check-latest-backup` run with ONLY the write pair (no admin pair at all) -- exactly what
    push.sh/drill.sh/init_bucket.sh themselves export, never both pairs together like the
    pre-fix version of this test did (which hid the bug: compose used to require all four
    keys for ANY `run objlock-job ...` because `backup-store`'s old `${VAR:?}` environment
    forced a file-wide interpolation failure)."""
    project = f"secrag-objlockjob-{uuid.uuid4().hex[:8]}"
    bucket = "objlockjob-e2e-test"
    container = f"{project}-backup-store-1"
    write_access, write_secret = "e2e-writer", "e2e-writer-secret"
    admin_access, admin_secret = "e2e-admin", "e2e-admin-secret"
    base_env = {k: v for k, v in os.environ.items() if not k.startswith("BACKUP_OBJLOCK_")}
    up_env = {
        **base_env,
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": write_access,
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": write_secret,
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": admin_access,
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": admin_secret,
    }
    admin_only_env = {
        **base_env,
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": admin_access,
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": admin_secret,
    }
    write_only_env = {
        **base_env,
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": write_access,
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": write_secret,
    }
    compose_cmd = ["docker", "compose", "-p", project, "-f", str(BACKUP_COMPOSE)]

    def run_job(job_env: dict, access_key: str, secret_key: str, *args: str):
        # DA-backup-jobs-in-net-1: bare `-e NAME` (no `=value`), matching push.sh/drill.sh/
        # init_bucket.sh's own fix -- `docker compose run` forwards the value from THIS
        # process's own environment, never argv (no `ps` exposure of the credential).
        call_env = {**job_env, "ACCESS_KEY_ID": access_key, "SECRET_ACCESS_KEY": secret_key}
        return subprocess.run(
            [
                *compose_cmd,
                "run",
                "--rm",
                "-T",
                "-e",
                "ACCESS_KEY_ID",
                "-e",
                "SECRET_ACCESS_KEY",
                *args,
            ],
            env=call_env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    try:
        up = subprocess.run(
            [*compose_cmd, "up", "-d", "backup-store"],
            env=up_env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert up.returncode == 0, up.stderr

        deadline = time.monotonic() + 40
        started = False
        while time.monotonic() < deadline:
            proc = subprocess.run(["docker", "logs", container], capture_output=True, text=True)
            if "Start Seaweed S3 API Server" in proc.stdout + proc.stderr:
                started = True
                break
            time.sleep(1)
        assert started, "backup-store did not start within 40s"

        # init_bucket.sh's own invocation, via the ADMIN identity, admin-only env.
        init = run_job(
            admin_only_env,
            admin_access,
            admin_secret,
            "objlock-job",
            "init-bucket",
            "--endpoint",
            "http://backup-store:8333",
            "--bucket",
            bucket,
            "--retention-days",
            "1",
            "--write-identity-name",
            "backup-writer",
        )
        assert init.returncode == 0, init.stderr

        # push.sh's own invocation, via the WRITE identity, write-only env, uploading a
        # throwaway file bind-mounted at `run` time exactly like push.sh mounts the real
        # dump -- named and prefixed like a real backup (secrag-<ts>.dump.age, age header
        # bytes) so M7's check-latest-backup below actually finds and validates it.
        dump = tmp_path / "dump.age"
        dump.write_bytes(b"age-encryption.org/v1\nthrowaway content for this live proof")
        key = f"backups/secrag-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.dump.age"
        push = run_job(
            write_only_env,
            write_access,
            write_secret,
            "-v",
            f"{dump}:/dump.age:ro",
            "objlock-job",
            "push",
            "--endpoint",
            "http://backup-store:8333",
            "--bucket",
            bucket,
            "--file",
            "/dump.age",
            "--key",
            key,
        )
        assert push.returncode == 0, push.stderr
        assert push.stdout.strip(), "push did not print a version id"

        # drill.sh's own invocation, via the WRITE identity, write-only env.
        drill = run_job(
            write_only_env,
            write_access,
            write_secret,
            "objlock-job",
            "drill",
            "--endpoint",
            "http://backup-store:8333",
            "--bucket",
            bucket,
            "--expected-retention-days",
            "1",
        )
        assert drill.returncode == 0, drill.stderr
        assert "FAIL" not in drill.stdout

        # The real backup pushed above is found, recent, locked and
        # age-encrypted -- via the WRITE identity alone, write-only env. --expected-retention-
        # days matches init-bucket's own --retention-days above: a real object locked for
        # LESS than that would fail here too, not only "locked at all".
        check = run_job(
            write_only_env,
            write_access,
            write_secret,
            "objlock-job",
            "check-latest-backup",
            "--endpoint",
            "http://backup-store:8333",
            "--bucket",
            bucket,
            "--expected-retention-days",
            "1",
        )
        assert check.returncode == 0, check.stderr
        assert "check-latest-backup: PASS" in check.stdout
    finally:
        subprocess.run(
            [*compose_cmd, "down", "-v"], env=up_env, capture_output=True, text=True, timeout=60
        )
