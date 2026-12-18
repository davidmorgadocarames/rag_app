"""docker-compose.yml hygiene (T11.0.11/T11.0.12/T11.0.13): loopback-only ports, native Ollama
by default (containerised one only in the `ci` profile), roles before the backend starts;
fixed external dev volume (T11.2.1), migrate one-shot + slim jobs image (T11.2.5, T11.2.12).
Also deploy/backup/compose.backup.yml hygiene (DEC-147 A3, backup-net-docker): the backup
object store sits on its own dedicated, non-internal compose network."""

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
    assert {"azure-storage-blob", "azure-identity"} <= set(jobs)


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
    """DEC-147 A3: an explicit, dedicated boundary -- not the implicit per-project default,
    and not `internal: true` (tried live: Compose silently refuses to publish a host port on
    an internal network, and the host port is needed -- see compose.backup.yml's header)."""
    doc = yaml.safe_load(BACKUP_COMPOSE.read_text(encoding="utf-8"))
    assert backup_services["backup-store"]["networks"] == ["backup-net"]
    assert doc["networks"] == {"backup-net": {}}
    assert set(backup_services) == {"backup-store"}  # nobody else is a member of it yet


def test_backup_store_host_port_is_loopback_only(backup_services: dict) -> None:
    assert backup_services["backup-store"]["ports"] == [
        "127.0.0.1:${BACKUP_OBJLOCK_HOST_PORT:-8333}:8333"
    ]


@pytest.mark.skipif(not _docker_ready(), reason="needs a reachable docker")
def test_backup_store_network_isolation_live() -> None:
    """DEC-147 A3, live proof: a container joined to `backup-net` opens a TCP connection to
    `backup-store:8333` by its Compose DNS name (gets a reply -- S3 auth, fixed in 16a-s3-auth,
    is a separate layer); a container that is NOT a member of that network cannot even resolve
    the name. Throwaway project + credentials + host port, no project volume, everything
    removed afterwards.

    Does NOT cover the `host.docker.internal` route (DA-backup-net-docker-2): on Docker Desktop,
    ANY container -- on or off `backup-net`, with or without `extra_hosts` -- can still reach the
    loopback-published host port via `http://host.docker.internal:<port>/`; see
    compose.backup.yml's header comment and docs/BACKUP_RESTORE.md for the live proof and the
    open follow-up decision (running the backup jobs as containers on `backup-net`, no host
    port, would close this)."""
    project = f"secrag-backup-nettest-{uuid.uuid4().hex[:8]}"
    host_port = 20000 + (int(uuid.uuid4().hex[:4], 16) % 5000)
    network = f"{project}_backup-net"
    container = f"{project}-backup-store-1"
    env = {
        **os.environ,
        "BACKUP_OBJLOCK_ACCESS_KEY_ID": "nettest-write",
        "BACKUP_OBJLOCK_SECRET_ACCESS_KEY": "nettest-write-secret",
        "BACKUP_OBJLOCK_ADMIN_ACCESS_KEY_ID": "nettest-admin",
        "BACKUP_OBJLOCK_ADMIN_SECRET_ACCESS_KEY": "nettest-admin-secret",
        "BACKUP_OBJLOCK_HOST_PORT": str(host_port),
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
