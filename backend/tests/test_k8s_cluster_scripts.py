"""k3d-reboot (2026-12-06): `scripts/k8s/cluster-up.sh` and `scripts/k8s/cluster-start.sh` must
never create a node container whose memory cap relies on k3d's own `--servers-memory`/
`--agents-memory` flags -- those flags bind-mount a fake ``/proc/meminfo`` file from the k3d
CLI's own WSL distro into the node container, and under Docker Desktop's WSL2 backend that bind
is proxied through an ephemeral, VM-boot-scoped path that breaks on `k3d cluster start` after
any Docker Desktop restart (`mkdirat proc/meminfo: file exists` / `... not a directory`,
matching k3d-io/k3d#1087 -- see the ADR section this block added to
``docs/adr/adr_phase16_kubernetes.md`` for the full root-cause evidence). These tests fail on
the pre-fix script (which did pass `--servers-memory 2g --agents-memory 3g`) and on a
`cluster-start.sh` that does not exist at all.

Runs the REAL scripts with `k3d`/`docker`/`kubectl`/`helm` replaced by logging stubs on PATH --
no real cluster, no Docker required, no `db` marker, runs under `--fast` and CI. `envsubst` and
every other normal shell builtin/coreutil are left real (pure text templating over real repo
files, no cluster dependency).

k3d-reboot-fix (2026-12-06) adds: DA-k3d-reboot-2 (the `k3d-<cluster>-tools` helper container's
own cross-distro bind, removed if stopped before `k3d cluster start`), DA-k3d-reboot-4 (the
stale-bind-mount hint deduplicated into one shared `scripts/k8s/cluster-start-common.sh`), and
`cluster-down.sh` tests for DA-k3d-reboot-1 (refuses `k3d cluster delete` when the Sealed
Secrets key backup failed for an API-unreachable reason, unless overridden). These fail on
commit `6499402` (no tools-helper handling, no shared file, no refusal/override logic at all)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CLUSTER_UP = REPO_ROOT / "scripts" / "k8s" / "cluster-up.sh"
CLUSTER_START = REPO_ROOT / "scripts" / "k8s" / "cluster-start.sh"

# Fixed fake host MemTotal (kB) used by every test below -- chosen to match the value this
# block actually measured live on the dev machine, so the expected --system-reserved numbers
# below are the exact ones verified empirically on a throwaway k3d cluster during this block.
FAKE_HOST_MEMTOTAL_KB = 16373816
HOST_MEM_MIB = FAKE_HOST_MEMTOTAL_KB // 1024  # 15990
EXPECTED_SERVER_RESERVED_MIB = HOST_MEM_MIB - 2048  # 13942
EXPECTED_AGENT_RESERVED_MIB = HOST_MEM_MIB - 3072  # 12918


def _make_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


def _stub_path(
    tmp_path: Path, *, k3d_body: str, registry_tags: str | None = None
) -> tuple[Path, Path]:
    """Builds a PATH dir with logging stubs for k3d/docker/kubectl/helm/curl. Returns (bin_dir,
    log_file). The real PATH is kept AFTER the stub dir so bash/awk/grep/sed/envsubst/coreutils
    still resolve normally.

    registry_tags (DEBT-093): the body `curl .../tags/list` prints, simulating what is already
    in the local registry -- None (default) simulates an empty/fresh registry (the tag is
    never present), matching the common "just recreated the cluster" case these tests cover."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "invocations.log"
    log_file.write_text("", encoding="utf-8")

    _make_stub(bin_dir, "k3d", f'echo "k3d $*" >> "{log_file}"\n{k3d_body}')
    _make_stub(
        bin_dir,
        "docker",
        f"""echo "docker $*" >> "{log_file}"
case "$1" in
  info) exit 0 ;;
  run)
    echo "MemTotal:       {FAKE_HOST_MEMTOTAL_KB} kB"
    exit 0 ;;
  exec)
    echo "Server:         127.0.0.11"
    echo "Address:        127.0.0.11#53"
    echo ""
    echo "Name:   host.docker.internal"
    echo "Address: 10.0.0.5"
    exit 0 ;;
  update) exit 0 ;;
  inspect)
    # DA-k3d-reboot-2: the k3d-<cluster>-tools helper container's state, driven by the
    # TOOLS_HELPER_STATE env var the test sets (unset -> "no such container", matching the
    # common case of nothing to clean up; "true"/"false" -> it exists, in that run state).
    if [ -n "${{TOOLS_HELPER_STATE:-}}" ]; then
      if [[ "$*" == *"-f"* ]]; then
        echo "$TOOLS_HELPER_STATE"
      fi
      exit 0
    fi
    exit 1 ;;
  rm) exit 0 ;;
  *) exit 0 ;;
esac
""",
    )
    # drain any piped stdin (e.g. `envsubst ... | kubectl apply -f -`) before exiting, so the
    # writer never gets SIGPIPE under the scripts' own `set -o pipefail`
    _make_stub(
        bin_dir,
        "kubectl",
        f'cat > /dev/null 2>&1 || true\necho "kubectl $*" >> "{log_file}"\nexit 0\n',
    )
    _make_stub(
        bin_dir, "helm", f'cat > /dev/null 2>&1 || true\necho "helm $*" >> "{log_file}"\nexit 0\n'
    )
    # DEBT-093: a deterministic stand-in for the local registry's own API (never a real
    # network call in a test) -- `registry_tags` is literally what tags/list would answer.
    registry_body = registry_tags if registry_tags is not None else '{"tags":[]}'
    _make_stub(
        bin_dir,
        "curl",
        f"""echo "curl $*" >> "{log_file}"
printf '%s' '{registry_body}'
exit 0
""",
    )
    return bin_dir, log_file


def _run(
    script: Path,
    bin_dir: Path,
    env_extra: dict[str, str] | None = None,
    args: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    env.update(env_extra or {})
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
        stdin=subprocess.DEVNULL,
    )


@pytest.fixture(autouse=True)
def _require_scripts() -> None:
    assert CLUSTER_UP.exists(), f"{CLUSTER_UP} does not exist"
    assert (
        CLUSTER_START.exists()
    ), f"{CLUSTER_START} does not exist -- the k3d-reboot fix is missing"


# ---------------------------------------------------------------------------
# cluster-up.sh: the create path (cluster does not exist yet)
# ---------------------------------------------------------------------------

_CREATE_K3D_BODY = """
case "$1 $2" in
  "cluster list") exit 1 ;;   # cluster does not exist -> create branch
  *) exit 0 ;;
esac
"""


def test_create_path_never_passes_servers_or_agents_memory_flags(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, k3d_body=_CREATE_K3D_BODY)
    result = _run(CLUSTER_UP, bin_dir)
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    create_lines = [line for line in log.splitlines() if line.startswith("k3d cluster create")]
    assert create_lines, f"no 'k3d cluster create' invocation recorded\n{log}"
    for line in create_lines:
        assert "--servers-memory" not in line, (
            "cluster-up.sh must never pass --servers-memory to k3d cluster create -- it bind-"
            f"mounts the fragile fake-meminfo file (k3d-reboot root cause): {line}"
        )
        assert "--agents-memory" not in line, (
            "cluster-up.sh must never pass --agents-memory to k3d cluster create -- it bind-"
            f"mounts the fragile fake-meminfo file (k3d-reboot root cause): {line}"
        )


def test_create_path_restores_allocatable_via_system_reserved_kubelet_arg(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, k3d_body=_CREATE_K3D_BODY)
    result = _run(CLUSTER_UP, bin_dir)
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    create_line = next(line for line in log.splitlines() if line.startswith("k3d cluster create"))
    assert (
        f"--kubelet-arg=system-reserved=memory={EXPECTED_SERVER_RESERVED_MIB}Mi@server:0"
        in create_line
    ), create_line
    assert (
        f"--kubelet-arg=system-reserved=memory={EXPECTED_AGENT_RESERVED_MIB}Mi@agent:0,1"
        in create_line
    ), create_line


def test_create_path_applies_real_memory_caps_via_docker_update(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, k3d_body=_CREATE_K3D_BODY)
    result = _run(CLUSTER_UP, bin_dir)
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    update_lines = [line for line in log.splitlines() if line.startswith("docker update")]
    server_updates = [ln for ln in update_lines if ln.endswith("k3d-secrag-server-0")]
    agent0_updates = [ln for ln in update_lines if ln.endswith("k3d-secrag-agent-0")]
    agent1_updates = [ln for ln in update_lines if ln.endswith("k3d-secrag-agent-1")]
    assert server_updates and "--memory=2048m" in server_updates[0], update_lines
    assert agent0_updates and "--memory=3072m" in agent0_updates[0], update_lines
    assert agent1_updates and "--memory=3072m" in agent1_updates[0], update_lines


# ---------------------------------------------------------------------------
# DEBT-093 (2026-12-10 19:55, F67/F84 knock-on): cluster-up.sh must build + push the CNPG
# pgvector image into the local registry itself, idempotently -- these tests fail on the
# pre-fix script, which never calls `docker build`/`docker push` for this image at all (it had
# to be done by hand after every cluster re-create).
# ---------------------------------------------------------------------------

_PGVECTOR_IMAGE_REF = "secrag/cnpg-postgres-pgvector:16.10-pgvector0.8.7"


def test_pgvector_image_is_built_and_pushed_when_missing_from_the_registry(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _stub_path(tmp_path, k3d_body=_CREATE_K3D_BODY, registry_tags=None)
    result = _run(CLUSTER_UP, bin_dir)
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert any(
        line.startswith("docker build") and _PGVECTOR_IMAGE_REF in line
        for line in log.splitlines()
    ), f"expected a 'docker build ... {_PGVECTOR_IMAGE_REF}' call, got:\n{log}"
    assert any(
        line.startswith("docker push") and f"localhost:5050/{_PGVECTOR_IMAGE_REF}" in line
        for line in log.splitlines()
    ), f"expected a 'docker push localhost:5050/{_PGVECTOR_IMAGE_REF}' call, got:\n{log}"


def test_pgvector_image_build_and_push_are_skipped_when_tag_already_in_the_registry(
    tmp_path: Path,
) -> None:
    bin_dir, log_file = _stub_path(
        tmp_path,
        k3d_body=_CREATE_K3D_BODY,
        registry_tags='{"name":"secrag/cnpg-postgres-pgvector","tags":["16.10-pgvector0.8.7"]}',
    )
    result = _run(CLUSTER_UP, bin_dir)
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert not any(
        line.startswith("docker build") for line in log.splitlines()
    ), f"must skip the build when the tag is already in the registry, got:\n{log}"
    assert not any(
        line.startswith("docker push") for line in log.splitlines()
    ), f"must skip the push when the tag is already in the registry, got:\n{log}"


# ---------------------------------------------------------------------------
# cluster-up.sh / cluster-start.sh: the start path (cluster already exists)
# ---------------------------------------------------------------------------

_STALE_BIND_MOUNT_ERROR = (
    "ERRO Failed to start node 'k3d-secrag-server-0'\n"
    "Node k3d-secrag-server-0: Failed executing preStartAction 'WriteFileAction': "
    "write file: Error response from daemon: mkdirat proc/meminfo: file exists\n"
    "ERRO Failed Cluster Start: error mounting "
    '"/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/Ubuntu/deadbeef" to rootfs at '
    '"/proc/meminfo": not a directory'
)


def _existing_cluster_k3d_body(start_exit: int, start_output: str) -> str:
    return f"""
case "$1 $2" in
  "cluster list") exit 0 ;;   # cluster already exists -> start branch
  "cluster start")
    cat <<'EOF'
{start_output}
EOF
    exit {start_exit}
    ;;
  *) exit 0 ;;
esac
"""


@pytest.mark.parametrize("script", [CLUSTER_UP, CLUSTER_START])
def test_start_path_prints_actionable_hint_on_the_stale_bind_mount_error(
    tmp_path: Path, script: Path
) -> None:
    bin_dir, _ = _stub_path(
        tmp_path, k3d_body=_existing_cluster_k3d_body(1, _STALE_BIND_MOUNT_ERROR)
    )
    result = _run(script, bin_dir)
    assert result.returncode != 0
    assert "One-time migration" in result.stderr, result.stderr
    assert "cluster-down.sh" in result.stderr, result.stderr
    assert "cluster-up.sh" in result.stderr, result.stderr


@pytest.mark.parametrize("script", [CLUSTER_UP, CLUSTER_START])
def test_start_path_happy_case_does_not_print_the_hint(tmp_path: Path, script: Path) -> None:
    bin_dir, _ = _stub_path(
        tmp_path, k3d_body=_existing_cluster_k3d_body(0, "INFO Started cluster 'secrag'")
    )
    result = _run(script, bin_dir)
    assert result.returncode == 0, result.stderr
    assert "One-time migration" not in result.stderr


def test_cluster_start_delegates_to_cluster_up_when_cluster_does_not_exist_yet(
    tmp_path: Path,
) -> None:
    bin_dir, _ = _stub_path(tmp_path, k3d_body=_CREATE_K3D_BODY)
    result = _run(CLUSTER_START, bin_dir)
    assert result.returncode == 0, result.stderr
    assert "delegating to cluster-up.sh" in result.stdout


# ---------------------------------------------------------------------------
# k3d-reboot-fix (2026-12-06), DA-k3d-reboot-2: the k3d-<cluster>-tools helper container
# carries the same class of cross-distro bind mount (docker.sock) as the server/agent nodes did
# before this block's main fix; k3d's own `ClusterStart` aborts the whole `k3d cluster start`
# if starting it fails. It is stateless (k3d recreates it on demand) -- these tests fail on
# 6499402, which never touches the tools container at all.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("script", [CLUSTER_UP, CLUSTER_START])
def test_stopped_tools_helper_is_removed_before_starting_the_cluster(
    tmp_path: Path, script: Path
) -> None:
    bin_dir, log_file = _stub_path(
        tmp_path, k3d_body=_existing_cluster_k3d_body(0, "INFO Started cluster 'secrag'")
    )
    result = _run(script, bin_dir, env_extra={"TOOLS_HELPER_STATE": "false"})
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert any(
        line.startswith("docker rm") and "k3d-secrag-tools" in line for line in log.splitlines()
    ), f"expected a 'docker rm -f k3d-secrag-tools' call, got:\n{log}"


@pytest.mark.parametrize("script", [CLUSTER_UP, CLUSTER_START])
def test_running_tools_helper_is_left_alone(tmp_path: Path, script: Path) -> None:
    bin_dir, log_file = _stub_path(
        tmp_path, k3d_body=_existing_cluster_k3d_body(0, "INFO Started cluster 'secrag'")
    )
    result = _run(script, bin_dir, env_extra={"TOOLS_HELPER_STATE": "true"})
    assert result.returncode == 0, result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert not any(
        line.startswith("docker rm") for line in log.splitlines()
    ), f"a running tools helper must not be removed, got:\n{log}"


def test_no_tools_helper_present_is_not_an_error(tmp_path: Path) -> None:
    # TOOLS_HELPER_STATE unset -> the docker stub's `inspect` branch answers "no such
    # container" (exit 1), matching the common case of nothing to clean up.
    bin_dir, _ = _stub_path(
        tmp_path, k3d_body=_existing_cluster_k3d_body(0, "INFO Started cluster 'secrag'")
    )
    result = _run(CLUSTER_START, bin_dir)
    assert result.returncode == 0, result.stderr


# ---------------------------------------------------------------------------
# k3d-reboot-fix (2026-12-06), DA-k3d-reboot-1: `cluster-down.sh` must refuse to
# `k3d cluster delete` when the Sealed Secrets key backup step failed because the Kubernetes API
# was unreachable (distinct from "controller not installed, quiet skip"), unless
# --i-have-a-current-backup is passed. These tests fail on 6499402, where `cluster-down.sh`
# always ran `k3d cluster delete` regardless of why the backup step was silent.
# ---------------------------------------------------------------------------

CLUSTER_DOWN = REPO_ROOT / "scripts" / "k8s" / "cluster-down.sh"


def _stub_path_for_cluster_down(tmp_path: Path, *, namespace_reachable: bool) -> tuple[Path, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "invocations.log"
    log_file.write_text("", encoding="utf-8")
    _make_stub(
        bin_dir,
        "k3d",
        f'echo "k3d $*" >> "{log_file}"\nexit 0\n',
    )
    _make_stub(
        bin_dir,
        "docker",
        f"""echo "docker $*" >> "{log_file}"
case "$1" in
  network) exit 1 ;;
  *) exit 0 ;;
esac
""",
    )
    unreachable_branch = (
        'echo "connection refused" >&2\n    exit 1' if not namespace_reachable else "exit 0"
    )
    _make_stub(
        bin_dir,
        "kubectl",
        f"""cat > /dev/null 2>&1 || true
echo "kubectl $*" >> "{log_file}"
case "$*" in
  *"namespace kube-system"*)
    {unreachable_branch}
    ;;
esac
exit 0
""",
    )
    return bin_dir, log_file


@pytest.fixture
def _require_cluster_down() -> None:
    assert CLUSTER_DOWN.exists(), f"{CLUSTER_DOWN} does not exist"


def test_cluster_down_refuses_delete_when_backup_fails_for_api_unreachable(
    tmp_path: Path, _require_cluster_down: None
) -> None:
    bin_dir, log_file = _stub_path_for_cluster_down(tmp_path, namespace_reachable=False)
    result = _run(
        CLUSTER_DOWN, bin_dir, env_extra={"SEALED_SECRETS_AGE_RECIPIENT": "fixture-not-a-real-key"}
    )
    assert result.returncode != 0, (result.stdout, result.stderr)
    assert "REFUSING" in result.stdout, result.stdout
    assert "--i-have-a-current-backup" in result.stdout + result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert not any(
        line.startswith("k3d cluster delete") for line in log.splitlines()
    ), f"must not delete without the override, got:\n{log}"


def test_cluster_down_proceeds_with_override_flag_despite_api_unreachable(
    tmp_path: Path, _require_cluster_down: None
) -> None:
    bin_dir, log_file = _stub_path_for_cluster_down(tmp_path, namespace_reachable=False)
    result = _run(
        CLUSTER_DOWN,
        bin_dir,
        env_extra={"SEALED_SECRETS_AGE_RECIPIENT": "fixture-not-a-real-key"},
        args=("--i-have-a-current-backup",),
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    log = log_file.read_text(encoding="utf-8")
    assert any(
        line.startswith("k3d cluster delete") for line in log.splitlines()
    ), f"expected the delete to proceed with the override, got:\n{log}"


def test_cluster_down_deletes_normally_when_backup_is_a_quiet_skip(
    tmp_path: Path, _require_cluster_down: None
) -> None:
    bin_dir, log_file = _stub_path_for_cluster_down(tmp_path, namespace_reachable=True)
    result = _run(
        CLUSTER_DOWN, bin_dir, env_extra={"SEALED_SECRETS_AGE_RECIPIENT": "fixture-not-a-real-key"}
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    log = log_file.read_text(encoding="utf-8")
    assert any(
        line.startswith("k3d cluster delete") for line in log.splitlines()
    ), f"a reachable API with no active key yet must still allow delete, got:\n{log}"


# ---------------------------------------------------------------------------
# k3d-reboot-fix (2026-12-06), DA-k3d-reboot-4: the stale-bind-mount hint-detection logic must
# live in ONE shared, sourced file -- not duplicated verbatim in both cluster-up.sh and
# cluster-start.sh. Fails on 6499402: the shared file does not exist, and the detection pattern
# ("proc/meminfo") is duplicated directly in both scripts.
# ---------------------------------------------------------------------------


def test_stale_bind_mount_hint_logic_is_shared_not_duplicated() -> None:
    shared = REPO_ROOT / "scripts" / "k8s" / "cluster-start-common.sh"
    assert shared.exists(), f"{shared} does not exist -- the k3d-reboot-fix dedup is missing"
    up_text = CLUSTER_UP.read_text(encoding="utf-8")
    start_text = CLUSTER_START.read_text(encoding="utf-8")
    assert "cluster-start-common.sh" in up_text, "cluster-up.sh must source the shared helper"
    assert "cluster-start-common.sh" in start_text, "cluster-start.sh must source the shared helper"
    shared_text = shared.read_text(encoding="utf-8")
    # The actual duplicated CODE was this exact grep expression (comments mentioning
    # "proc/meminfo" in prose, e.g. the root-cause write-up, are fine and expected).
    detection_pattern = 'grep -qi "proc/meminfo\\|WriteFileAction"'
    assert detection_pattern in shared_text, "the detection logic must live in the shared file"
    assert detection_pattern not in up_text, "cluster-up.sh must not duplicate the detection logic"
    assert (
        detection_pattern not in start_text
    ), "cluster-start.sh must not duplicate the detection logic"
