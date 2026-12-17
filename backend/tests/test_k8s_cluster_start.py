"""F105 (status/failures.md, 2026-12-16): after a Docker Desktop restart the k3d server node can
come back with a new IP, but `k3d-secrag-serverlb` (the nginx load balancer every `kubectl` call
actually talks to) keeps proxying to the OLD upstream — every API call then fails with
"connection reset by peer" (confirmed live: `docker restart k3d-secrag-serverlb` immediately
fixed it, see the failures.md row). `scripts/k8s/cluster-start.sh` used to just run `kubectl
wait --for=condition=Ready nodes` once and bubble up that failure verbatim, with no recovery.

Runs the REAL script with `k3d`/`docker`/`kubectl` replaced by logging stubs on PATH — no real
cluster, no Docker required, no `db` marker. These tests fail on the pre-fix script (commit
cc46bc4): it has no serverlb-restart logic at all, so a "connection reset by peer" on the first
`kubectl wait` call is fatal immediately (never restarts anything, never retries)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CLUSTER_START = REPO_ROOT / "scripts" / "k8s" / "cluster-start.sh"

needs_bash = pytest.mark.skipif(
    os.name == "nt", reason="scripts/k8s/cluster-start.sh is a bash script"
)


def _make_stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


_RESET_ERROR = (
    "Unable to connect to the server: dial tcp 127.0.0.1:52341: "
    "connect: connection reset by peer"
)
_OTHER_ERROR = "Unable to connect to the server: some other unrelated kubectl error"


def _stub_path(
    tmp_path: Path, *, fail_count: int, error_message: str = _RESET_ERROR
) -> tuple[Path, Path]:
    """bin_dir has k3d/docker/kubectl stubs that let cluster-start.sh reach the "wait for nodes
    Ready" step cleanly. The `kubectl wait --for=condition=Ready nodes ...` call fails with
    `error_message` the first `fail_count` times it is invoked, then succeeds. Returns
    (bin_dir, log_file) — log_file records every docker/kubectl invocation, in order."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log_file = tmp_path / "invocations.log"
    log_file.write_text("", encoding="utf-8")
    counter_file = tmp_path / "wait-calls.count"
    counter_file.write_text("0", encoding="utf-8")

    _make_stub(
        bin_dir,
        "k3d",
        f"""echo "k3d $*" >> "{log_file}"
case "$1 $2" in
  "cluster list") exit 0 ;;   # cluster already exists -> start branch
  "cluster start")
    echo "INFO Started cluster 'secrag'"
    exit 0 ;;
  *) exit 0 ;;
esac
""",
    )
    _make_stub(
        bin_dir,
        "docker",
        f"""echo "docker $*" >> "{log_file}"
case "$1" in
  info) exit 0 ;;
  inspect) exit 1 ;;   # no stale tools-helper container to clean up
  restart) exit 0 ;;
  *) exit 0 ;;
esac
""",
    )
    _make_stub(
        bin_dir,
        "kubectl",
        f"""echo "kubectl $*" >> "{log_file}"
case "$*" in
  "wait --for=condition=Ready nodes --all --timeout=180s")
    n=$(($(cat "{counter_file}") + 1))
    echo "$n" > "{counter_file}"
    if [ "$n" -le {fail_count} ]; then
      echo "{error_message}" >&2
      exit 1
    fi
    echo "node/k3d-secrag-server-0 condition met"
    exit 0
    ;;
  *) exit 0 ;;
esac
""",
    )
    return bin_dir, log_file


def _run(bin_dir: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    return subprocess.run(
        ["bash", str(CLUSTER_START)],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        check=False,
        stdin=subprocess.DEVNULL,
    )


@pytest.fixture(autouse=True)
def _require_script() -> None:
    assert CLUSTER_START.exists(), f"{CLUSTER_START} does not exist"


@needs_bash
def test_happy_path_never_restarts_the_serverlb(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, fail_count=0)
    result = _run(bin_dir)
    assert result.returncode == 0, result.stdout + result.stderr
    log = log_file.read_text(encoding="utf-8")
    assert not any(
        line.startswith("docker restart") for line in log.splitlines()
    ), f"a clean API check must never restart the serverlb, got:\n{log}"


@needs_bash
def test_connection_reset_restarts_the_serverlb_once_and_recovers(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, fail_count=1)
    result = _run(bin_dir)
    assert result.returncode == 0, result.stdout + result.stderr
    log = log_file.read_text(encoding="utf-8")
    restarts = [line for line in log.splitlines() if line.startswith("docker restart")]
    assert len(restarts) == 1, f"expected exactly one serverlb restart, got:\n{log}"
    assert "k3d-secrag-serverlb" in restarts[0], restarts[0]
    wait_calls = [
        line
        for line in log.splitlines()
        if line == "kubectl wait --for=condition=Ready nodes --all --timeout=180s"
    ]
    assert len(wait_calls) == 2, f"expected the wait to be retried exactly once, got:\n{log}"


@needs_bash
def test_still_reset_after_the_restart_fails_bounded_not_looping(tmp_path: Path) -> None:
    # fail_count larger than the number of calls cluster-start.sh will ever make (bounded to
    # exactly one retry) -- both the original and the retried `kubectl wait` fail.
    bin_dir, log_file = _stub_path(tmp_path, fail_count=99)
    result = _run(bin_dir)
    assert result.returncode != 0
    log = log_file.read_text(encoding="utf-8")
    restarts = [line for line in log.splitlines() if line.startswith("docker restart")]
    assert len(restarts) == 1, f"must restart the serverlb at most once (bounded), got:\n{log}"
    wait_calls = [
        line
        for line in log.splitlines()
        if line == "kubectl wait --for=condition=Ready nodes --all --timeout=180s"
    ]
    assert len(wait_calls) == 2, f"must not retry more than once (bounded), got:\n{log}"


@needs_bash
def test_an_unrelated_kubectl_error_never_triggers_a_serverlb_restart(tmp_path: Path) -> None:
    bin_dir, log_file = _stub_path(tmp_path, fail_count=1, error_message=_OTHER_ERROR)
    result = _run(bin_dir)
    assert result.returncode != 0
    log = log_file.read_text(encoding="utf-8")
    assert not any(
        line.startswith("docker restart") for line in log.splitlines()
    ), f"only a connection reset/refused must trigger the serverlb restart, got:\n{log}"
    assert "some other unrelated kubectl error" in result.stderr + result.stdout
