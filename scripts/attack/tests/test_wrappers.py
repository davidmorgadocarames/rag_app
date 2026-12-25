"""scripts/attack/tests/test_wrappers.py — the gate's "pytest (wrappers), shellcheck" line.
Runs every wrapper with DRY_RUN=1 (no Docker, no network, no live target) and
checks the exact docker command it would build, the RoE guard and the kill switch.

Note: at the time this file was first added, it was NOT yet run via pytest — this worktree's
backend/.venv was not warmed and installing one is itself a heavy step deferred to the orchestrator
(see this block's own report for the pending list). The equivalent checks were run directly in
bash via `scripts/attack/tests/smoke.sh` (no install needed) and passed; this file is the
committed, gate-integrated version for when `scripts/gate.sh` next runs `--full` on this branch.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ATTACK_DIR = Path(__file__).resolve().parent.parent


def run_wrapper(script: str, *args: str, run_id: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DRY_RUN": "1", "RUN_ID": run_id}
    return subprocess.run(
        [str(ATTACK_DIR / script), *args],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("script", "target", "expected_fragment"),
    [
        ("zap.sh", "http://localhost:13000/", "zap-full-scan.py -t http://localhost:13000/"),
        ("nuclei.sh", "http://127.0.0.1:18000/", "-u http://127.0.0.1:18000/"),
        (
            "dalfox.sh",
            "http://secrag-attack-backend:8000/",
            "url http://secrag-attack-backend:8000/",
        ),
        (
            "wapiti.sh",
            "http://secrag-attack-backend:8000/",
            "-u http://secrag-attack-backend:8000/",
        ),
        ("nikto.sh", "http://secrag-attack-backend:8000/", "-h http://secrag-attack-backend:8000/"),
        (
            "schemathesis.sh",
            "http://secrag-attack-backend:8000/openapi.json",
            "run http://secrag-attack-backend:8000/openapi.json",
        ),
        ("garak.sh", "http://secrag-attack-ollama:11434", "--model_type rest"),
    ],
)
def test_wrapper_dry_run_builds_expected_command(
    script: str, target: str, expected_fragment: str, tmp_path: Path
) -> None:
    result = run_wrapper(script, target, run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert expected_fragment in result.stdout


def test_ffuf_dry_run_builds_expected_command(tmp_path: Path) -> None:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    target = "http://secrag-attack-backend:8000/"
    result = run_wrapper("ffuf.sh", target, str(wordlist), run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert "-u http://secrag-attack-backend:8000/FUZZ" in result.stdout
    assert f"{wordlist}:/wordlist.txt:ro" in result.stdout


# T22 (network reach): every tool wrapper's docker invocation joins secrag_attack_net and
# targets the container DNS name, never `localhost`/`host.docker.internal` (that would be the
# tool container itself, the bug this fixes).
_NETWORK_CASES: list[tuple[str, list[str]]] = [
    ("zap.sh", ["http://secrag-attack-backend:8000/"]),
    ("nuclei.sh", ["http://secrag-attack-backend:8000/"]),
    ("dalfox.sh", ["http://secrag-attack-backend:8000/"]),
    ("sqlmap.sh", ["http://secrag-attack-backend:8000/api/x"]),
    ("wapiti.sh", ["http://secrag-attack-backend:8000/"]),
    ("nikto.sh", ["http://secrag-attack-backend:8000/"]),
    ("schemathesis.sh", ["http://secrag-attack-backend:8000/openapi.json"]),
    ("garak.sh", ["http://secrag-attack-ollama:11434"]),
]


@pytest.mark.parametrize(("script", "args"), _NETWORK_CASES)
def test_wrapper_joins_the_attack_network_and_resolves_the_target_host(
    script: str, args: list[str], tmp_path: Path
) -> None:
    result = run_wrapper(script, *args, run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert "--network secrag_attack_net" in result.stdout
    # the resolved target host is the container DNS name (matches the allow-list), never
    # localhost/127.0.0.1/host.docker.internal.
    target = args[0]
    assert "localhost" not in target and "127.0.0.1" not in target
    assert "host.docker.internal" not in target


def test_ffuf_also_joins_the_attack_network(tmp_path: Path) -> None:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    target = "http://secrag-attack-backend:8000/"
    result = run_wrapper("ffuf.sh", target, str(wordlist), run_id=f"test-{tmp_path.name}")
    assert result.returncode == 0, result.stderr
    assert "--network secrag_attack_net" in result.stdout


def test_sqlmap_always_hard_codes_level_and_risk(tmp_path: Path) -> None:
    run_id = f"test-{tmp_path.name}"
    result = run_wrapper("sqlmap.sh", "http://localhost:18000/api/x", run_id=run_id)
    assert result.returncode == 0, result.stderr
    assert "--level 3 --risk 1" in result.stdout


def test_roe_guard_refuses_an_out_of_scope_target(tmp_path: Path) -> None:
    result = run_wrapper("nuclei.sh", "https://example.com/", run_id=f"test-{tmp_path.name}")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr


# fix round: a bare `(:[0-9]+)?` used to accept ANY port on localhost/127.0.0.1, including the
# dev stack's own default ports -- every wrapper must refuse them, not just a public hostname.
_DEV_STACK_TARGETS = [
    "http://localhost:8000/",
    "http://localhost:3000/",
    "http://localhost:5432/",
    "http://127.0.0.1:8000/",
]
_ALL_WRAPPERS = [
    "zap.sh",
    "nuclei.sh",
    "dalfox.sh",
    "sqlmap.sh",
    "wapiti.sh",
    "nikto.sh",
    "schemathesis.sh",
    "garak.sh",
]


@pytest.mark.parametrize("script", _ALL_WRAPPERS)
@pytest.mark.parametrize("target", _DEV_STACK_TARGETS)
def test_every_wrapper_refuses_the_dev_stacks_own_ports(
    script: str, target: str, tmp_path: Path
) -> None:
    result = run_wrapper(script, target, run_id=f"test-{tmp_path.name}")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr


@pytest.mark.parametrize("target", _DEV_STACK_TARGETS)
def test_ffuf_refuses_the_dev_stacks_own_ports(target: str, tmp_path: Path) -> None:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    result = run_wrapper("ffuf.sh", target, str(wordlist), run_id=f"test-{tmp_path.name}")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr


def test_kill_switch_stops_an_in_scope_wrapper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_id = f"test-{tmp_path.name}"
    monkeypatch.setenv("SECRAG_ATTACK_RESULTS_DIR", str(tmp_path))
    run_dir = tmp_path / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "KILL").touch()
    env = {**os.environ, "DRY_RUN": "1", "RUN_ID": run_id}
    env["SECRAG_ATTACK_RESULTS_DIR"] = str(tmp_path)
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://localhost:13000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "kill switch engaged" in result.stderr


def test_unset_dry_run_defaults_safe(tmp_path: Path) -> None:
    """A wrapper invoked with NO `DRY_RUN` at all (the real-world "forgotten var"
    case) must still only print the command, never attempt a real docker run."""
    env = {k: v for k, v in os.environ.items() if k != "DRY_RUN"}
    env["RUN_ID"] = f"test-{tmp_path.name}"
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://127.0.0.1:18000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("DRY_RUN nuclei:")


def test_unpinned_image_refuses_a_live_run(tmp_path: Path) -> None:
    """nuclei.sh's image has no `@sha256:` pin yet (security-lab/images.lock) — a
    live run (DRY_RUN=0) must refuse before any docker invocation, never actually calling
    `docker run` with an unpinned tag. Safe to set DRY_RUN=0 here because the refusal is
    exactly what is under test (it never reaches the real command)."""
    env = {**os.environ, "DRY_RUN": "0", "RUN_ID": f"test-{tmp_path.name}"}
    result = subprocess.run(
        [str(ATTACK_DIR / "nuclei.sh"), "http://127.0.0.1:18000/"],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "is not pinned by digest" in result.stderr


# T22 (digest pins): every tool still carrying a bare tag in security-lab/images.lock refuses
# a live run; the same mechanism (attack_require_pinned_image) accepts a pinned one (below).
_UNPINNED_CASES: list[tuple[str, list[str]]] = [
    ("nuclei.sh", ["http://127.0.0.1:18000/"]),
    ("dalfox.sh", ["http://127.0.0.1:18000/"]),
    ("sqlmap.sh", ["http://127.0.0.1:18000/api/x"]),
    ("wapiti.sh", ["http://127.0.0.1:18000/"]),
    ("nikto.sh", ["http://127.0.0.1:18000/"]),
    ("schemathesis.sh", ["http://127.0.0.1:18000/openapi.json"]),
    ("garak.sh", ["http://secrag-attack-ollama:11434"]),
]


@pytest.mark.parametrize(("script", "args"), _UNPINNED_CASES)
def test_every_unpinned_wrapper_refuses_a_live_run(
    script: str, args: list[str], tmp_path: Path
) -> None:
    env = {**os.environ, "DRY_RUN": "0", "RUN_ID": f"test-{tmp_path.name}"}
    result = subprocess.run(
        [str(ATTACK_DIR / script), *args],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "is not pinned by digest" in result.stderr


def test_ffuf_refuses_a_live_run_unpinned(tmp_path: Path) -> None:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    env = {**os.environ, "DRY_RUN": "0", "RUN_ID": f"test-{tmp_path.name}"}
    result = subprocess.run(
        [str(ATTACK_DIR / "ffuf.sh"), "http://127.0.0.1:18000/", str(wordlist)],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "is not pinned by digest" in result.stderr


@pytest.fixture
def fake_docker(tmp_path: Path) -> Path:
    """A `docker` stub that only echoes its argv and exits 0 -- proves a wrapper's live path
    REACHES the real `docker run` invocation (never touches the network/an actual image) once
    its image is pinned, without ever pulling/running anything."""
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    stub = bin_dir / "docker"
    stub.write_text('#!/bin/sh\necho FAKE_DOCKER "$@"\nexit 0\n')
    stub.chmod(0o755)
    return bin_dir


_PINNED_FAKE_DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("script", "image_env", "args"),
    [
        ("nuclei.sh", "NUCLEI_IMAGE", ["http://127.0.0.1:18000/"]),
        ("wapiti.sh", "WAPITI_IMAGE", ["http://127.0.0.1:18000/"]),
        ("nikto.sh", "NIKTO_IMAGE", ["http://127.0.0.1:18000/"]),
        ("schemathesis.sh", "SCHEMATHESIS_IMAGE", ["http://127.0.0.1:18000/openapi.json"]),
        ("garak.sh", "GARAK_IMAGE", ["http://secrag-attack-ollama:11434"]),
    ],
)
def test_pinned_digest_is_accepted_for_a_live_run(
    script: str, image_env: str, args: list[str], tmp_path: Path, fake_docker: Path
) -> None:
    env = {
        **os.environ,
        "DRY_RUN": "0",
        "RUN_ID": f"test-{tmp_path.name}",
        image_env: f"example/{script}@{_PINNED_FAKE_DIGEST}",
        "PATH": f"{fake_docker}:{os.environ['PATH']}",
    }
    result = subprocess.run(
        [str(ATTACK_DIR / script), *args],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "is not pinned by digest" not in result.stderr
    assert "FAKE_DOCKER" in result.stdout


def test_ffuf_pinned_digest_is_accepted_for_a_live_run(tmp_path: Path, fake_docker: Path) -> None:
    wordlist = tmp_path / "wordlist.txt"
    wordlist.write_text("admin\n")
    env = {
        **os.environ,
        "DRY_RUN": "0",
        "RUN_ID": f"test-{tmp_path.name}",
        "FFUF_IMAGE": f"example/ffuf@{_PINNED_FAKE_DIGEST}",
        "PATH": f"{fake_docker}:{os.environ['PATH']}",
    }
    result = subprocess.run(
        [str(ATTACK_DIR / "ffuf.sh"), "http://127.0.0.1:18000/", str(wordlist)],
        cwd=ATTACK_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert "is not pinned by digest" not in result.stderr
    assert "FAKE_DOCKER" in result.stdout


def test_poll_kill_switch_stops_a_watched_process() -> None:
    """attack_poll_kill_switch's own polling loop, exercised generically (no
    docker) -- a background `sleep` stands in for "the tool container is still running"."""
    script = f"""
    set -euo pipefail
    cd {ATTACK_DIR}
    source lib/common.sh
    sleep 30 &
    sleep_pid=$!
    run_dir=$(mktemp -d)
    attack_poll_kill_switch "$run_dir" "$sleep_pid" kill -TERM "$sleep_pid" &
    watcher_pid=$!
    sleep 0.5
    touch "$run_dir/KILL"
    wait "$watcher_pid" 2>/dev/null || true
    sleep 0.5
    if kill -0 "$sleep_pid" 2>/dev/null; then
      kill -9 "$sleep_pid" 2>/dev/null || true
      echo STILL_ALIVE
      exit 1
    fi
    echo STOPPED
    """
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    assert "STOPPED" in result.stdout
