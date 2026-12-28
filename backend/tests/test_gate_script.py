"""scripts/gate.sh behaviour that protects the gate itself (DA-B-1, DA-B-2, DA-B-4, DA-B-9).

The script is copied into a throwaway git repository, so these tests never touch the real
clone's configuration, hooks or venv.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from rag_app.devtools import ollama_digest, venv_sync

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE = REPO_ROOT / "scripts" / "gate.sh"
GATE_CACHE = REPO_ROOT / "scripts" / "gate_cache.py"

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)


def _node_meets_floor() -> bool:
    """True iff the `node` on PATH meets step_frontend's own toolchain floor (22.x >=
    22.13). CI's "Backend" job (this test file's own job) never pins a node version via
    actions/setup-node -- only the "Frontend" and "Gate cheap checks" jobs do -- so the
    runner's DEFAULT node (observed: 24.x) does not meet it (F16/F51 class: a test that
    shells out to a tool needs a skip/guard for a CI job that lacks it, never a weaker
    assertion)."""
    node = shutil.which("node")
    if node is None:
        return False
    try:
        out = subprocess.run(
            [node, "--version"], capture_output=True, text=True, timeout=10
        ).stdout.strip()
        major_str, minor_str = out.lstrip("v").split(".")[:2]
        major, minor = int(major_str), int(minor_str)
    except Exception:
        return False
    return major == 22 and minor >= 13


needs_node_floor = pytest.mark.skipif(
    not _node_meets_floor(), reason="needs node 22.x >= 22.13 (step_frontend's own toolchain floor)"
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _make_repo(tmp_path: Path, hooks_path: str | None = ".githooks") -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".githooks").mkdir()
    shutil.copy(GATE, repo / "scripts" / "gate.sh")
    hook = repo / ".githooks" / "pre-push"
    hook.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    tool = repo / "tool"  # a script without .sh, found by its shebang
    tool.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    for path in (repo / "scripts" / "gate.sh", hook, tool):
        path.chmod(0o755)
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    if hooks_path:
        _git(repo, "config", "core.hooksPath", hooks_path)
    return repo


def _gate_env(repo: Path, **env: str) -> dict[str, str]:
    # Drop what an enclosing gate run exports (GATE_MAIN_ROOT, GATE_VENV, GATE_MODE, …) so
    # the copy checks only the throwaway repository. XDG_RUNTIME_DIR is dropped too
    # (T13.14.4): gate.sh's global lock default is now fixed at $HOME/.cache/secrag/gate.lock
    # (T13.20.8, no XDG_RUNTIME_DIR fallback), but the scratch HOME below already isolates
    # that -- this drop is kept as defence in depth against a future reintroduction of an
    # XDG_RUNTIME_DIR-based default leaking the real ambient session value into a test.
    base = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GATE_")
        and k not in {"GITHUB_ACTIONS", "GIT_DIR", "GIT_WORK_TREE", "XDG_RUNTIME_DIR"}
    }
    # DA-E-1: every call gets its own scratch HOME by default, so gate.sh's default
    # GATE_LOG_DIR=$HOME/secrag-gate-logs (T11c.E1) never writes a test-generated log into
    # the REAL ~/secrag-gate-logs -- which also holds the orchestrator's own promotion
    # evidence. A test that exercises the logging behaviour itself passes its own HOME (or
    # GATE_LOG_DIR) in **env, which wins (dict union below keeps the last value).
    scratch_home = {"HOME": str(repo.parent / "scratch-home")}
    return {**base, "GATE_VENV": str(repo / "no-venv"), **scratch_home, **env}


def _gate(repo: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), *args],
        cwd=repo,
        env=_gate_env(repo, **env),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _resolve_seed_files(repo: Path, head: str, **env: str) -> subprocess.CompletedProcess[str]:
    """F31: exercises resolve_seed_files() via gate.sh's own --resolve-seed-files test-only
    re-entrant entry point -- plain files on disk, no Docker/DB/lock/log needed."""
    return subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--resolve-seed-files", head],
        cwd=repo,
        env=_gate_env(repo, **env),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _shell(repo: Path, script: str, **env: str) -> subprocess.CompletedProcess[str]:
    """Runs a raw shell snippet (not a fixed argv) so a test can wrap `scripts/gate.sh` in a
    manual `&`, `nohup … &` or `( … & )` the same way a human/agent would from a terminal --
    the thing F24 is about. Uses the same scratch HOME/env isolation as _gate()."""
    return subprocess.run(
        ["bash", "-c", script],
        cwd=repo,
        env=_gate_env(repo, **env),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _gate_popen(repo: Path, *args: str, **env: str) -> subprocess.Popen[str]:
    # new_session=True (setsid): the process and anything it forks (e.g. the test-only
    # GATE_LOCK_TEST_SLEEP `sleep`) share ONE process group, so a test can release the lock
    # deterministically with a single killpg instead of racing a lone `kill -9 <pid>`
    # against a still-running forked child that inherited a copy of the lock fd.
    return subprocess.Popen(
        ["bash", str(repo / "scripts" / "gate.sh"), *args],
        cwd=repo,
        env=_gate_env(repo, **env),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )


@needs_tools
def test_git_modes_passes_with_active_hook_and_executable_scripts(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--only", "git-modes")
    assert proc.returncode == 0, proc.stdout
    assert "3 tracked scripts" in proc.stdout
    assert "pre-push hook active" in proc.stdout


@needs_tools
def test_git_modes_fails_when_the_hook_is_not_active(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path, hooks_path=None), "--only", "git-modes")
    assert proc.returncode == 1
    assert "core.hooksPath is 'unset'" in proc.stdout


@needs_tools
def test_git_modes_fails_when_the_hook_lost_its_exec_bit_on_disk(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    (repo / ".githooks" / "pre-push").chmod(0o644)  # what a UNC write does
    proc = _gate(repo, "--only", "git-modes")
    assert proc.returncode == 1
    assert "not executable on disk" in proc.stdout
    assert "git ignores it silently" in proc.stdout


@needs_tools
def test_git_modes_fails_on_a_non_executable_script_in_the_index(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    _git(repo, "update-index", "--chmod=-x", "tool")
    proc = _gate(repo, "--only", "git-modes")
    assert proc.returncode == 1
    assert "not 100755 in git" in proc.stdout and "tool" in proc.stdout


@needs_tools
def test_git_modes_in_ci_skips_only_the_hook_activation(tmp_path: Path) -> None:
    proc = _gate(
        _make_repo(tmp_path, hooks_path=None), "--only", "git-modes", GITHUB_ACTIONS="true"
    )
    assert proc.returncode == 0, proc.stdout
    assert "not applicable in CI" in proc.stdout


@needs_tools
def test_only_with_missing_tooling_fails_instead_of_skipping(tmp_path: Path) -> None:
    """DA-B-2: a step named in --only never passes without running."""
    proc = _gate(_make_repo(tmp_path), "--only", "gitleaks")
    assert proc.returncode == 1
    assert "FAIL (missing tooling under --only)" in proc.stdout
    assert "GATE: FAIL" in proc.stdout


@needs_tools
def test_pinned_deps_passes_on_a_hash_locked_lock_file(tmp_path: Path) -> None:
    """DEBT-008: a hash-locked pin spans several lines ("name==version \\" then indented
    "--hash=sha256:…" continuation lines) — the old step_pinned-deps only skipped a line
    whose FIRST character was literally "-", so an indented "--hash=…" line (and the
    trailing backslash on the pin line itself) looked like an unpinned "pkg" name."""
    repo = _make_repo(tmp_path)
    (repo / "backend").mkdir()
    (repo / "backend" / "requirements.lock.txt").write_text(
        "# header comment\n"
        "-c requirements.txt\n"
        "torch==2.14.0+cpu \\\n"
        "    --hash=sha256:aaaa \\\n"
        "    --hash=sha256:bbbb\n"
        "    # via -r requirements-torch.txt\n"
        "plainpkg==1.0.0\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    proc = _gate(repo, "--only", "pinned-deps")
    assert proc.returncode == 0, proc.stdout
    assert "unpinned" not in proc.stdout


@needs_tools
def test_pinned_deps_still_catches_a_genuinely_unpinned_dependency(tmp_path: Path) -> None:
    """Regression guard for the fix above: a real unpinned line must still fail."""
    repo = _make_repo(tmp_path)
    (repo / "backend").mkdir()
    (repo / "backend" / "requirements.lock.txt").write_text(
        "torch==2.14.0+cpu \\\n    --hash=sha256:aaaa\nunpinned-pkg\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    proc = _gate(repo, "--only", "pinned-deps")
    assert proc.returncode == 1
    assert "unpinned-pkg" in proc.stdout


@needs_tools
def test_only_fails_in_the_main_tree_when_the_venv_drifted_from_the_pins(tmp_path: Path) -> None:
    """DA-B2-2: `--only <step>` without the venv step must not pass on a drifted venv."""
    repo = _make_repo(tmp_path)
    fake_python = repo / "backend" / ".venv" / "bin" / "python"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")  # venv_sync: drift
    fake_python.chmod(0o755)
    # No GATE_VENV: the gate resolves the main tree's venv (the fake one above). HOME is
    # still scratch (and XDG_RUNTIME_DIR dropped) so the lock/log dirs stay out of the
    # real ~/.cache and ~/secrag-gate-logs (DA-E-1 / T13.14.4), even though this test calls
    # subprocess.run directly instead of the _gate() helper.
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GATE_")
        and k not in {"GITHUB_ACTIONS", "GIT_DIR", "GIT_WORK_TREE", "XDG_RUNTIME_DIR"}
    }
    env["HOME"] = str(tmp_path / "scratch-home")
    proc = subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--only", "git-modes"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    assert "does not match this tree's pins" in proc.stdout
    assert "GATE: FAIL" in proc.stdout


@needs_tools
def test_a_normal_gate_call_never_touches_the_real_home_log_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-E-1: every other test in this file calls _gate() without passing HOME/GATE_LOG_DIR
    -- they must never write into the real ~/secrag-gate-logs just because the enclosing
    pytest process's own HOME leaked through. Simulates that real HOME with a sentinel dir
    standing in for it and asserts _gate() never touches it."""
    pretend_real_home = tmp_path / "pretend-real-home"
    sentinel = pretend_real_home / "secrag-gate-logs"
    sentinel.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(pretend_real_home))
    proc = _gate(_make_repo(tmp_path), "--only", "git-modes")
    assert proc.returncode == 0, proc.stdout
    assert list(sentinel.iterdir()) == []  # untouched: no gate-*.log landed here


@needs_tools
def test_a_real_run_logs_outside_tmp_under_home_by_default(tmp_path: Path) -> None:
    """C8c / T11c.E1: evidence must survive a WSL stop (/tmp is tmpfs); it never lives there."""
    repo = _make_repo(tmp_path)
    home = tmp_path / "home"
    proc = _gate(repo, "--only", "git-modes", HOME=str(home))
    assert proc.returncode == 0, proc.stdout
    assert "GATE: PASS" in proc.stdout  # still printed to the terminal, not only to the file
    log_dir = home / "secrag-gate-logs"
    logs = list(log_dir.glob("gate-*.log"))
    assert len(logs) == 1, logs
    # The default is derived from HOME, never a literal /tmp path (which is tmpfs under WSL).
    assert str(logs[0]).startswith(str(home))
    content = logs[0].read_text(encoding="utf-8")
    assert "GATE: PASS" in content
    assert f"gate log: {logs[0]}" in proc.stderr


@needs_tools
def test_the_log_dir_and_file_are_private(tmp_path: Path) -> None:
    """DA-E-2: the directory is 0700 and every log file 0600, even though $HOME (and
    anything under it) may default to the much looser 0755/0644 a plain mkdir/touch would
    use -- a local umask, not the caller's, decides this."""
    repo = _make_repo(tmp_path)
    home = tmp_path / "home"
    proc = _gate(repo, "--only", "git-modes", HOME=str(home))
    assert proc.returncode == 0, proc.stdout
    log_dir = home / "secrag-gate-logs"
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700
    logs = list(log_dir.glob("gate-*.log"))
    assert len(logs) == 1, logs
    assert stat.S_IMODE(logs[0].stat().st_mode) == 0o600


@needs_tools
def test_a_pre_existing_looser_log_dir_is_tightened(tmp_path: Path) -> None:
    """DA-E-2: a directory from before this check existed (or created some other way) is
    tightened on the very next run, not left at whatever it had."""
    repo = _make_repo(tmp_path)
    home = tmp_path / "home"
    log_dir = home / "secrag-gate-logs"
    log_dir.mkdir(parents=True)
    log_dir.chmod(0o755)
    proc = _gate(repo, "--only", "git-modes", HOME=str(home))
    assert proc.returncode == 0, proc.stdout
    assert stat.S_IMODE(log_dir.stat().st_mode) == 0o700


@needs_tools
def test_gate_log_dir_is_configurable(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    home = tmp_path / "home"
    custom = tmp_path / "custom-gate-logs"
    # T13.14.4: the global lock also defaults under $HOME (GATE_LOCK_DIR) -- overridden here
    # too, like GATE_LOG_DIR, so this test still proves HOME itself is never touched when
    # every HOME-derived default is overridden.
    proc = _gate(
        repo,
        "--only",
        "git-modes",
        HOME=str(home),
        GATE_LOG_DIR=str(custom),
        GATE_LOCK_FILE=str(tmp_path / "gate.lock"),
    )
    assert proc.returncode == 0, proc.stdout
    assert not home.exists()  # the default directory is never created when overridden
    assert list(custom.glob("gate-*.log"))


@needs_tools
def test_informational_flags_never_open_a_log_file(tmp_path: Path) -> None:
    """--list is not a gate run: it must not leave a log file (or create the directory)."""
    repo = _make_repo(tmp_path)
    home = tmp_path / "home"
    proc = _gate(repo, "--list", HOME=str(home))
    assert proc.returncode == 0, proc.stdout
    assert not (home / "secrag-gate-logs").exists()


@needs_tools
def test_list_includes_the_12a_e_steps_as_stack_only_not_fast(tmp_path: Path) -> None:
    """T12.2.5/T12.2.6 (E9): `security-headers`/`zap-baseline` need the running
    frontend+backend (the gate stack), so they must never show up in `--fast`'s step set --
    only `--only`/`--full`. `--list`'s own output is the single source of truth for "which
    steps exist and what they need" (no separate step-name list to drift)."""
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stdout
    lines = {
        line.split()[0]: line.split()[1] for line in proc.stdout.splitlines() if line.split()[:1]
    }
    for name in ("security-headers", "zap-baseline"):
        assert name in lines, f"{name} missing from --list"
        assert (
            lines[name] != "-"
        ), f"{name} must need the gate stack (not '-', or it would run in --fast)"


@needs_tools
def test_erasure_scale_and_latency_stay_in_only_and_full_unaffected_by_the_timing_mode(
    tmp_path: Path,
) -> None:
    """The new `--timing`/`--no-timing` modes (backend/tests/test_gate_timing_lane.py has
    their own dedicated coverage) must not change `erasure-scale`/`latency`'s pre-existing
    identity as ordinary STEP_TABLE entries -- plain `--only` still dispatches them
    directly, and `--list` still carries both (needing the gate DB/seed, same as before)."""
    repo = _make_repo(tmp_path)
    only = _gate(repo, "--only", "erasure-scale,latency,not-a-real-step")
    assert only.returncode == 2, only.stdout
    assert "unknown step: not-a-real-step" in only.stdout + only.stderr

    listed = _gate(repo, "--list")
    lines = {
        line.split()[0]: line.split()[1] for line in listed.stdout.splitlines() if line.split()[:1]
    }
    assert lines.get("erasure-scale") == "db"
    assert lines.get("latency") == "seed"


@needs_tools
def test_only_security_headers_and_zap_baseline_are_unknown_in_a_repo_without_the_app(
    tmp_path: Path,
) -> None:
    """A cheap, no-stack-needed sanity check that both new steps are real, dispatchable step
    names (is_step), the same way every other step name is validated by --only."""
    proc = _gate(_make_repo(tmp_path), "--only", "security-headers,zap-baseline,not-a-real-step")
    assert proc.returncode == 2, proc.stdout
    assert "unknown step: not-a-real-step" in proc.stdout + proc.stderr


# --- T16.1.7 `manifests` step + T16.1.8 `--k8s` mode ------------------------------------


@needs_tools
def test_manifests_is_a_fast_tier_step(tmp_path: Path) -> None:
    """T16.1.7: `manifests` needs no stack (kustomize/kubeconform/kube-linter only), so it
    must run in --fast (and therefore CI's cheap-checks job), not only --full/--only."""
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stdout
    lines = {
        line.split()[0]: line.split()[1] for line in proc.stdout.splitlines() if line.split()[:1]
    }
    assert lines.get("manifests") == "-", "manifests must be a stack-free (fast-tier) step"


def test_manifests_kubeconform_invocation_has_no_network_schema_location() -> None:
    """kubeconform used to resolve schemas over HTTPS (the tool's own default, plus
    `-ignore-missing-schemas` for the CRDs it had no schema for) -- a transient network
    failure there failed the step with no code change involved (CI, 2026-12-25/26, "failed
    downloading schema ... giving up after 3 attempt(s)"). Every `-schema-location` the
    `manifests` step's kubeconform invocation passes must now be a local path under
    deploy/k8s/schemas/ -- never an http(s):// URL -- and `-ignore-missing-schemas` must be
    gone (every kind the overlays render has a vendored schema; an unvendored future kind
    must FAIL the step, not silently skip). This test fails on the pre-fix smoke-16-1.sh,
    which had no `-schema-location` flag at all."""
    smoke = REPO_ROOT / "scripts" / "k8s" / "smoke-16-1.sh"
    text = smoke.read_text(encoding="utf-8")
    # The kubeconform invocation itself (not the surrounding comments, which legitimately
    # mention http(s) when explaining what used to happen).
    match = re.search(
        r"if kubeconform .*?\"\$out\" >\"\$tmp/\$overlay\.kubeconform\"", text, re.DOTALL
    )
    assert match, "could not find the kubeconform invocation in smoke-16-1.sh"
    invocation = match.group(0)
    assert "http://" not in invocation and "https://" not in invocation, (
        "the manifests step's kubeconform invocation must never reach the network: " + invocation
    )
    assert "-ignore-missing-schemas" not in invocation, (
        "an unvendored kind must FAIL the step, not be silently skipped: " + invocation
    )
    assert invocation.count("-schema-location") >= 2, (
        "expected at least one -schema-location for core kinds and one for CRDs: " + invocation
    )
    assert "deploy/k8s/schemas" in invocation or "SCHEMAS_DIR" in invocation


def test_vendored_schema_dirs_cover_every_kind_both_overlays_render() -> None:
    """The vendored schema set must stay in sync with what the overlays actually render --
    a future manifest edit that introduces a new kind with no vendored schema should be
    caught here, in a cheap no-cluster/no-kubeconform test, rather than only at gate time."""
    schemas_dir = REPO_ROOT / "deploy" / "k8s" / "schemas"
    assert (schemas_dir / "k8s").is_dir()
    assert (schemas_dir / "crds").is_dir()
    # The CRDs the local/aks overlays use today: SealedSecret, the Gateway API trio, CNPG's
    # Cluster/ScheduledBackup, and external-secrets.io's pair.
    expected_crds = {
        schemas_dir / "crds" / "bitnami.com" / "sealedsecret_v1alpha1.json",
        schemas_dir / "crds" / "gateway.networking.k8s.io" / "gateway_v1.json",
        schemas_dir / "crds" / "gateway.networking.k8s.io" / "gatewayclass_v1.json",
        schemas_dir / "crds" / "gateway.networking.k8s.io" / "httproute_v1.json",
        schemas_dir / "crds" / "postgresql.cnpg.io" / "cluster_v1.json",
        schemas_dir / "crds" / "postgresql.cnpg.io" / "scheduledbackup_v1.json",
        schemas_dir / "crds" / "external-secrets.io" / "externalsecret_v1.json",
        schemas_dir / "crds" / "external-secrets.io" / "secretstore_v1.json",
    }
    for path in expected_crds:
        assert path.is_file(), f"missing vendored CRD schema: {path}"
    expected_core = {
        "deployment-apps-v1.json",
        "cronjob-batch-v1.json",
        "job-batch-v1.json",
        "networkpolicy-networking-v1.json",
        "poddisruptionbudget-policy-v1.json",
        "clusterrole-rbac-v1.json",
        "clusterrolebinding-rbac-v1.json",
        "configmap-v1.json",
        "namespace-v1.json",
        "persistentvolumeclaim-v1.json",
        "service-v1.json",
        "serviceaccount-v1.json",
    }
    for name in expected_core:
        assert (schemas_dir / "k8s" / name).is_file(), f"missing vendored core schema: {name}"


@needs_tools
def test_manifests_step_passes_with_no_network_available(tmp_path: Path) -> None:
    """Proves the Done-when end to end: `gate.sh --only manifests` passes even when every
    HTTP(S) request would fail (an unreachable proxy for the subprocess only -- the test's
    own process keeps its network). Skipped when kubeconform/kustomize/kube-linter are not on
    PATH (same `needs_tools`-style gate as the rest of this toolchain's tests elsewhere in
    this file use their own stub/skip patterns for)."""
    if not (
        shutil.which("kustomize") and shutil.which("kubeconform") and shutil.which("kube-linter")
    ):
        pytest.skip("kustomize/kubeconform/kube-linter not installed")
    # Own, test-unique HOME (never the real $HOME) so this never shares the real global gate
    # lock/log dir with a concurrently running real gate invocation.
    env = _gate_env(
        REPO_ROOT,
        HOME=str(tmp_path / "scratch-home"),
        HTTPS_PROXY="http://127.0.0.1:1",
        HTTP_PROXY="http://127.0.0.1:1",
    )
    proc = subprocess.run(
        ["bash", str(GATE), "--only", "manifests"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def _load_close_objects():
    """Loads deploy/k8s/schemas/close_objects.py by file path (it is a private ops script,
    never installed as part of the backend package) so its close_objects() function can be
    unit-tested directly, without going through refresh.sh or a real CRD download."""
    import importlib.util

    path = REPO_ROOT / "deploy" / "k8s" / "schemas" / "close_objects.py"
    spec = importlib.util.spec_from_file_location("close_objects", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.close_objects


def test_close_objects_unit_behaviour_on_a_synthetic_schema() -> None:
    """Unit-level proof of close_objects()'s own behaviour (not just the 4 real vendored
    files, which happen to have no patternProperties/definitions today) -- nested objects
    get closed, an x-kubernetes-preserve-unknown-fields: true node is itself left open but
    its own declared sub-properties are still visited, an existing typed-map
    additionalProperties schema is left alone but its nested object schema is still closed,
    and patternProperties/definitions/$defs values are recursed into and closed."""
    close_objects = _load_close_objects()
    schema = {
        "type": "object",
        "properties": {
            "spec": {
                "type": "object",
                "properties": {
                    "nested": {"type": "object", "properties": {"x": {"type": "string"}}},
                    "preserved": {
                        "type": "object",
                        "x-kubernetes-preserve-unknown-fields": True,
                        "properties": {
                            "y": {"type": "object", "properties": {"q": {"type": "string"}}}
                        },
                    },
                    "mapLike": {
                        "type": "object",
                        "additionalProperties": {
                            "type": "object",
                            "properties": {"z": {"type": "string"}},
                        },
                    },
                    "withPattern": {
                        "type": "object",
                        "patternProperties": {
                            "^foo-": {"type": "object", "properties": {"w": {"type": "string"}}}
                        },
                    },
                    "list": {
                        "type": "array",
                        "items": {"type": "object", "properties": {"v": {"type": "string"}}},
                    },
                },
            },
        },
        "definitions": {
            "Thing": {"type": "object", "properties": {"u": {"type": "string"}}},
        },
    }

    close_objects(schema)

    spec_props = schema["properties"]["spec"]["properties"]
    assert schema["additionalProperties"] is False, "root object with properties must be closed"
    assert schema["properties"]["spec"]["additionalProperties"] is False
    assert (
        spec_props["nested"]["additionalProperties"] is False
    ), "a plain nested object must be closed"

    preserved = spec_props["preserved"]
    assert (
        "additionalProperties" not in preserved
    ), "x-kubernetes-preserve-unknown-fields: true must be left open, never closed"
    assert (
        preserved["properties"]["y"]["additionalProperties"] is False
    ), "a preserve-unknown-fields node's OWN declared sub-properties must still be closed"

    map_like = spec_props["mapLike"]
    # A typed-map additionalProperties schema (not plain `false`) must be left as a schema,
    # never overwritten -- but its own nested object schema must still get closed.
    assert map_like["additionalProperties"] == {
        "type": "object",
        "properties": {"z": {"type": "string"}},
        "additionalProperties": False,
    }

    pattern_schema = spec_props["withPattern"]["patternProperties"]["^foo-"]
    assert (
        pattern_schema["additionalProperties"] is False
    ), "a patternProperties value must be recursed into and closed"
    assert (
        "additionalProperties" not in spec_props["withPattern"]
    ), "withPattern itself has no 'properties' key, so it must not get additionalProperties"

    assert (
        spec_props["list"]["items"]["additionalProperties"] is False
    ), "array items must be recursed into"
    assert (
        schema["definitions"]["Thing"]["additionalProperties"] is False
    ), "definitions/$defs entries must be recursed into and closed"


def test_every_vendored_crd_schema_closes_its_object_sub_schemas() -> None:
    """A raw CustomResourceDefinition's openAPIV3Schema has no `additionalProperties: false`
    anywhere by itself (the Kubernetes apiserver already prunes unknown fields, so the CRD
    YAML never needs to say so) -- without it, kubeconform's own `-strict` has nothing to
    reject an unknown field WITH. Every vendored CRD schema (whichever upstream it came
    from) must have at least one `additionalProperties: false`, static/no-tool check."""
    crds_dir = REPO_ROOT / "deploy" / "k8s" / "schemas" / "crds"
    schema_files = sorted(crds_dir.glob("*/*.json"))
    assert len(schema_files) >= 8, f"expected at least 8 vendored CRD schemas, found {schema_files}"
    for path in schema_files:
        text = path.read_text(encoding="utf-8")
        assert '"additionalProperties": false' in text, (
            f"{path.relative_to(REPO_ROOT)} has no additionalProperties: false anywhere -- "
            "kubeconform -strict cannot reject an unknown field on this CRD"
        )


# Minimal valid/bogus-extra-field fixtures for every CRD kind this block's refresh.sh
# fetches straight from its own project (not a third-party catalog that already applies the
# openapi2jsonschema strict conversion itself) -- these are exactly the 4 kinds whose
# fetch_crd_schema() extraction needed its own additionalProperties: false post-processing.
_CRD_STRICT_FIXTURES: dict[str, tuple[str, str]] = {
    "SealedSecret": (
        "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  encryptedData:\n    foo: AAAA\n",
        "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  encryptedData:\n    foo: AAAA\n"
        "  totallyBogusField: x\n",
    ),
    "Gateway": (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  gatewayClassName: envoy\n  listeners:\n"
        "  - name: http\n    port: 80\n    protocol: HTTP\n",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  gatewayClassName: envoy\n  listeners:\n"
        "  - name: http\n    port: 80\n    protocol: HTTP\n  totallyBogusField: x\n",
    ),
    "GatewayClass": (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata:\n"
        "  name: t\nspec:\n  controllerName: gateway.envoyproxy.io/gatewayclass-controller\n",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata:\n"
        "  name: t\nspec:\n  controllerName: gateway.envoyproxy.io/gatewayclass-controller\n"
        "  totallyBogusField: x\n",
    ),
    "HTTPRoute": (
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  parentRefs:\n  - name: gw\n  rules:\n"
        "  - backendRefs:\n    - name: frontend\n      port: 3000\n",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: t\n"
        "  namespace: secrag\nspec:\n  parentRefs:\n  - name: gw\n  rules:\n"
        "  - backendRefs:\n    - name: frontend\n      port: 3000\n"
        "  totallyBogusField: x\n",
    ),
}


def _kubeconform_on(tmp_path: Path, yaml_text: str) -> subprocess.CompletedProcess[str]:
    schemas_dir = REPO_ROOT / "deploy" / "k8s" / "schemas"
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml_text, encoding="utf-8")
    return subprocess.run(
        [
            "kubeconform",
            "-strict",
            "-summary",
            "-schema-location",
            str(schemas_dir / "k8s" / "{{.ResourceKind}}{{.KindSuffix}}.json"),
            "-schema-location",
            str(
                schemas_dir
                / "crds"
                / "{{.Group}}"
                / "{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"
            ),
            str(manifest),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.mark.parametrize("kind", sorted(_CRD_STRICT_FIXTURES))
def test_vendored_crd_schema_rejects_an_unknown_field(kind: str, tmp_path: Path) -> None:
    """Negative control: a manifest with a bogus extra field must FAIL kubeconform against
    the vendored schema for every CRD kind this block fetches straight from its own
    project (SealedSecret, Gateway, GatewayClass, HTTPRoute). Fails on 53909b9's schema
    files (extracted from the raw CRD YAML with no additionalProperties: false
    post-processing), where the same bogus manifest reports Valid: 1 instead -- proven
    without stashing by running this exact check against those old files directly."""
    if not shutil.which("kubeconform"):
        pytest.skip("kubeconform not installed")
    _, bogus_yaml = _CRD_STRICT_FIXTURES[kind]
    proc = _kubeconform_on(tmp_path, bogus_yaml)
    assert proc.returncode != 0, (
        f"{kind}: a manifest with an unknown field should FAIL kubeconform -strict, "
        f"but it passed:\n{proc.stdout}{proc.stderr}"
    )
    assert "Invalid: 1" in proc.stdout, proc.stdout


@pytest.mark.parametrize("kind", sorted(_CRD_STRICT_FIXTURES))
def test_vendored_crd_schema_accepts_a_valid_manifest(kind: str, tmp_path: Path) -> None:
    """Positive control for the same fixtures above: the valid half of each pair must still
    PASS -- the strictness fix must not have made the schema reject real fields too."""
    if not shutil.which("kubeconform"):
        pytest.skip("kubeconform not installed")
    valid_yaml, _ = _CRD_STRICT_FIXTURES[kind]
    proc = _kubeconform_on(tmp_path, valid_yaml)
    assert (
        proc.returncode == 0
    ), f"{kind}: expected a valid manifest to PASS:\n{proc.stdout}{proc.stderr}"
    assert "Valid: 1" in proc.stdout, proc.stdout


# --- docker-prod-static / docker-prod ---------------------------------------------------


@needs_tools
def test_docker_prod_static_is_a_fast_tier_step(tmp_path: Path) -> None:
    """`docker-prod-static` only parses compose.prod.yml's YAML (no Docker daemon, no
    stack), so it must run in --fast (and therefore CI's cheap-checks job) like `manifests`
    does above."""
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stdout
    lines = {
        line.split()[0]: line.split()[1] for line in proc.stdout.splitlines() if line.split()[:1]
    }
    assert lines.get("docker-prod-static") == "-", "docker-prod-static must be a fast-tier step"


@needs_tools
def test_docker_prod_is_stack_only_not_fast(tmp_path: Path) -> None:
    """`docker-prod` boots the real compose.prod.yml (image build + TLS), so it must need
    the `docker` marker (own throwaway projects, same idiom as `restart-check`) and never
    show up in --fast's own step set -- only --only/--full."""
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stdout
    lines = {
        line.split()[0]: line.split()[1] for line in proc.stdout.splitlines() if line.split()[:1]
    }
    assert lines.get("docker-prod") == "docker", "docker-prod must need the docker marker"


@needs_tools
def test_docker_prod_is_absent_from_fasts_resolved_list_present_in_fulls(
    tmp_path: Path,
) -> None:
    """Same regression shape as `--list`'s marker check above, but against the step list
    `--fast`/`--full` actually resolve and run (`--resolve-steps`, test-only, no stack/venv
    needed) -- proves the selection logic itself, not only the table's own marker column."""
    repo = _make_repo(tmp_path)
    fast = _gate(repo, "--resolve-steps", "fast")
    assert fast.returncode == 0, fast.stdout
    fast_steps = fast.stdout.split()
    assert "docker-prod-static" in fast_steps
    assert "docker-prod" not in fast_steps

    full = _gate(repo, "--resolve-steps", "full")
    assert full.returncode == 0, full.stdout
    full_steps = full.stdout.split()
    assert "docker-prod-static" in full_steps
    assert "docker-prod" in full_steps


# --- security-suite in --fast ------------------------------------------------------------


@needs_tools
def test_security_suite_is_resolved_in_both_fast_and_full(tmp_path: Path) -> None:
    """security-suite (CI's own `pytest -m security`) must be part of --fast's own resolved
    step list, not just --full/--only -- the whole point is catching a regression before
    push, not only in the next --full or CI run."""
    repo = _make_repo(tmp_path)
    fast = _gate(repo, "--resolve-steps", "fast")
    assert fast.returncode == 0, fast.stdout
    assert "security-suite" in fast.stdout.split()

    full = _gate(repo, "--resolve-steps", "full")
    assert full.returncode == 0, full.stdout
    assert "security-suite" in full.stdout.split()


@needs_tools
def test_security_suite_keeps_its_db_marker_and_budget_in_list(tmp_path: Path) -> None:
    """Being added to --fast must never change security-suite's own STEP_TABLE row -- it
    still needs the gate DB (unlike every genuinely stack-free "-" step) and keeps its
    existing time budget."""
    proc = _gate(_make_repo(tmp_path), "--list")
    assert proc.returncode == 0, proc.stdout
    line = next(line for line in proc.stdout.splitlines() if line.split()[:1] == ["security-suite"])
    assert line.split()[1] == "db"
    assert line.split()[2] == "180"


@needs_tools
def test_fast_mode_brings_up_the_gate_project_only_because_of_security_suite(
    tmp_path: Path,
) -> None:
    """Before this change, --fast never printed the stack-bring-up section at all (every one
    of its steps was stack-free). Proven against a repo with no compose.gate.yml at all --
    the section header and the step's own header must still appear; whether the stack
    attempt itself succeeds depends on a real Docker daemon, which this test does not need."""
    proc = _gate(_make_repo(tmp_path), "--fast")
    assert "== gate project: up" in proc.stdout
    assert "== security-suite (budget 180s) ==" in proc.stdout


@needs_tools
def test_fast_mode_only_brings_the_stack_up_right_before_security_suite(tmp_path: Path) -> None:
    """The stack bring-up is scoped to security-suite's own window, never the whole --fast
    run: every earlier fast-tier step (docker-prod-static is the last one before it) must
    finish BEFORE the stack section ever prints. A step like `registry`, which takes a real
    DB session whenever one happens to be reachable, must never see a live-but-unseeded
    database just because --fast now also runs security-suite."""
    proc = _gate(_make_repo(tmp_path), "--fast")
    stack_at = proc.stdout.index("== gate project: up")
    last_other_step_at = proc.stdout.index("== docker-prod-static (budget 20s) ==")
    security_suite_at = proc.stdout.index("== security-suite (budget 180s) ==")
    assert last_other_step_at < stack_at < security_suite_at


@needs_tools
def test_security_suite_ignores_the_heavy_step_cache_even_with_cache_passed(
    tmp_path: Path,
) -> None:
    """security-suite is deliberately absent from CACHE_STEPS (see that list's own comment):
    reusing an earlier PASS would defeat the step's whole purpose, which is to catch a
    regression on every run, including a cached --fast. Proven with the stack stubbed (no
    real DB needed): two identical --cache runs both execute the stub for real."""
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-suite() { echo STUB-RAN; return 0; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-suite")
    venv = _fake_venv(tmp_path)
    env = {"GATE_CACHE_PY": "python3", "GATE_VENV": str(venv)}

    first = _gate(repo, "--only", "security-suite", "--cache", **env)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "STUB-RAN" in first.stdout
    assert "reused from" not in first.stdout

    second = _gate(repo, "--only", "security-suite", "--cache", **env)
    assert second.returncode == 0, second.stdout + second.stderr
    assert "STUB-RAN" in second.stdout  # ran for real again
    assert "reused from" not in second.stdout


@needs_tools
def test_only_docker_prod_static_and_docker_prod_are_known_steps(tmp_path: Path) -> None:
    """Both new step names must be real, dispatchable `--only` targets, the same way every
    other step name is validated (is_step) -- a typo here would silently no-op instead of
    failing loud."""
    proc = _gate(_make_repo(tmp_path), "--only", "docker-prod-static,docker-prod,not-a-real-step")
    assert proc.returncode == 2, proc.stdout
    assert "unknown step: not-a-real-step" in proc.stdout + proc.stderr


@needs_tools
def test_docker_prod_static_fails_red_when_restart_policy_is_dropped(tmp_path: Path) -> None:
    """The gate step must actually run test_restart_policy.py, not just be listed: proves
    a dropped `restart:` line fails through `gate.sh --only docker-prod-static` the same
    way a bare invocation of the script already proves it red/green."""
    repo = _make_repo(tmp_path)
    scripts_docker = REPO_ROOT / "scripts" / "docker"
    dest = repo / "scripts" / "docker"
    shutil.copytree(scripts_docker, dest)
    compose = repo / "compose.prod.yml"
    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: busybox\n"
        "    restart: unless-stopped\n"
        "  db-roles:\n"
        "    image: busybox\n"
        '    restart: "no"\n'
        "  migrate:\n"
        "    image: busybox\n"
        '    restart: "no"\n',
        encoding="utf-8",
    )
    # pytest/PyYAML are needed to run the step -- both are guaranteed on the CURRENT
    # interpreter's own venv (sys.prefix), since this very test is itself a backend test
    # and PyYAML is a pinned backend/requirements-dev.txt dependency: whatever venv runs
    # THIS test already has both. Point GATE_VENV straight at sys.prefix instead of
    # resolving a separate backend/.venv path by convention, so the check never depends on
    # that directory existing on disk (DA finding: the "Backend" CI job has no
    # backend/.venv, which made this test silently skip there).
    current_venv = Path(sys.prefix)
    if not (current_venv / "bin" / "python").exists():  # practically never true
        pytest.fail(f"no python at {current_venv}/bin/python -- cannot run the check")
    good = _gate(repo, "--only", "docker-prod-static", GATE_VENV=str(current_venv))
    assert good.returncode == 0, good.stdout

    compose.write_text(
        "services:\n"
        "  app:\n"
        "    image: busybox\n"  # restart policy dropped -- the regression
        "  db-roles:\n"
        "    image: busybox\n"
        '    restart: "no"\n'
        "  migrate:\n"
        "    image: busybox\n"
        '    restart: "no"\n',
        encoding="utf-8",
    )
    bad = _gate(repo, "--only", "docker-prod-static", GATE_VENV=str(current_venv))
    assert bad.returncode != 0, bad.stdout


@needs_tools
def test_install_tools_check_verifies_only_the_requested_subset(tmp_path: Path) -> None:
    """DA-16-C-1 (16-C-fix): CI's `cheap-checks` job installs only
    kustomize/kubeconform/kube-linter via `scripts/k8s/install-tools.sh` -- its trailing
    `check()` must verify ONLY the tools that were actually requested. Before this fix,
    `check()` always verified all nine tools unconditionally, so a bare runner (no k3d,
    kubectl, helm, k6, cosign or kubeseal installed -- none of them were asked for) would
    always fail the step with spurious KO lines for tools nobody requested."""
    install_tools = REPO_ROOT / "scripts" / "k8s" / "install-tools.sh"
    stub_bin = tmp_path / "stubbin"
    stub_bin.mkdir()
    stub = stub_bin / "kustomize"
    stub.write_text("#!/usr/bin/env bash\necho 'Version: v5.8.3'\n", encoding="utf-8")
    stub.chmod(0o755)
    minimal_path = f"{stub_bin}:/usr/bin:/bin"

    subset = subprocess.run(
        ["bash", str(install_tools), "check", "kustomize"],
        env={"PATH": minimal_path, "HOME": str(tmp_path / "home1")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert subset.returncode == 0, subset.stdout + subset.stderr
    assert "OK  kustomize" in subset.stdout
    assert "k3d" not in subset.stdout, "a tool that was never requested must never be checked"
    assert "kubectl" not in subset.stdout

    # Sanity: the no-subset (full) default behaviour is unchanged -- still checks all nine
    # and still fails when they are missing.
    full = subprocess.run(
        ["bash", str(install_tools), "check"],
        env={"PATH": minimal_path, "HOME": str(tmp_path / "home2")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert full.returncode != 0
    assert "KO  k3d" in full.stdout


@needs_tools
def test_k8s_steps_are_listed_but_never_part_of_fast_full_or_only(tmp_path: Path) -> None:
    """T16.1.8: --k8s is its own mode with its own step table -- its steps must never leak
    into --fast's step set (a repo without a real app has no scripts/gate.sh step functions
    for rag_app internals, so this also doubles as a cheap, no-stack sanity check)."""
    repo = _make_repo(tmp_path)
    listed = _gate(repo, "--list")
    assert listed.returncode == 0, listed.stdout
    assert "k8s-chaos" in listed.stdout
    assert "k8s-autoscale" in listed.stdout

    fast = _gate(repo, "--fast")
    assert "k8s-chaos" not in fast.stdout
    assert "k8s-autoscale" not in fast.stdout


@needs_tools
def test_k8s_autoscale_and_policies_skip_with_a_reason_never_a_fake_pass(tmp_path: Path) -> None:
    """T16.1.8: KEDA (16-D) and Kyverno (16-E) do not exist yet in this codebase -- both
    steps must report an explicit SKIP naming the deferred block, never PASS."""
    proc = _gate(_make_repo(tmp_path), "--k8s")
    assert "k8s-autoscale" in proc.stdout
    assert "SKIP (deferred to 16-D)" in proc.stdout
    assert "k8s-policies" in proc.stdout
    assert "SKIP (deferred to 16-E)" in proc.stdout
    # SKIP is not a gate failure on its own (no other step should turn this FAIL in a repo
    # with no real cluster other than via k8s-chaos's own explicit cluster-reachability check).
    assert "GATE: FAIL" in proc.stdout  # k8s-chaos fails: no real k3d cluster in this test env
    assert "k8s-chaos" in proc.stdout and "FAIL" in proc.stdout


@needs_tools
def test_k8s_chaos_fails_cleanly_without_a_reachable_cluster(tmp_path: Path) -> None:
    """No k3d cluster is ever brought up by this test (T16.1.8: --k8s never manages cluster
    lifecycle itself) -- k8s-chaos must FAIL with an actionable message, never hang or crash.
    (``--only`` stays scoped to STEP_TABLE; ``--k8s`` is the one mode that runs k8s-chaos.)"""
    proc = _gate(_make_repo(tmp_path), "--k8s")
    assert "no k3d cluster reachable" in proc.stdout
    assert proc.returncode != 0


# --- F24 guard: refuse a manual-background launch (DA-13-HI-2, 2026-11-25) -------------
#
# A shell backgrounds a command non-interactively (`cmd &`, `nohup cmd &`, `( cmd & )`) by
# setting BOTH SIGINT and SIGQUIT to ignored for it -- and that ignored disposition is
# preserved across every exec() the command (or anything it forks) does, which is what
# broke test_db_tunnel.py's signal tests three times on 2026-11-25. These tests prove
# gate.sh refuses to start in exactly those three launch styles, and keeps working for
# every sanctioned launch (plain foreground, the --run-step re-entrant child, and the
# documented escape hatch).


@needs_tools
def test_refuses_a_manual_background_launch_with_bare_amp(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _shell(repo, "bash scripts/gate.sh --only git-modes & wait $!")
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "F24" in out
    assert "GATE_BACKGROUND_OK=1" in out  # the documented escape hatch is named


@needs_tools
def test_refuses_a_nohup_background_launch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _shell(repo, "nohup bash scripts/gate.sh --only git-modes & wait $!")
    assert proc.returncode == 1
    assert "F24" in proc.stdout + proc.stderr


@needs_tools
def test_refuses_a_parenthesised_background_subshell(tmp_path: Path) -> None:
    """`( cmd & )` -- the subshell itself exits immediately (so its own return code says
    nothing), but the backgrounded gate.sh inside it must still refuse to run."""
    repo = _make_repo(tmp_path)
    out_file = tmp_path / "paren.out"
    _shell(
        repo,
        f"( bash scripts/gate.sh --only git-modes > '{out_file}' 2>&1 & ); sleep 1",
    )
    assert "F24" in out_file.read_text(encoding="utf-8")


@needs_tools
def test_a_plain_foreground_launch_is_never_refused(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--only", "git-modes")
    assert proc.returncode == 0, proc.stdout
    assert "F24" not in proc.stdout + proc.stderr


@needs_tools
def test_the_run_step_reentrant_child_is_never_refused(tmp_path: Path) -> None:
    """The pre-push hook, CI (`gate.sh --only …`) and every step's own `bash "$SELF"
    --run-step <name>` child all run gate.sh as a plain foreground child of an
    already-running (non-backgrounded) process -- never through a shell `&`. Exercised
    directly via the re-entrant --run-step path."""
    proc = _gate(_make_repo(tmp_path), "--run-step", "environment")
    assert "F24" not in proc.stdout + proc.stderr


@needs_tools
def test_the_escape_hatch_env_var_allows_a_deliberate_background_launch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _shell(
        repo,
        "bash scripts/gate.sh --only git-modes & wait $!",
        GATE_BACKGROUND_OK="1",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "F24" not in proc.stdout + proc.stderr


# --- Ollama reproducibility warning (DEC-066 change 6, F24-into-14) --------------------
#
# The dialogue eval (DEC-064) is only byte-reproducible when the native `ollama serve` runs
# with OLLAMA_NUM_PARALLEL=1. gate.sh now warns (never fails) when it detects the native
# server lacks it. GATE_OLLAMA_PID_FOR_TEST is a test-only override (see gate.sh) so these
# tests never race the real pgrep against whatever "ollama serve" may already be running on
# the host machine.


@needs_tools
def test_warns_when_the_native_server_lacks_num_parallel_one(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    env_without = {k: v for k, v in os.environ.items() if k != "OLLAMA_NUM_PARALLEL"}
    fake = subprocess.Popen(["sleep", "30"], env=env_without)
    try:
        proc = _gate(repo, "--only", "git-modes", GATE_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    out = proc.stdout + proc.stderr
    assert "WARNING" in out
    assert "OLLAMA_NUM_PARALLEL=1" in out
    assert str(fake.pid) in out


@needs_tools
def test_warns_when_the_native_server_has_a_different_value(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    # A real, separate throwaway process with its OWN environ (os.getpid() above is the
    # pytest process itself, whose environ is fixed at its own startup -- a subprocess.run
    # env= override only affects a NEW child, never retroactively changes another already-
    # running process's /proc/<pid>/environ).
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "4"})
    try:
        proc = _gate(repo, "--only", "git-modes", GATE_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    out = proc.stdout + proc.stderr
    assert "WARNING" in out
    assert "'4'" in out


@needs_tools
def test_no_warning_when_the_native_server_has_num_parallel_one(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "1"})
    try:
        proc = _gate(repo, "--only", "git-modes", GATE_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    out = proc.stdout + proc.stderr
    assert "WARNING" not in out


@needs_tools
def test_no_warning_and_no_crash_when_no_server_is_found(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    # A PID that (almost certainly) does not exist -- simulates "no native server running"
    # deterministically, without depending on whether a real ollama happens to be up.
    proc = _gate(repo, "--only", "git-modes", GATE_OLLAMA_PID_FOR_TEST="999999999")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "WARNING" not in out


# --- DEC-089 A (2026-12-04, block exam-quarantine): OLLAMA_NUM_PARALLEL is a HARD FAIL in
# the eval/latency steps specifically (the global check above stays a warning everywhere
# else). `--run-step eval`/`--run-step latency` call the step function directly (same
# re-entrant path `test_the_three_native_steps_...` below already uses for `environment`),
# so these never need a real backend venv or stack -- the ollama check runs BEFORE
# `need_venv`, so a mismatch is caught (and the step correctly never reaches `need_venv`'s
# own, unrelated FAIL).


@needs_tools
@pytest.mark.parametrize("step", ["eval", "latency", "exam-env"])
def test_eval_and_latency_steps_hard_fail_without_num_parallel_one(
    tmp_path: Path, step: str
) -> None:
    """Fails on pre-exam-quarantine code: this was only ever a WARNING (never a non-zero
    exit), so `--run-step eval`/`--run-step latency` would proceed (and FAIL later, for the
    unrelated missing-venv reason) regardless of OLLAMA_NUM_PARALLEL. `exam-env` (T15.17.2,
    exam-v2-gate) gets the SAME hard fail -- it "absorbs" DEC-089 A as the first place a bad
    environment shows up in a --full run's step order."""
    repo = _make_repo(tmp_path)
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "4"})
    try:
        proc = _gate(repo, "--run-step", step, GATE_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "FAIL" in out
    assert "OLLAMA_NUM_PARALLEL=1" in out
    assert "resume.sh" in out
    # Never reached need_venv's own, unrelated FAIL -- proves the ollama check ran first.
    assert "venv missing" not in out


@needs_tools
@pytest.mark.parametrize("step", ["eval", "latency", "exam-env"])
def test_eval_and_latency_steps_proceed_past_the_check_with_num_parallel_one(
    tmp_path: Path, step: str
) -> None:
    """Negative control: the SAME step, with a matching value, passes the ollama check and
    falls through to the step's own (unrelated) missing-venv FAIL -- proving the hard fail
    above is genuinely conditional, not a blanket failure of the step."""
    repo = _make_repo(tmp_path)
    fake = subprocess.Popen(["sleep", "30"], env={**os.environ, "OLLAMA_NUM_PARALLEL": "1"})
    try:
        proc = _gate(repo, "--run-step", step, GATE_OLLAMA_PID_FOR_TEST=str(fake.pid))
    finally:
        fake.terminate()
        fake.wait(timeout=10)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "OLLAMA_NUM_PARALLEL=1" not in out
    assert "venv missing" in out


@needs_tools
@pytest.mark.parametrize("step", ["eval", "exam-env"])
def test_eval_step_fails_closed_when_no_native_server_and_no_container_is_found(
    tmp_path: Path, step: str
) -> None:
    """Fails on pre-exam-quarantine-fix code (DA finding 3, the exam-quarantine block review):
    the old code treated "no native pid" as unconditionally "remote Ollama, fine" and let the
    step proceed straight to its own unrelated missing-venv FAIL. Nothing here proves
    OLLAMA_NUM_PARALLEL=1 anywhere any more, so it now fails closed instead -- never a silent
    pass. GATE_CONTAINER_OLLAMA_FOR_TEST="" is the test-only override for "no containerised
    Ollama found either" (see gate.sh's _container_ollama_num_parallel)."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        step,
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_OLLAMA_FOR_TEST="",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "FAIL" in out
    assert "cannot be verified" in out
    # Never reached need_venv's own, unrelated FAIL -- proves the ollama check ran first.
    assert "venv missing" not in out


# --- DEBT-081(b) (exam-v2-gate): container-Ollama edge cases actually exercised this time
# (DA-exam-quarantine-fix finding 6 reasoned about these without a real docker available).
# GATE_CONTAINER_ENV_FOR_TEST feeds raw env-line text through the REAL sed/tail pipeline
# inside _container_ollama_num_parallel -- unlike GATE_CONTAINER_OLLAMA_FOR_TEST above, which
# bypasses that parsing entirely by handing back an already-resolved "<cid> <val>" pair.


@needs_tools
@pytest.mark.parametrize("step", ["eval", "latency", "exam-env"])
def test_container_env_duplicate_line_last_value_wins(tmp_path: Path, step: str) -> None:
    """A duplicate OLLAMA_NUM_PARALLEL= line in docker inspect's env listing is resolved by
    `tail -1`, matching Docker's own last-wins semantics for .Config.Env: the LAST line (1)
    wins over an earlier, wrong one (2), so the step passes the check and falls through to
    its own unrelated missing-venv FAIL."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        step,
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_ENV_FOR_TEST="OLLAMA_NUM_PARALLEL=2\nOLLAMA_NUM_PARALLEL=1",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "containerised Ollama" not in out
    assert "venv missing" in out


@needs_tools
def test_container_env_duplicate_line_last_value_loses(tmp_path: Path) -> None:
    """Negative control (proves direction, not just "some value passes"): swap the order so
    the LAST line is the wrong one (2) -- the step must now hard FAIL, proving `tail -1`
    really does pick the last line, not the first."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        "eval",
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_ENV_FOR_TEST="OLLAMA_NUM_PARALLEL=1\nOLLAMA_NUM_PARALLEL=2",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "FAIL" in out
    assert "containerised Ollama" in out
    assert "'2'" in out
    assert "venv missing" not in out


@needs_tools
def test_container_env_value_with_trailing_whitespace_still_matches(tmp_path: Path) -> None:
    """Corrects a DA speculation (finding 6, reasoned but never executed): a value with
    incidental trailing whitespace is NOT a bypass -- bash's own `read` strips trailing IFS
    whitespace before the comparison, so "1 " still compares equal to "1" and PASSES
    (confirmed directly: `read -r a b < <(echo "x 1 ")` yields b="1", not "1 "). This is the
    SAFE direction (the real intent, NUM_PARALLEL=1, is honoured) -- see the ADR."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        "eval",
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_ENV_FOR_TEST="OLLAMA_NUM_PARALLEL=1 ",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "containerised Ollama" not in out
    assert "venv missing" in out


# --- DA finding 3 (exam-quarantine-fix, 2026-12-05): a containerised Ollama (the compose
# `ollama` service, or any other local docker container serving OLLAMA_HOST/GATE_OLLAMA_HOST)
# has no native `ollama serve` pid to inspect, but must not false-pass the DEC-089 A hard fail
# just because of that -- its OWN env is inspected via `docker inspect` instead.
# GATE_CONTAINER_OLLAMA_FOR_TEST is the test-only override for _container_ollama_num_parallel
# (same convention as GATE_OLLAMA_PID_FOR_TEST): "<container id> <value>" exactly as the real
# docker-inspect path would echo it, so these tests never shell out to a real docker.


@needs_tools
@pytest.mark.parametrize("step", ["eval", "latency", "exam-env"])
def test_eval_and_latency_steps_hard_fail_on_a_containerised_ollama_without_num_parallel_one(
    tmp_path: Path, step: str
) -> None:
    """Fails on pre-exam-quarantine-fix code: no native pid used to always pass regardless of
    a containerised Ollama's real OLLAMA_NUM_PARALLEL value."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        step,
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_OLLAMA_FOR_TEST="deadbeef1234 4",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "FAIL" in out
    assert "containerised Ollama" in out
    assert "deadbeef1234" in out
    assert "OLLAMA_NUM_PARALLEL=1" in out
    assert "'4'" in out
    assert "venv missing" not in out


@needs_tools
def test_eval_step_fails_closed_on_a_containerised_ollama_with_the_env_var_unset(
    tmp_path: Path,
) -> None:
    """A container was found, but it never set OLLAMA_NUM_PARALLEL at all (the compose
    `ollama` service's own current definition, e.g.) -- an absent value is treated the same as
    a wrong one, never as a pass."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        "eval",
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_OLLAMA_FOR_TEST="deadbeef1234",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "FAIL" in out
    assert "containerised Ollama" in out
    assert "'unset'" in out


@needs_tools
@pytest.mark.parametrize("step", ["eval", "latency", "exam-env"])
def test_eval_and_latency_steps_proceed_past_the_check_on_a_good_containerised_ollama(
    tmp_path: Path, step: str
) -> None:
    """Negative control: a containerised Ollama correctly configured passes the check and
    falls through to the step's own (unrelated) missing-venv FAIL, exactly like the native
    path's own negative control above."""
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--run-step",
        step,
        GATE_OLLAMA_PID_FOR_TEST="999999999",
        GATE_CONTAINER_OLLAMA_FOR_TEST="deadbeef1234 1",
    )
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "containerised Ollama" not in out
    assert "cannot be verified" not in out
    assert "venv missing" in out


# --- F31: one gate seed per alembic head (2026-11-25) -----------------------------------
#
# $GATE_STATE (.gate/) is shared across every worktree of this repo (it lives under
# MAIN_ROOT, not per-branch) -- a single top-level seed.dump/seed.meta broke eval/latency/e2e
# on every branch whose alembic head differed from whichever branch last ran --make-seed
# (14-C3 rebuilt it at 0009_conversation_summary; every 0008 branch, including main, failed).
# These tests exercise resolve_seed_files() directly (no Docker/DB needed) via gate.sh's own
# --resolve-seed-files test-only entry point.
#
# Chain-keying (T13.20.8/Par-C-app, F56 follow-up): the per-head directory's real name is
# "<head>-<chain12>", chain12 a hash of backend/migrations/versions/*.py. These throwaway
# repos never create that directory, so migrations_chain12() falls back to the stable
# placeholder "no-versions" -- every directory name below carries that exact suffix.
CHAIN12_NO_VERSIONS = "no-versions"


@needs_tools
def test_no_seed_anywhere_names_make_seed(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 1
    assert "SEED_ERROR=no gate seed for alembic head 0008_admin_dashboard" in proc.stdout
    assert "scripts/gate.sh --make-seed" in proc.stdout


@needs_tools
def test_the_per_head_directory_is_used_when_present(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    seed_dir = repo / ".gate" / "seeds" / f"0009_conversation_summary-{CHAIN12_NO_VERSIONS}"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed.dump").write_bytes(b"dump")
    (seed_dir / "seed.meta").write_text("alembic_head=0009_conversation_summary\n")
    proc = _resolve_seed_files(repo, "0009_conversation_summary")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"SEED_FILE={seed_dir}/seed.dump" in proc.stdout
    assert f"SEED_META_FILE={seed_dir}/seed.meta" in proc.stdout


@needs_tools
def test_a_different_heads_directory_is_never_picked(tmp_path: Path) -> None:
    """Two branches on different heads, each with its own per-head directory, must never
    see each other's seed."""
    repo = _make_repo(tmp_path)
    for head in ("0008_admin_dashboard", "0009_conversation_summary"):
        d = repo / ".gate" / "seeds" / f"{head}-{CHAIN12_NO_VERSIONS}"
        d.mkdir(parents=True)
        (d / "seed.dump").write_bytes(f"dump-{head}".encode())
        (d / "seed.meta").write_text(f"alembic_head={head}\n")
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"seeds/0008_admin_dashboard-{CHAIN12_NO_VERSIONS}/seed.dump" in proc.stdout
    assert "0009_conversation_summary" not in proc.stdout


@needs_tools
def test_a_changed_chain_is_never_mistaken_for_the_cached_one(tmp_path: Path) -> None:
    """F56: a seed cached for one migration chain must never be loaded for a DIFFERENT
    chain that happens to produce the same head id (e.g. a migration edited in place,
    without renaming it) -- it must fail with the --make-seed message instead, never load
    stale/wrong data. Simulated here via two distinct real chain12 values (a real
    backend/migrations/versions directory, not the "no-versions" placeholder), since that
    is what makes two chains with the same head actually hash differently."""
    repo = _make_repo(tmp_path)
    versions = repo / "backend" / "migrations" / "versions"
    versions.mkdir(parents=True)
    (versions / "0001_initial.py").write_text("revision = '0001_initial'\n")
    chain_a = subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--migrations-chain12"],
        cwd=repo,
        env=_gate_env(repo),
        capture_output=True,
        text=True,
        timeout=15,
    ).stdout.strip()
    seed_dir = repo / ".gate" / "seeds" / f"0001_initial-{chain_a}"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed.dump").write_bytes(b"dump-for-chain-a")
    (seed_dir / "seed.meta").write_text("alembic_head=0001_initial\n")

    # Edit the SAME migration file's content without renaming it (revision id unchanged):
    # a real worktree reaches this by amending a migration mid-development.
    (versions / "0001_initial.py").write_text("revision = '0001_initial'  # edited\n")
    proc = _resolve_seed_files(repo, "0001_initial")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "SEED_ERROR=no gate seed for alembic head 0001_initial" in proc.stdout
    assert "scripts/gate.sh --make-seed" in proc.stdout
    assert chain_a not in proc.stdout  # the stale chain_a directory was correctly skipped


@needs_tools
def test_migrations_chain12_is_stable_across_different_absolute_paths(tmp_path: Path) -> None:
    """Two worktrees with byte-identical migration files must compute the SAME chain12,
    even though their absolute REPO_ROOT differs -- otherwise two worktrees on an identical
    chain would never share a gate seed."""
    repo_a = _make_repo(tmp_path / "wt-a")
    repo_b = _make_repo(tmp_path / "a-very-differently-named-worktree-b")
    for repo in (repo_a, repo_b):
        versions = repo / "backend" / "migrations" / "versions"
        versions.mkdir(parents=True)
        (versions / "0001_initial.py").write_text("revision = '0001_initial'\n")
    chains = [
        subprocess.run(
            ["bash", str(repo / "scripts" / "gate.sh"), "--migrations-chain12"],
            cwd=repo,
            env=_gate_env(repo),
            capture_output=True,
            text=True,
            timeout=15,
        ).stdout.strip()
        for repo in (repo_a, repo_b)
    ]
    assert chains[0] == chains[1] != CHAIN12_NO_VERSIONS
    assert len(chains[0]) == 12


# ---------------------------------------------------------------------------
# ensure_e2e_env's stale-cache detection: a cached e2e.env written before this function
# learned to write a new key used to pass its own "[ -f "$E2E_ENV" ] && return 0" guard
# unchanged, leaving the new key unset in the shell that later sources it — `set -u` then
# failed the whole step with "unbound variable" on first use. These tests exercise
# ensure_e2e_env() directly via gate.sh's own --ensure-e2e-env-for-test re-entrant entry
# point (same pattern as --migrations-chain12 above): a throwaway $GATE_STATE under the
# throwaway repo, a stubbed venv python (so no real cryptography/pyotp install is needed),
# no Docker/DB/lock/log/real e2e stack. Fails on the pre-fix gate.sh, whose guard would
# have reported REUSED (and left the new key missing) for every "missing a key" case below.
# ---------------------------------------------------------------------------

ENSURE_E2E_ENV_KEYS = (
    "E2E_CSRF_SECRET",
    "E2E_LOCKOUT_SECRET",
    "E2E_CLIENT_IP_KEY",
    "E2E_MASTER_KEY",
    "E2E_ADMIN_PASSWORD",
    "E2E_TOTP_SECRET",
)


def _stub_venv_python(repo: Path) -> Path:
    """A fake `$VENV/bin/python` that answers any `-c ...` call with a fixed, non-empty
    string -- ensure_e2e_env() only cares that the two `"$PY" -c ...` calls it makes
    (cryptography's Fernet key, pyotp's base32 secret) produce SOME value, never which."""
    venv = repo / "stub-venv"
    python = venv / "bin" / "python"
    python.parent.mkdir(parents=True)
    python.write_text("#!/usr/bin/env bash\necho stub-generated-value\n", encoding="utf-8")
    python.chmod(0o755)
    return venv


def _ensure_e2e_env_for_test(repo: Path, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--ensure-e2e-env-for-test"],
        cwd=repo,
        env=_gate_env(repo, GATE_VENV=str(_stub_venv_python(repo)), **env),
        capture_output=True,
        text=True,
        timeout=15,
    )


@needs_tools
def test_ensure_e2e_env_generates_a_missing_file_from_scratch(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _ensure_e2e_env_for_test(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ENSURE_E2E_ENV=REGENERATED" in proc.stdout
    for key in ENSURE_E2E_ENV_KEYS:
        assert key in proc.stdout, f"{key} missing from a freshly generated file"
    e2e_env = repo / ".gate" / "e2e.env"
    assert e2e_env.is_file()
    assert stat.S_IMODE(e2e_env.stat().st_mode) == 0o600


@needs_tools
def test_ensure_e2e_env_reuses_a_file_that_already_has_every_key(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    e2e_env = gate_dir / "e2e.env"
    original = "\n".join(f"{key}=original-{key}" for key in ENSURE_E2E_ENV_KEYS) + "\n"
    e2e_env.write_text(original, encoding="utf-8")
    e2e_env.chmod(0o600)
    proc = _ensure_e2e_env_for_test(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ENSURE_E2E_ENV=REUSED" in proc.stdout
    assert e2e_env.read_text(encoding="utf-8") == original  # untouched, not rewritten


@needs_tools
def test_ensure_e2e_env_regenerates_a_stale_file_missing_one_key(tmp_path: Path) -> None:
    """The exact shape of the reproduced bug: every OTHER key present, only the newest one
    (added after the rest, by a later change) missing from a cache written before it
    existed."""
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    e2e_env = gate_dir / "e2e.env"
    stale_keys = [k for k in ENSURE_E2E_ENV_KEYS if k != "E2E_TOTP_SECRET"]
    stale = "\n".join(f"{key}=stale-{key}" for key in stale_keys) + "\n"
    e2e_env.write_text(stale, encoding="utf-8")
    proc = _ensure_e2e_env_for_test(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ENSURE_E2E_ENV=REGENERATED" in proc.stdout
    for key in ENSURE_E2E_ENV_KEYS:
        assert key in proc.stdout
    # Regenerated wholesale, not patched in place: the old placeholder values are gone too.
    assert "stale-E2E_CSRF_SECRET" not in e2e_env.read_text(encoding="utf-8")


@needs_tools
def test_ensure_e2e_env_regenerates_an_empty_file(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "e2e.env").write_text("", encoding="utf-8")
    proc = _ensure_e2e_env_for_test(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ENSURE_E2E_ENV=REGENERATED" in proc.stdout
    for key in ENSURE_E2E_ENV_KEYS:
        assert key in proc.stdout


@needs_tools
def test_ensure_e2e_env_treats_a_present_but_empty_value_as_not_stale(tmp_path: Path) -> None:
    """Documents a boundary, not a new guarantee: the staleness check only asks whether a
    `KEY=` line exists, not whether its value is non-empty -- a key present with an empty
    value (never produced by this function itself; openssl/python always print something)
    is reused as-is, same as any other complete file."""
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    e2e_env = gate_dir / "e2e.env"
    lines = [
        f"{key}=" if key == "E2E_TOTP_SECRET" else f"{key}=original-{key}"
        for key in ENSURE_E2E_ENV_KEYS
    ]
    original = "\n".join(lines) + "\n"
    e2e_env.write_text(original, encoding="utf-8")
    proc = _ensure_e2e_env_for_test(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ENSURE_E2E_ENV=REUSED" in proc.stdout
    assert e2e_env.read_text(encoding="utf-8") == original


# ---------------------------------------------------------------------------
# gate_check_replicas_preflight (gaps-ops, THREAT_MODEL.md:332-338): in-memory rate limiters
# are correct only for exactly one live replica until the shared store (16-D/DEBT-097) lands --
# the gate refuses any rendered manifest whose replicas/maxReplicaCount is > 1. Exercised via
# the --check-replicas-preflight re-entrant entry point on a plain YAML fixture file, same
# shape as --resolve-seed-files/--migrations-chain12 above: no kustomize/kubeconform/
# kube-linter toolchain needed. These tests fail on the pre-fix gate.sh, which has neither the
# flag nor the function and would simply print "unknown option".
# ---------------------------------------------------------------------------


def _check_replicas_preflight(
    repo: Path, fixture: Path, overlay: str = "overlay"
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "bash",
            str(repo / "scripts" / "gate.sh"),
            "--check-replicas-preflight",
            str(fixture),
            overlay,
        ],
        cwd=repo,
        env=_gate_env(repo),
        capture_output=True,
        text=True,
        timeout=15,
    )


@needs_tools
def test_replicas_preflight_passes_on_replicas_1(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    fixture = tmp_path / "rendered.yaml"
    fixture.write_text("kind: Deployment\nspec:\n  replicas: 1\n", encoding="utf-8")
    proc = _check_replicas_preflight(repo, fixture, "local")
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_tools
def test_replicas_preflight_fails_on_replicas_above_1(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    fixture = tmp_path / "rendered.yaml"
    fixture.write_text("kind: Deployment\nspec:\n  replicas: 3\n", encoding="utf-8")
    proc = _check_replicas_preflight(repo, fixture, "aks")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "FAIL: aks sets replicas/maxReplicaCount > 1" in proc.stdout
    assert "16-D" in proc.stdout
    assert "replicas: 3" in proc.stdout


@needs_tools
def test_replicas_preflight_fails_on_scaledobject_max_replica_count_above_1(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    fixture = tmp_path / "rendered.yaml"
    fixture.write_text("kind: ScaledObject\nspec:\n  maxReplicaCount: 5\n", encoding="utf-8")
    proc = _check_replicas_preflight(repo, fixture)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "maxReplicaCount: 5" in proc.stdout


# ---------------------------------------------------------------------------
# gate_render_overlay_or_fail (DA-gaps-ops-1): step_manifests' replicas pre-flight loop did a
# SECOND, redundant `kustomize build` per overlay with no `else` branch -- if it failed (even
# though smoke-16-1.sh, above it, already rendered the same overlay once successfully), `rc`
# was never set and nothing was printed: a silent skip of the pre-flight, exactly what its own
# Done-when forbids ("fails loudly, names the overlay... never a fake PASS"). These tests
# fail on the pre-fix gate.sh, which has neither the flag nor the function and would simply
# print "unknown argument: --render-overlay-or-fail".
# ---------------------------------------------------------------------------


def _render_overlay_or_fail(
    repo: Path, directory: Path, out: Path, overlay: str = "overlay", **env: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "bash",
            str(repo / "scripts" / "gate.sh"),
            "--render-overlay-or-fail",
            str(directory),
            str(out),
            overlay,
        ],
        cwd=repo,
        env=_gate_env(repo, **env),
        capture_output=True,
        text=True,
        timeout=15,
    )


@needs_tools
def test_render_overlay_or_fail_passes_when_kustomize_succeeds(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    stub_bin = tmp_path / "stubbin"
    stub_bin.mkdir()
    stub = stub_bin / "kustomize"
    stub.write_text("#!/usr/bin/env bash\necho 'kind: Deployment'\n", encoding="utf-8")
    stub.chmod(0o755)
    out = tmp_path / "rendered.yaml"
    proc = _render_overlay_or_fail(
        repo, tmp_path, out, "local", PATH=f"{stub_bin}:{os.environ.get('PATH', '')}"
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert out.read_text(encoding="utf-8").strip() == "kind: Deployment"


@needs_tools
def test_render_overlay_or_fail_fails_loudly_instead_of_silently_skipping(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    stub_bin = tmp_path / "stubbin"
    stub_bin.mkdir()
    stub = stub_bin / "kustomize"
    stub.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    stub.chmod(0o755)
    out = tmp_path / "rendered.yaml"
    proc = _render_overlay_or_fail(
        repo, tmp_path, out, "aks", PATH=f"{stub_bin}:{os.environ.get('PATH', '')}"
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "FAIL: could not render aks for the replicas pre-flight" in proc.stdout


@needs_tools
def test_the_legacy_top_level_seed_is_used_when_it_matches_the_head(tmp_path: Path) -> None:
    """Backward compatibility (F31): a tree that predates the per-head layout still works
    as long as the legacy seed's own recorded head matches what is being asked for."""
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "seed.dump").write_bytes(b"legacy-dump")
    (gate_dir / "seed.meta").write_text("alembic_head=0008_admin_dashboard\n")
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"SEED_FILE={gate_dir}/seed.dump" in proc.stdout
    assert f"SEED_META_FILE={gate_dir}/seed.meta" in proc.stdout


@needs_tools
def test_the_legacy_seed_is_rejected_with_a_clear_message_when_its_head_differs(
    tmp_path: Path,
) -> None:
    """The exact scenario this block fixes: some other branch/worktree rebuilt the shared
    legacy seed at a different head (14-C3 at 0009 while this tree is at 0008) -- the error
    must name both the requested head and the legacy seed's actual head, not silently use
    the wrong data."""
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "seed.dump").write_bytes(b"legacy-dump")
    (gate_dir / "seed.meta").write_text("alembic_head=0009_conversation_summary\n")
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 1
    assert "SEED_ERROR=no gate seed for alembic head 0008_admin_dashboard" in proc.stdout
    assert "the legacy seed at" in proc.stdout
    assert "is for head 0009_conversation_summary" in proc.stdout
    assert "scripts/gate.sh --make-seed" in proc.stdout


@needs_tools
def test_the_per_head_directory_wins_over_a_stale_legacy_seed_for_the_same_head(
    tmp_path: Path,
) -> None:
    """If --make-seed has already written the modern per-head directory for this exact
    head, it is used even though an old legacy top-level seed for the same head also still
    exists on disk (--make-seed never deletes the legacy files, it only stops writing them)."""
    repo = _make_repo(tmp_path)
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "seed.dump").write_bytes(b"legacy-dump")
    (gate_dir / "seed.meta").write_text("alembic_head=0008_admin_dashboard\n")
    seed_dir = gate_dir / "seeds" / f"0008_admin_dashboard-{CHAIN12_NO_VERSIONS}"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed.dump").write_bytes(b"modern-dump")
    (seed_dir / "seed.meta").write_text("alembic_head=0008_admin_dashboard\n")
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"SEED_FILE={seed_dir}/seed.dump" in proc.stdout


@needs_tools
def test_a_per_head_directory_missing_its_meta_file_falls_through_to_legacy(
    tmp_path: Path,
) -> None:
    """A half-written per-head directory (e.g. an interrupted --make-seed) must not be
    treated as usable -- both files are required."""
    repo = _make_repo(tmp_path)
    seed_dir = repo / ".gate" / "seeds" / f"0008_admin_dashboard-{CHAIN12_NO_VERSIONS}"
    seed_dir.mkdir(parents=True)
    (seed_dir / "seed.dump").write_bytes(b"half-written")
    # no seed.meta written
    gate_dir = repo / ".gate"
    (gate_dir / "seed.dump").write_bytes(b"legacy-dump")
    (gate_dir / "seed.meta").write_text("alembic_head=0008_admin_dashboard\n")
    proc = _resolve_seed_files(repo, "0008_admin_dashboard")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"SEED_FILE={gate_dir}/seed.dump" in proc.stdout  # legacy, not the half-written dir


@needs_tools
def test_make_seed_only_ever_names_its_own_heads_directory(tmp_path: Path) -> None:
    """Static check on the script text (cheap, no Docker): make_seed() must never write to
    the shared legacy $SEED/$SEED_META constants directly -- only to seed_dir_for_head's own
    per-head directory -- so running --make-seed on one branch can never clobber another
    branch's/head's seed."""
    text = GATE.read_text(encoding="utf-8")
    make_seed_body = text.split("make_seed() {", 1)[1].split("\n}\n", 1)[0]
    assert '>"$SEED.tmp"' not in make_seed_body
    assert '>"$SEED_META"' not in make_seed_body
    assert "seed_dir_for_head" in make_seed_body


# --- global gate lock (T13.14.4, Paralelo-B) --------------------------------------------


@needs_tools
def test_a_second_invocation_queues_behind_the_first_and_prints_the_holder(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    lock_file = tmp_path / "gate.lock"
    holder = _gate_popen(
        repo,
        "--only",
        "git-modes",
        GATE_LOCK_FILE=str(lock_file),
        GATE_LOCK_TEST_SLEEP="2",
    )
    try:
        # The holder file is written right after the lock is taken; poll instead of a
        # fixed sleep so the test isn't racy under a slow/loaded machine.
        deadline = time.time() + 5
        while not (tmp_path / "gate.lock.holder").exists() and time.time() < deadline:
            time.sleep(0.05)
        assert (tmp_path / "gate.lock.holder").exists(), "holder never acquired the lock"

        t_b_start = time.time()
        waiter = _gate_popen(
            repo, "--only", "git-modes", GATE_LOCK_FILE=str(lock_file), GATE_LOCK_TIMEOUT="10"
        )
        out, err = waiter.communicate(timeout=15)
        elapsed = time.time() - t_b_start
        assert waiter.returncode == 0, out + err
        assert "waiting for the gate lock held by" in err
        assert f"pid={holder.pid}" in err, err  # names the real holder, not a placeholder
        assert elapsed >= 1.0, f"the second run finished in {elapsed:.2f}s -- it never queued"
    finally:
        holder.communicate(timeout=10)
    assert holder.returncode == 0


@needs_tools
def test_the_lock_outlives_neither_a_detached_publisher_nor_the_gate_run(
    tmp_path: Path,
) -> None:
    """Regression (found by the T13.14.6 real trial): `publish_gate_status` forks
    scripts/cd/gate_publish.sh, which can itself `setsid nohup … &` a detached publisher
    that waits up to 15 min for the SHA to reach GitHub. That detached process inherits a
    copy of the lock fd (fds are not close-on-exec by default) unless gate.sh explicitly
    closes it first -- otherwise a completed gate run keeps blocking every other
    gate.sh/with-lock.sh run for as long as the detached publisher is alive, long after the
    gate itself printed GATE: PASS and exited. This repo stubs gate_publish.sh with the
    same `setsid nohup … &` shape (no network/gh needed) to prove the fd is closed first."""
    repo = _make_repo(tmp_path)
    (repo / "scripts" / "cd").mkdir(parents=True)
    publisher = repo / "scripts" / "cd" / "gate_publish.sh"
    publisher.write_text(
        "#!/usr/bin/env bash\n" "setsid nohup sleep 30 </dev/null >/dev/null 2>&1 &\n" "exit 0\n",
        encoding="utf-8",
    )
    publisher.chmod(0o755)
    lock_file = tmp_path / "gate.lock"

    proc = _gate(repo, "--only", "git-modes", GATE_LOCK_FILE=str(lock_file))
    assert proc.returncode == 0, proc.stdout + proc.stderr

    # The detached `sleep 30` must still be alive (proving it really did inherit a copy of
    # whatever fd it got) while a brand-new gate.sh invocation acquires the SAME lock file
    # immediately, with no wait message at all.
    still_detached = subprocess.run(["pgrep", "-f", "sleep 30"], capture_output=True, text=True)
    assert still_detached.returncode == 0, "the detached stub exited early -- test is void"
    try:
        proc2 = _gate(repo, "--only", "git-modes", GATE_LOCK_FILE=str(lock_file))
        assert proc2.returncode == 0, proc2.stdout + proc2.stderr
        assert "waiting for the gate lock" not in proc2.stderr
    finally:
        subprocess.run(["pkill", "-f", "sleep 30"], capture_output=True)


@needs_tools
def test_the_lock_is_released_as_soon_as_the_holder_process_group_is_killed(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    lock_file = tmp_path / "gate.lock"
    holder = _gate_popen(
        repo,
        "--only",
        "git-modes",
        GATE_LOCK_FILE=str(lock_file),
        GATE_LOCK_TEST_SLEEP="30",
    )
    deadline = time.time() + 5
    while not (tmp_path / "gate.lock.holder").exists() and time.time() < deadline:
        time.sleep(0.05)
    assert (tmp_path / "gate.lock.holder").exists(), "holder never acquired the lock"

    os.killpg(os.getpgid(holder.pid), signal.SIGKILL)
    holder.wait(timeout=10)

    waiter = _gate_popen(
        repo, "--only", "git-modes", GATE_LOCK_FILE=str(lock_file), GATE_LOCK_TIMEOUT="5"
    )
    out, err = waiter.communicate(timeout=15)
    assert waiter.returncode == 0, out + err
    assert "timed out" not in err  # acquired well inside the 5s timeout, not by exhausting it


@needs_tools
def test_a_waiter_fails_cleanly_when_the_timeout_is_shorter_than_the_hold(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    lock_file = tmp_path / "gate.lock"
    holder = _gate_popen(
        repo,
        "--only",
        "git-modes",
        GATE_LOCK_FILE=str(lock_file),
        GATE_LOCK_TEST_SLEEP="5",
    )
    try:
        deadline = time.time() + 5
        while not (tmp_path / "gate.lock.holder").exists() and time.time() < deadline:
            time.sleep(0.05)
        assert (tmp_path / "gate.lock.holder").exists(), "holder never acquired the lock"

        waiter = _gate_popen(
            repo, "--only", "git-modes", GATE_LOCK_FILE=str(lock_file), GATE_LOCK_TIMEOUT="1"
        )
        out, err = waiter.communicate(timeout=15)
        assert waiter.returncode == 1, out + err
        assert "FAIL: timed out after 1s waiting for the gate lock held by" in err
    finally:
        holder.communicate(timeout=15)
    assert holder.returncode == 0


def test_the_real_hook_and_gate_are_executable_in_git() -> None:
    if not (REPO_ROOT / ".git").exists():
        pytest.skip("needs a git checkout")
    out = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "-s", "--", ".githooks/pre-push", "scripts/"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    modes = {line.split()[3]: line.split()[0] for line in out.splitlines()}
    assert modes[".githooks/pre-push"] == "100755"
    assert modes["scripts/gate.sh"] == "100755"
    assert os.stat(GATE).st_mode & stat.S_IXUSR


# --- F77 (2026-12-04): frontend/node_modules staleness fails every frontend step fast ----


def _write_frontend_lock(
    repo: Path,
    lock_packages: dict[str, dict[str, object]],
    installed_packages: dict[str, dict[str, object]],
) -> None:
    """Writes a minimal frontend/package-lock.json + frontend/node_modules/.package-lock.json
    pair (the same two files `frontend_lock_fresh()` in scripts/gate.sh compares) with the
    given package->metadata maps, and creates frontend/node_modules/ itself."""
    import json

    frontend = repo / "frontend"
    (frontend / "node_modules").mkdir(parents=True)
    (frontend / "package-lock.json").write_text(
        json.dumps(
            {"name": "x", "lockfileVersion": 3, "requires": True, "packages": lock_packages}
        ),
        encoding="utf-8",
    )
    (frontend / "node_modules" / ".package-lock.json").write_text(
        json.dumps(
            {"name": "x", "lockfileVersion": 3, "requires": True, "packages": installed_packages}
        ),
        encoding="utf-8",
    )


@needs_tools
def test_frontend_step_fails_fast_on_a_stale_node_modules(tmp_path: Path) -> None:
    """F77: wt/next's node_modules was built against an older package-lock.json (Next 15.5.29
    installed, 16.5.0 pinned) and the resulting e2e flakiness looked unrelated to the code for
    a whole day -- `--only frontend` must FAIL immediately, naming the package and both
    versions, with the fix command, never silently build/test against the wrong versions."""
    repo = _make_repo(tmp_path)
    _write_frontend_lock(
        repo,
        lock_packages={"node_modules/next": {"version": "16.5.0"}},
        installed_packages={"node_modules/next": {"version": "15.5.29"}},
    )
    proc = _gate(repo, "--only", "frontend")
    assert proc.returncode == 1, proc.stdout
    assert "does not match frontend/package-lock.json" in proc.stdout
    assert "node_modules/next" in proc.stdout
    assert "16.5.0" in proc.stdout and "15.5.29" in proc.stdout
    assert "npm ci" in proc.stdout
    assert "toolchain: node" not in proc.stdout  # never reaches the real build/lint/test


@needs_tools
def test_frontend_step_fails_fast_when_node_modules_has_no_npm_bookkeeping(tmp_path: Path) -> None:
    """node_modules exists (so the pre-existing missing_tool check passes) but was never
    actually produced by npm (no .package-lock.json inside it) -- still a hard FAIL, not a
    SKIP: the directory's presence alone proves nothing about what it contains."""
    repo = _make_repo(tmp_path)
    (repo / "frontend" / "node_modules").mkdir(parents=True)
    (repo / "frontend" / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"requires":true,"packages":{}}', encoding="utf-8"
    )
    proc = _gate(repo, "--only", "frontend")
    assert proc.returncode == 1, proc.stdout
    assert "no .package-lock.json" in proc.stdout
    assert "npm ci" in proc.stdout


@needs_tools
def test_frontend_step_fails_in_fast_mode_too_not_just_full_or_only(tmp_path: Path) -> None:
    """Unlike missing_tool (SKIP in --fast), a version MISMATCH is never a SKIP in any mode --
    running the real lint/typecheck/build against the wrong versions silently produces a
    misleading pass or fail, which is worse than not running at all."""
    repo = _make_repo(tmp_path)
    _write_frontend_lock(
        repo,
        lock_packages={"node_modules/next": {"version": "16.5.0"}},
        installed_packages={"node_modules/next": {"version": "15.5.29"}},
    )
    proc = _gate(repo, "--fast")
    fail_lines = [
        line
        for line in proc.stdout.splitlines()
        if "does not match frontend/package-lock.json" in line
    ]
    assert fail_lines, proc.stdout
    assert fail_lines[0].lstrip().startswith("FAIL:"), fail_lines[0]


@needs_tools
@needs_node_floor
def test_frontend_step_proceeds_past_the_check_when_node_modules_matches(tmp_path: Path) -> None:
    """A fresh/matching node_modules is never blocked by this check -- it reaches the real
    toolchain probe (and fails afterwards for the unrelated reason that this throwaway repo
    has no real frontend/package.json scripts, which is fine: the point here is only that the
    freshness check itself did not trip)."""
    repo = _make_repo(tmp_path)
    _write_frontend_lock(
        repo,
        lock_packages={"node_modules/next": {"version": "16.5.0"}},
        installed_packages={"node_modules/next": {"version": "16.5.0"}},
    )
    proc = _gate(repo, "--only", "frontend")
    assert "does not match frontend/package-lock.json" not in proc.stdout
    assert "toolchain: node" in proc.stdout, proc.stdout


@needs_tools
@needs_node_floor
def test_frontend_step_skips_optional_packages_missing_from_node_modules(tmp_path: Path) -> None:
    """npm legitimately omits platform-specific optional packages the current OS/arch does not
    need (e.g. a sibling-platform binary) -- that is not staleness and must never fail."""
    repo = _make_repo(tmp_path)
    _write_frontend_lock(
        repo,
        lock_packages={
            "node_modules/next": {"version": "16.5.0"},
            "node_modules/@next/swc-darwin-arm64": {"version": "16.5.0", "optional": True},
        },
        installed_packages={"node_modules/next": {"version": "16.5.0"}},
    )
    proc = _gate(repo, "--only", "frontend")
    assert "does not match frontend/package-lock.json" not in proc.stdout
    assert "toolchain: node" in proc.stdout, proc.stdout


@needs_tools
def test_dependency_audit_step_also_fails_fast_on_a_stale_node_modules(tmp_path: Path) -> None:
    """The same freshness check is wired into step_dependency-audit (not just step_frontend) --
    a fake venv python (always "import OK") isolates this from the real backend venv/pip."""
    repo = _make_repo(tmp_path)
    fake_python = repo / "backend" / ".venv" / "bin" / "python"
    fake_python.parent.mkdir(parents=True)
    fake_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_python.chmod(0o755)
    _write_frontend_lock(
        repo,
        lock_packages={"node_modules/next": {"version": "16.5.0"}},
        installed_packages={"node_modules/next": {"version": "15.5.29"}},
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GATE_")
        and k not in {"GITHUB_ACTIONS", "GIT_DIR", "GIT_WORK_TREE", "XDG_RUNTIME_DIR"}
    }
    env["HOME"] = str(tmp_path / "scratch-home")
    proc = subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--only", "dependency-audit"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 1, proc.stdout
    assert "does not match frontend/package-lock.json" in proc.stdout


# --- venv_sync (DA-B-4) -----------------------------------------------------------------


def test_pins_follow_includes_and_normalize_names(tmp_path: Path) -> None:
    (tmp_path / "base.txt").write_text(
        "# c\nPyJWT==2.15.0\npsycopg[binary]==3.2.3  # x\n", encoding="utf-8"
    )
    (tmp_path / "dev.txt").write_text("-r base.txt\nruff==0.8.4\n", encoding="utf-8")
    assert venv_sync.read_pins(tmp_path / "dev.txt") == {
        "pyjwt": "2.15.0",
        "psycopg": "3.2.3",
        "ruff": "0.8.4",
    }


def test_drift_reports_wrong_and_missing_versions() -> None:
    pins = {"pyjwt": "2.15.0", "ruff": "0.8.4", "pytest": "9.1.1"}
    installed = {"pyjwt": "2.10.1", "pytest": "9.1.1"}
    assert venv_sync.drift(pins, installed) == [
        "pyjwt: pinned 2.15.0, installed 2.10.1",
        "ruff: pinned 0.8.4, not installed",
    ]


def test_the_test_venv_matches_the_repository_pins() -> None:
    assert venv_sync.main(["--root", str(REPO_ROOT)]) == 0


# --- ollama_digest (DA-B-9) -------------------------------------------------------------

TAGS = {
    "models": [
        {"name": "qwen2.5:7b-instruct-q4_K_M", "digest": "aaa"},
        {"name": "bge-m3:latest", "model": "bge-m3:latest", "digest": "bbb"},
    ]
}


def test_a_bare_model_name_means_latest() -> None:
    assert ollama_digest.model_digest(TAGS, "bge-m3") == "bbb"
    assert ollama_digest.model_digest(TAGS, "bge-m3:latest") == "bbb"


def test_a_model_not_served_has_no_digest() -> None:
    assert ollama_digest.model_digest(TAGS, "nomic-embed-text") is None
    assert ollama_digest.model_digest({}, "bge-m3") is None


def test_ci_pins_the_same_shellcheck_as_the_local_installer() -> None:
    """F-2026-09-29-1 / DA-C-7: local and CI shellcheck results can only agree on one version."""
    import re

    import yaml

    install = (REPO_ROOT / "scripts" / "prereqs" / "install.sh").read_text(encoding="utf-8")
    local = {
        key: re.search(rf"^{key}=\"([^\"]+)\"", install, re.M).group(1)  # type: ignore[union-attr]
        for key in ("SHELLCHECK_VERSION", "SHELLCHECK_SHA256")
    }
    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = ci["jobs"]["cheap-checks"]["steps"]
    pin = next(s for s in steps if s.get("env", {}).get("SHELLCHECK_SHA256"))
    assert pin["env"] == local
    assert "sha256sum -c -" in pin["run"] and "GITHUB_PATH" in pin["run"]
    gate = next(i for i, s in enumerate(steps) if "gate.sh --only" in s.get("run", ""))
    assert steps.index(pin) < gate


def test_gate_security_suite_selection_matches_cis_own_security_suite_step() -> None:
    """A gate step that selects fewer tests than CI's own step would let a security test pass
    locally and fail only in CI (the exact gap two earlier blocks hit: a test calling
    `/account/mfa/enroll` without `current_password` passed a local --fast that never ran it
    at all, then failed CI's "Security suite" step). Both must run the identical
    `pytest -m security` marker expression, with no extra `-k`/path filter narrowing it."""
    import yaml

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = ci["jobs"]["backend"]["steps"]
    ci_step = next(s for s in steps if s.get("name", "").startswith("Security suite"))
    assert ci_step["run"].strip() == "pytest -rs -m security"

    gate_src = GATE.read_text(encoding="utf-8")
    body = re.search(r"step_security-suite\(\) \{(.*?)\n\}", gate_src, re.S)
    assert body is not None, "step_security-suite() not found in gate.sh"
    assert re.search(r"pytest['\"]?\s+-m security\b", body.group(1)), body.group(1)
    assert "-k " not in body.group(1) and "tests/security/" not in body.group(1), (
        "the gate step must select by the `security` marker alone, exactly like CI, "
        "never narrow it to a sub-path"
    )


def test_github_actions_are_pinned_to_a_release_on_the_node24_runtime() -> None:
    """DEBT-018: GitHub is removing the Node 20 runtime from hosted runners (Actions started
    refusing node20 actions once the opt-out flag window closed), so every action pinned in
    any workflow must be on a release confirmed (against its own action.yml at the time of
    this fix) to run on node24 -- not just "the next major", in case a future major regresses.

    T15.12.2 (zizmor `unpinned-uses`): every `uses:` is now pinned to a full commit SHA, not
    a floating tag -- `yaml.safe_load` drops the trailing `# vN` comment that carries the
    human-readable version, so this reads the raw text (same technique as
    test_ci_pins_the_same_shellcheck_as_the_local_installer above) instead of the parsed doc."""
    import re

    # action -> earliest major confirmed on node24 (checked via each action's action.yml).
    # "docker/login-action", "azure/cli" and "azure/login" dropped (DEC-098, AZ-freeze-fix,
    # 2026-12-10): their only users, cd.yml and demo-guard.yml, were removed from next/main --
    # both actions now live only on the read-only `azure` branch, which this test never reads.
    # "gitleaks/gitleaks-action" dropped (F109, 2026-12-16): the `gitleaks` job no longer
    # uses that action at all -- it downloads+checksum-verifies the same pinned gitleaks
    # release `.pre-commit-config.yaml` pins directly (see that job's own comment), so there
    # is no `uses:` line, and no bundled-binary Node runtime, left to track here.
    min_node24_major = {
        "actions/checkout": 5,
        "actions/setup-node": 5,
        "actions/setup-python": 6,
        "actions/cache": 5,
        "docker/build-push-action": 7,
        "docker/setup-buildx-action": 4,
    }
    uses_re = re.compile(
        r"uses:\s*(?P<name>[\w.-]+/[\w.-]+)@(?P<ref>[0-9a-f]{40}|v?\d[\w.-]*)"
        r"(?:\s*#\s*v?(?P<comment_version>\d+))?"
    )
    found: set[str] = set()
    for wf in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
        text = wf.read_text(encoding="utf-8")
        for match in uses_re.finditer(text):
            name = match.group("name")
            if name not in min_node24_major:
                continue
            found.add(name)
            ref = match.group("ref")
            if re.fullmatch(r"[0-9a-f]{40}", ref):
                comment_version = match.group("comment_version")
                assert comment_version, (
                    f"{wf.name}: {name}@{ref} is pinned to a commit SHA with no "
                    "trailing '# vN' comment -- the human-readable version is unreadable"
                )
                major = int(comment_version)
            else:
                tag_match = re.match(r"v?(\d+)", ref)
                assert tag_match, f"{wf.name}: {name}@{ref} is not pinned to a major version"
                major = int(tag_match.group(1))
            assert (
                major >= min_node24_major[name]
            ), f"{wf.name}: {name}@{ref} predates node24 (need >= v{min_node24_major[name]})"
    missing = set(min_node24_major) - found
    assert not missing, f"missing from the workflows: {missing}"


def test_ci_caches_and_retries_the_shellcheck_download() -> None:
    """DEBT-025: a transient HTTP 500 from the releases CDN once failed this job outright.
    A cache hit must skip the download entirely; a miss must retry on any failure, not just
    curl's default transient-error list; the checksum check must still run unconditionally."""
    import yaml

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text())
    steps = ci["jobs"]["cheap-checks"]["steps"]
    cache = next(s for s in steps if s.get("uses", "").startswith("actions/cache@"))
    assert "shellcheck" in cache["with"]["key"]
    download = next(s for s in steps if s.get("env", {}).get("SHELLCHECK_SHA256"))
    assert steps.index(cache) < steps.index(download)
    # The cached path and the downloaded tarball must be the exact same file.
    tarball_var = "shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz"
    assert cache["with"]["path"].endswith(tarball_var.replace("${SHELLCHECK_VERSION}", "0.11.0"))
    assert '[ ! -f "$RUNNER_TEMP/$tarball" ]' in download["run"]  # skip the download on a hit
    assert "--retry-all-errors" in download["run"]
    assert "sha256sum -c -" in download["run"]  # verified whether cached or freshly downloaded


# GitHub matches a branch ruleset's required status check by this EXACT job `name:` string
# (main-ci, orchestrator-owned). Renaming any of these five breaks every future merge to
# main until the ruleset is updated too (it was, once: T11c.E3 appended ", private-names)"
# to cheap-checks' name and the orchestrator's merge was rejected — fixed by reverting the
# name, not the ruleset, since nothing here may touch GitHub settings).
REQUIRED_CI_JOB_NAMES = (
    "Backend (lint, types, tests incl. DB)",
    "Frontend (lint, types, build)",
    "Jobs image (build, no torch, pg_dump 16, audit)",
    "Secret scan",
    "Gate cheap checks (git modes, shellcheck, venv, dependency-audit, adr-links)",
)


def test_the_five_required_ci_job_names_exist_verbatim() -> None:
    import yaml

    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text())
    names = {job.get("name") for job in ci["jobs"].values()}
    missing = [name for name in REQUIRED_CI_JOB_NAMES if name not in names]
    assert not missing, (
        f"required CI job name(s) missing or renamed: {missing} — this breaks the main-ci"
        " branch ruleset's required status checks; update the ruleset FIRST (orchestrator +"
        " user, GitHub settings) before renaming a job here"
    )


# ---------------------------------------------------------------------------
# k8s_wait_cnpg_healthy_before_drill (F112, k8s-tooling-fix, status/failures.md): the CNPG
# failover drill (step_k8s-chaos -> k8s_chaos_cnpg_failover) must never delete the primary
# before CNPG is confirmed healthy (phase "Cluster in healthy state" AND readyInstances ==
# instances) — a still-rebuilding cluster from a PREVIOUS --k8s run got its primary deleted
# anyway, producing the misleading "no new primary was promoted within 240s" message instead
# of a clear one about the pre-existing unhealthy state. Exercised via the test-only
# --k8s-wait-cnpg-healthy re-entrant entry point (same shape as --check-replicas-preflight),
# against a logging `kubectl` stub on PATH — no cluster/lock/log needed.
#
# These tests fail on the pre-fix gate.sh (cc46bc4): it has neither the flag nor the
# k8s_wait_cnpg_healthy_before_drill() function, so gate.sh prints "unknown argument" and
# exits 1 regardless of the kubectl stub's answers.
# ---------------------------------------------------------------------------


def _kubectl_cluster_stub(
    bin_dir: Path, *, healthy_after: int, ready: int = 3, total: int = 3
) -> None:
    """A kubectl stub answering `get cluster secrag-pg -o jsonpath='{.status.X}'`. Counts
    `status.phase` queries only (one per polling round) in a counter file next to the stub:
    rounds < healthy_after answer "Cluster in Not Ready"/0 ready; from round healthy_after on,
    answers "Cluster in healthy state" with `ready`/`total`. healthy_after=0 means healthy on
    the very first check."""
    counter = bin_dir / "phase-polls.count"
    counter.write_text("0", encoding="utf-8")
    stub = bin_dir / "kubectl"
    stub.write_text(
        f"""#!/usr/bin/env bash
case "$*" in
  *"status.phase"*)
    n=$(($(cat "{counter}") + 1))
    echo "$n" > "{counter}"
    if [ "$n" -gt {healthy_after} ]; then
      echo "Cluster in healthy state"
    else
      echo "Cluster in Not Ready"
    fi
    ;;
  *"status.readyInstances"*)
    n=$(cat "{counter}")
    if [ "$n" -gt {healthy_after} ]; then echo {ready}; else echo 0; fi
    ;;
  *"status.instances"*) echo {total} ;;
  *) exit 0 ;;
esac
exit 0
""",
        encoding="utf-8",
    )
    stub.chmod(0o755)


def _k8s_wait_cnpg_healthy(
    repo: Path, bin_dir: Path, **env: str
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / "scripts" / "gate.sh"), "--k8s-wait-cnpg-healthy"],
        cwd=repo,
        env=_gate_env(repo, PATH=f"{bin_dir}:{os.environ.get('PATH', '')}", **env),
        capture_output=True,
        text=True,
        timeout=30,
    )


@needs_tools
def test_cnpg_failover_drill_waits_and_passes_once_the_cluster_becomes_healthy(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    bin_dir = tmp_path / "stubbin"
    bin_dir.mkdir()
    _kubectl_cluster_stub(bin_dir, healthy_after=2)
    proc = _k8s_wait_cnpg_healthy(
        repo, bin_dir, K8S_CHAOS_HEALTHY_WAIT_TIMEOUT="30", K8S_CHAOS_HEALTHY_WAIT_POLL="0"
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "CNPG cluster healthy before the drill" in proc.stdout


@needs_tools
def test_cnpg_failover_drill_refuses_with_a_clear_message_when_never_healthy(
    tmp_path: Path,
) -> None:
    repo = _make_repo(tmp_path)
    bin_dir = tmp_path / "stubbin"
    bin_dir.mkdir()
    _kubectl_cluster_stub(bin_dir, healthy_after=999)  # never becomes healthy
    proc = _k8s_wait_cnpg_healthy(
        repo, bin_dir, K8S_CHAOS_HEALTHY_WAIT_TIMEOUT="2", K8S_CHAOS_HEALTHY_WAIT_POLL="1"
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "was not healthy before the failover drill" in proc.stdout
    assert "not a drill failure" in proc.stdout
    # the old, misleading message this fix replaces must never appear here
    assert "no new primary was promoted" not in proc.stdout


@needs_tools
def test_cnpg_failover_drill_passes_immediately_when_already_healthy(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    bin_dir = tmp_path / "stubbin"
    bin_dir.mkdir()
    _kubectl_cluster_stub(bin_dir, healthy_after=0)
    proc = _k8s_wait_cnpg_healthy(
        repo, bin_dir, K8S_CHAOS_HEALTHY_WAIT_TIMEOUT="30", K8S_CHAOS_HEALTHY_WAIT_POLL="0"
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "waited 0s" in proc.stdout


# ===========================================================================================
# Heavy-step result cache (--cache/--no-cache), train-mode pytest/ci-parity dedupe, the
# timing-class step reorder, and the --timing lane's atomic state write.
# ===========================================================================================


def _commit(repo: Path, message: str = "init") -> None:
    _git(repo, "add", "-A")
    _git(
        repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", message
    )


def _rev_parse(repo: Path, rev: str = "HEAD") -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", rev], capture_output=True, text=True, check=True
    ).stdout.strip()


def _make_cache_repo(tmp_path: Path) -> Path:
    """Same minimal shape as _make_repo, plus a real commit (a cache key hashes the tracked
    blob shas at HEAD, so there must be a HEAD) and a copy of scripts/gate_cache.py --
    ALWAYS_INVALIDATE hashes that file too, and it must exist on disk for gate.sh's own
    cache calls to run it."""
    repo = _make_repo(tmp_path)
    (repo / "scripts" / "gate_cache.py").write_text(
        GATE_CACHE.read_text(encoding="utf-8"), encoding="utf-8"
    )
    _commit(repo)
    return repo


def _cache_home(repo: Path) -> Path:
    """The same scratch HOME _gate_env() gives every call against `repo` -- gate_cache.py
    resolves its default store under Path.home(), so a setup call made directly with this
    HOME lands in the exact store a later _gate(repo, ...) call will read."""
    return repo.parent / "scratch-home"


def _store_path(repo: Path) -> Path:
    return _cache_home(repo) / ".cache" / "secrag" / "gate-cache" / "store.json"


def _inject_stub_functions(repo: Path, *defs: str) -> None:
    """Overrides one or more function definitions (step_*, stack_up/stack_down,
    ollama_reachable) in the repo's own copy of gate.sh. Bash keeps only the LAST definition
    of a given name encountered while sourcing the file, so inserting fresh ones right before
    the runner section -- after every real step_*/stack_* definition, before the stub is ever
    called -- wins over the original without needing a real Docker/Postgres/Ollama stack.
    Re-stages the file so a cache key computed afterwards hashes the edited content, exactly
    like a real code change would."""
    path = repo / "scripts" / "gate.sh"
    content = path.read_text(encoding="utf-8")
    marker = "# --- runner " + "-" * 77
    assert marker in content, "runner-section marker not found -- gate.sh layout changed"
    content = content.replace(marker, "\n".join(defs) + "\n\n" + marker, 1)
    path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")


STUB_STACK_OK = (
    'stack_up() { STACK_ERROR=""; SEED_ERROR=""; }',
    "stack_down() { :; }",
    "ollama_reachable() { return 1; }",
)


def _fake_venv(tmp_path: Path) -> Path:
    """A `$GATE_VENV` whose `bin/python` is a real python3 -- `tool_version_python()` (and
    gate.sh's own `resolve_venv`/need_venv) need a python that actually runs; nothing in this
    block needs the rag_app package itself, since every stub below never imports it."""
    venv = tmp_path / "fakevenv"
    (venv / "bin").mkdir(parents=True)
    python3 = shutil.which("python3") or shutil.which("python")
    assert python3, "no python3 on PATH -- needed to fake a venv for the cache tests"
    os.symlink(python3, venv / "bin" / "python")
    return venv


def _fake_node_bin(bin_dir: Path, version: str = "v22.13.0") -> Path:
    """A directory with just a `node` script printing `version` -- `tool_version_node()`
    only ever shells out to `node --version`, so this is enough without a real Node.js."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    node = bin_dir / "node"
    node.write_text(f"#!/bin/sh\necho {version}\n", encoding="utf-8")
    node.chmod(0o755)
    return bin_dir


def _security_headers_env(tmp_path: Path, node_version: str = "v22.13.0") -> dict[str, str]:
    """`security-headers`'s own tool-versions probe needs `$PY` (python) and `node` to both
    resolve -- the cheapest cacheable step to drive end to end without Docker/Ollama/k3d."""
    venv = _fake_venv(tmp_path)
    node_bin = _fake_node_bin(tmp_path / f"fakebin-{node_version}", version=node_version)
    return {
        "GATE_CACHE_PY": "python3",
        "GATE_VENV": str(venv),
        "PATH": f"{node_bin}:{os.environ.get('PATH', '')}",
    }


@needs_tools
def test_cache_hit_skips_the_step_entirely(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-headers() { echo STUB-RAN; return 0; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-headers")
    env = _security_headers_env(tmp_path)

    first = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "STUB-RAN" in first.stdout
    assert "reused from" not in first.stdout  # nothing was cached yet

    second = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert second.returncode == 0, second.stdout + second.stderr
    assert "STUB-RAN" not in second.stdout  # the step itself was never invoked this time
    assert f"PASS (reused from {_rev_parse(repo)})" in second.stdout


@needs_tools
def test_cache_miss_runs_the_step_for_real_and_then_records_it(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-headers() { echo STUB-RAN; return 0; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-headers")
    env = _security_headers_env(tmp_path)

    proc = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "STUB-RAN" in proc.stdout
    assert "reused from" not in proc.stdout

    store = json.loads(_store_path(repo).read_text(encoding="utf-8"))
    records = store["records"]["security-headers"]
    assert len(records) == 1
    ((_, record),) = records.items()
    assert record["result"] == "PASS"


@needs_tools
def test_no_cache_always_wins_over_cache_even_with_a_stored_pass(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-headers() { echo STUB-RAN; return 0; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-headers")
    env = _security_headers_env(tmp_path)
    _gate(repo, "--only", "security-headers", "--cache", **env)  # populates the store

    proc = _gate(repo, "--only", "security-headers", "--cache", "--no-cache", **env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "STUB-RAN" in proc.stdout
    assert "reused from" not in proc.stdout


@needs_tools
def test_a_recorded_fail_is_never_reused(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-headers() { echo STUB-RAN; return 1; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-headers (always fails)")
    env = _security_headers_env(tmp_path)

    first = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert first.returncode == 1
    assert "STUB-RAN" in first.stdout

    second = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert second.returncode == 1
    assert "STUB-RAN" in second.stdout  # the old FAIL was never reused -- ran for real again
    assert "reused from" not in second.stdout


@needs_tools
def test_tool_version_change_misses_even_with_an_unchanged_fingerprint(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo, "step_security-headers() { echo STUB-RAN; return 0; }", *STUB_STACK_OK
    )
    _commit(repo, "stub security-headers")
    env_v1 = _security_headers_env(tmp_path, node_version="v22.13.0")

    _gate(repo, "--only", "security-headers", "--cache", **env_v1)
    same = _gate(repo, "--only", "security-headers", "--cache", **env_v1)
    assert "reused from" in same.stdout  # sanity: the SAME env really does hit

    env_v2 = dict(env_v1)
    env_v2["PATH"] = (
        f"{_fake_node_bin(tmp_path / 'fakebin-v24.0.0', version='v24.0.0')}:"
        f"{os.environ.get('PATH', '')}"
    )
    changed = _gate(repo, "--only", "security-headers", "--cache", **env_v2)
    assert changed.returncode == 0, changed.stdout + changed.stderr
    assert "STUB-RAN" in changed.stdout  # node version differs -- ran for real, not reused
    assert "reused from" not in changed.stdout


@needs_tools
def test_unresolvable_tool_version_never_caches_the_step(tmp_path: Path) -> None:
    """`eval`'s tool-versions probe needs `$PY` plus a real `backend/` package to resolve the
    configured model names and reach Ollama -- none of that exists in this throwaway repo, so
    it must never be cached, in either direction, however many times it runs."""
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(repo, "step_eval() { echo STUB-RAN; return 0; }", *STUB_STACK_OK)
    _commit(repo, "stub eval")

    first = _gate(repo, "--only", "eval", "--cache", GATE_CACHE_PY="python3")
    assert first.returncode == 0, first.stdout + first.stderr
    assert "STUB-RAN" in first.stdout
    assert "reused from" not in first.stdout

    second = _gate(repo, "--only", "eval", "--cache", GATE_CACHE_PY="python3")
    assert second.returncode == 0, second.stdout + second.stderr
    assert "STUB-RAN" in second.stdout  # never cached in the first place -- still runs
    assert "reused from" not in second.stdout


@needs_tools
def test_dirty_tree_refuses_cache_lookup_and_save(tmp_path: Path) -> None:
    repo = _make_cache_repo(tmp_path)
    _inject_stub_functions(
        repo,
        "step_security-headers() { echo STUB-RAN; "
        '[ -n "${STUB_FAIL:-}" ] && return 1; return 0; }',
        *STUB_STACK_OK,
    )
    _commit(repo, "stub security-headers (togglable)")
    env = _security_headers_env(tmp_path)

    clean = _gate(repo, "--only", "security-headers", "--cache", **env)
    assert clean.returncode == 0, clean.stdout + clean.stderr
    store_before = json.loads(_store_path(repo).read_text(encoding="utf-8"))
    records_before = store_before["records"]["security-headers"]
    assert len(records_before) == 1

    stray = repo / "stray-untracked.txt"
    stray.write_text("dirty\n", encoding="utf-8")
    try:
        dirty = _gate(repo, "--only", "security-headers", "--cache", STUB_FAIL="1", **env)
        assert dirty.returncode == 1, dirty.stdout + dirty.stderr  # the step itself FAILs
        assert "STUB-RAN" in dirty.stdout  # a dirty tree refuses the lookup -- ran for real
        assert "reused from" not in dirty.stdout
    finally:
        stray.unlink()

    store_after = json.loads(_store_path(repo).read_text(encoding="utf-8"))
    assert (
        store_after["records"]["security-headers"] == records_before
    ), "a dirty-tree run must never write to the cache store at all"


@needs_tools
def test_an_uncacheable_step_ignores_cache_entirely(tmp_path: Path) -> None:
    """`git-modes` has no declared fingerprint -- --cache never changes its behaviour."""
    repo = _make_cache_repo(tmp_path)
    proc = _gate(repo, "--only", "git-modes", "--cache", GATE_CACHE_PY="python3")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "reused from" not in proc.stdout


@needs_tools
def test_full_with_cache_drops_pytest_but_keeps_ci_parity(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "full", "0", "1")
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "pytest" not in lines
    assert "ci-parity" in lines


@needs_tools
def test_full_without_cache_keeps_both_pytest_and_ci_parity(tmp_path: Path) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "full", "0", "0")
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert "pytest" in lines
    assert "ci-parity" in lines


@needs_tools
def test_fast_mode_dedupe_argument_is_a_no_op(tmp_path: Path) -> None:
    """A developer's own --fast run never drops pytest, whatever the 3rd arg is -- the dedupe
    only applies to full/final in resolve_steps_for_mode()."""
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "fast", "0", "1")
    assert proc.returncode == 0, proc.stderr
    assert "pytest" in proc.stdout.splitlines()


@needs_tools
def test_cache_cli_flags_parse_without_an_unknown_argument_error(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    proc = _gate(
        repo,
        "--full",
        "--cache",
        "--no-cache",
        "--list",
        HOME=str(_cache_home(repo)),
        GATE_LOCK_FILE=str(tmp_path / "lock"),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "unknown argument" not in proc.stderr


@needs_tools
def test_timing_class_steps_run_before_eval_and_adversarial_eval_in_full_order(
    tmp_path: Path,
) -> None:
    proc = _gate(_make_repo(tmp_path), "--resolve-steps", "full", "0", "0")
    assert proc.returncode == 0, proc.stderr
    order = proc.stdout.split()
    assert order.index("erasure-scale") < order.index("eval")
    assert order.index("latency") < order.index("eval")
    assert order.index("latency") < order.index("adversarial-eval")
    assert order.index("erasure-scale") < order.index("restart-check")
    assert order.index("latency") < order.index("restart-check")


# --- --timing state: atomic write, corrupt state, descendant sha, concurrent read ----------


@needs_tools
def test_timing_check_corrupt_state_file_is_a_clean_fail_not_a_crash(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    state = tmp_path / "state"
    state.write_bytes(b"not-a-valid-state-file\n\x00binary-garbage\xff\n")
    proc = _gate(repo, "--timing-check", "HEAD", GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 1
    assert "Traceback" not in proc.stderr
    assert "not PASS" in proc.stderr


@needs_tools
def test_timing_check_fails_when_the_recorded_sha_is_a_descendant_of_the_target(
    tmp_path: Path,
) -> None:
    """The recorded PASS belongs to a commit NEWER than the one being promoted (on the SAME
    linear history, unlike the sibling-branch case covered elsewhere) -- still not an
    ancestor of the (older) target, so this must fail exactly like any other mismatch."""
    repo = _make_repo(tmp_path)
    _commit(repo, "base")
    base = _rev_parse(repo)
    (repo / "extra.txt").write_text("x\n", encoding="utf-8")
    _commit(repo, "newer")
    newer = _rev_parse(repo)
    state = tmp_path / "state"
    state.write_text(f"sha={newer}\nresult=PASS\nat=2026-12-25T00:00:00Z\n", encoding="utf-8")
    proc = _gate(repo, "--timing-check", base, GATE_TIMING_STATE_FILE=str(state))
    assert proc.returncode == 1
    assert "not an ancestor" in proc.stderr


@needs_tools
def test_timing_state_write_is_atomic_under_concurrent_writers_and_readers(
    tmp_path: Path,
) -> None:
    """Several real --timing runs (same state file, serialised by the shared gate lock) race
    against several concurrent --timing-status reads (which never take that lock). Every read
    must see either "absent" or a fully well-formed 3-line record -- never a half-written
    file -- proving write_timing_state()'s temp-file-plus-rename is atomic."""
    repo = _make_repo(tmp_path)
    loadavg = tmp_path / "loadavg"
    loadavg.write_text("0.1 0.1 0.1 1/1 1\n", encoding="utf-8")
    state = tmp_path / "state"
    lock = tmp_path / "lock"

    def writer() -> subprocess.CompletedProcess[str]:
        return _gate(
            repo,
            "--timing",
            GATE_LOADAVG_FILE=str(loadavg),
            GATE_TIMING_STEPS="secrets",
            GATE_TIMING_STATE_FILE=str(state),
            GATE_LOCK_FILE=str(lock),
        )

    def reader() -> subprocess.CompletedProcess[str]:
        return _gate(repo, "--timing-status", GATE_TIMING_STATE_FILE=str(state))

    with ThreadPoolExecutor(max_workers=16) as pool:
        writers = [pool.submit(writer) for _ in range(6)]
        readers = [pool.submit(reader) for _ in range(10)]
        writer_results = [f.result() for f in writers]
        reader_results = [f.result() for f in readers]

    for proc in writer_results:
        assert proc.returncode == 0, proc.stdout + proc.stderr

    line_re = re.compile(r"^(sha=\S*|result=(PASS|FAIL|INCONCLUSIVE)|at=\S*)$")
    for proc in reader_results:
        out = proc.stdout.strip()
        if "no --timing lane result recorded" in out:
            continue
        lines = out.splitlines()
        assert len(lines) == 3, f"torn/partial read: {out!r}"
        assert [line.split("=")[0] for line in lines] == ["sha", "result", "at"]
        for line in lines:
            assert line_re.match(line), f"corrupt line in a torn read: {line!r}"

    final_lines = state.read_text(encoding="utf-8").splitlines()
    assert len(final_lines) == 3
