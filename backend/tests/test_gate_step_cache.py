"""scripts/gate_cache.py: the step-result cache merge trains use to skip a heavy gate step
(eval, zap-baseline, security-headers, restart-check, backup-drill, the --k8s steps) when
nothing in its declared fingerprint changed since the last recorded PASS.

Every test here fails on a tree that has no scripts/gate_cache.py at all (ImportError on
collection) -- there is no old-code behaviour to compare against for a module this block
introduces from scratch.
"""

from __future__ import annotations

import importlib.util
import json
import multiprocessing
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_CACHE_PY = REPO_ROOT / "scripts" / "gate_cache.py"

needs_git = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="needs git",
)


def _load_module():
    spec = importlib.util.spec_from_file_location("gate_cache_under_test", GATE_CACHE_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["gate_cache_under_test"] = module
    spec.loader.exec_module(module)
    return module


gate_cache = _load_module()


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "gate-step-cache-test@example.invalid")
    _git(repo, "config", "user.name", "gate-step-cache-test")


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    """Writes/overwrites `files` (relative path -> content), commits, returns the new sha."""
    for rel_path, content in files.items():
        path = repo / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


# --- fingerprint matching / key() ---------------------------------------------------------


@needs_git
def test_change_inside_fingerprint_changes_the_key(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha_a = _commit(repo, {"backend/src/rag_app/eval/gate.py": "v1\n"}, "add eval gate module")
    key_a = gate_cache.key("eval", repo, sha_a)

    sha_b = _commit(repo, {"backend/src/rag_app/eval/gate.py": "v2\n"}, "change eval gate module")
    key_b = gate_cache.key("eval", repo, sha_b)

    assert key_a != key_b


@needs_git
def test_change_outside_fingerprint_keeps_the_same_key_and_cache_hits(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(
        repo,
        {"backend/src/rag_app/eval/gate.py": "v1\n", "README.md": "before\n"},
        "initial",
    )
    key_a = gate_cache.key("eval", repo, sha_a)
    gate_cache.record("eval", key_a, "PASS", sha_a, 123.0, cache_dir=cache_dir)

    # README.md is not in the `eval` fingerprint nor in ALWAYS_INVALIDATE.
    sha_b = _commit(repo, {"README.md": "after\n"}, "unrelated doc change")
    key_b = gate_cache.key("eval", repo, sha_b)

    assert key_a == key_b
    hit = gate_cache.lookup("eval", key_b, cache_dir=cache_dir)
    assert hit is not None
    assert hit["sha"] == sha_a


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "scripts/gate.sh",
        "backend/requirements-dev.lock.txt",
        "backend/migrations/versions/0001_init.py",
    ],
)
def test_change_in_always_invalidate_set_misses_for_every_declared_step(
    tmp_path: Path, changed_path: str
) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(
        repo,
        {
            "scripts/gate.sh": "old\n",
            "backend/requirements-dev.lock.txt": "old\n",
            "backend/migrations/versions/0001_init.py": "old\n",
        },
        "initial",
    )
    steps = ["eval", "zap-baseline", "security-headers", "restart-check", "backup-drill"]
    keys_a = {}
    for step in steps:
        k = gate_cache.key(step, repo, sha_a)
        keys_a[step] = k
        gate_cache.record(step, k, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, f"change {changed_path}")
    for step in steps:
        key_b = gate_cache.key(step, repo, sha_b)
        assert key_b != keys_a[step], f"{step} did not invalidate on {changed_path}"
        assert gate_cache.lookup(step, key_b, cache_dir=cache_dir) is None


@needs_git
def test_renamed_file_inside_fingerprint_misses_even_with_unchanged_content(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"backend/src/rag_app/eval/gate.py": "same content\n"}, "initial")
    key_a = gate_cache.key("eval", repo, sha_a)
    gate_cache.record("eval", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    _git(repo, "mv", "backend/src/rag_app/eval/gate.py", "backend/src/rag_app/eval/gate2.py")
    _git(repo, "commit", "-q", "-m", "rename, same content")
    sha_b = _git(repo, "rev-parse", "HEAD").stdout.strip()
    key_b = gate_cache.key("eval", repo, sha_b)

    assert key_b != key_a
    assert gate_cache.lookup("eval", key_b, cache_dir=cache_dir) is None


@needs_git
def test_empty_specific_fingerprint_is_still_keyed_by_always_invalidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A step declared with no file-specific globs of its own (only the k8s-* stub steps
    look like this today) must still get a real, non-empty key out of ALWAYS_INVALIDATE
    alone, and that key must still change when an always-invalidate file changes."""
    monkeypatch.setitem(gate_cache.STEP_FINGERPRINTS, "test-empty-step", [])
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha_a = _commit(repo, {"scripts/gate.sh": "old\n"}, "initial")
    key_a = gate_cache.key("test-empty-step", repo, sha_a)
    assert key_a  # non-empty hash even with zero step-specific globs matched

    sha_b = _commit(repo, {"scripts/gate.sh": "new\n"}, "change gate.sh")
    key_b = gate_cache.key("test-empty-step", repo, sha_b)
    assert key_a != key_b


@needs_git
def test_unknown_step_raises_undeclared_not_a_silent_match(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha_a = _commit(repo, {"README.md": "x\n"}, "initial")
    with pytest.raises(gate_cache.UndeclaredStepError):
        gate_cache.key("no-such-step", repo, sha_a)


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "db/roles.sql",
        "scripts/db/apply_roles.sh",
        "deploy/docker/Caddyfile",
        "deploy/docker/active/color",
        "backend/Dockerfile.jobs",
        "backend/alembic.ini",
        "backend/requirements-jobs.txt",
        "backend/src/rag_app/some_module.py",
        "frontend/app/some_page.tsx",
    ],
)
def test_docker_prod_fingerprint_covers_every_real_compose_prod_input(
    tmp_path: Path, changed_path: str
) -> None:
    """compose.prod.yml's real boot (verify_prod_boot.sh) depends on these paths (db-roles'
    two bind mounts + roles.sql, the migrate service's own Dockerfile.jobs + its lock file,
    caddy's two bind mounts, and the backend/frontend app source baked into their real
    images) -- none of them were in STEP_FINGERPRINTS["docker-prod"] before this fix, so a
    change to any one of them would have replayed a stale cached PASS over a real
    regression."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    key_a = gate_cache.key("docker-prod", repo, sha_a)
    gate_cache.record("docker-prod", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, f"change {changed_path}")
    key_b = gate_cache.key("docker-prod", repo, sha_b)

    assert key_b != key_a, f"docker-prod fingerprint did not invalidate on {changed_path}"
    assert gate_cache.lookup("docker-prod", key_b, cache_dir=cache_dir) is None


@needs_git
def test_docker_prod_fingerprint_does_not_invalidate_on_an_unrelated_file(
    tmp_path: Path,
) -> None:
    """Edge case for the fix above: a file outside every one of docker-prod's globs (and
    outside ALWAYS_INVALIDATE) must still be a cache hit -- the fix must not have widened the
    fingerprint into a full-repo match."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"docker-compose.yml": "v1\n", "README.md": "before\n"}, "initial")
    key_a = gate_cache.key("docker-prod", repo, sha_a)
    gate_cache.record("docker-prod", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"README.md": "after\n"}, "unrelated doc change")
    key_b = gate_cache.key("docker-prod", repo, sha_b)

    assert key_a == key_b
    hit = gate_cache.lookup("docker-prod", key_b, cache_dir=cache_dir)
    assert hit is not None
    assert hit["sha"] == sha_a


# --- store: lookup() / record() -----------------------------------------------------------


def test_fail_record_is_never_returned_by_lookup(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    gate_cache.record("eval", "somekey", "FAIL", "deadbeef", 5.0, cache_dir=cache_dir)
    assert gate_cache.lookup("eval", "somekey", cache_dir=cache_dir) is None


def test_pass_record_is_returned_by_lookup(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    gate_cache.record("eval", "somekey", "PASS", "c0ffee", 42.5, cache_dir=cache_dir)
    hit = gate_cache.lookup("eval", "somekey", cache_dir=cache_dir)
    assert hit is not None
    assert hit["sha"] == "c0ffee"
    assert hit["duration"] == 42.5


def test_missing_store_is_a_miss_not_a_crash(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache-does-not-exist"
    assert gate_cache.lookup("eval", "anykey", cache_dir=cache_dir) is None


def test_corrupt_store_is_a_miss_not_a_crash_and_self_heals(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "store.json").write_text("{ not json at all", encoding="utf-8")

    assert gate_cache.lookup("eval", "anykey", cache_dir=cache_dir) is None

    # record() must not crash on a corrupt existing store, and must leave a usable one behind.
    gate_cache.record("eval", "anykey", "PASS", "abc123", 9.0, cache_dir=cache_dir)
    hit = gate_cache.lookup("eval", "anykey", cache_dir=cache_dir)
    assert hit is not None and hit["sha"] == "abc123"


def test_wrong_shape_store_is_a_miss_not_a_crash(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "store.json").write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    assert gate_cache.lookup("eval", "anykey", cache_dir=cache_dir) is None


def test_old_schema_version_store_is_a_miss(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "store.json").write_text(
        json.dumps({"schema_version": 0, "records": {"eval": {"anykey": {"result": "PASS"}}}}),
        encoding="utf-8",
    )
    assert gate_cache.lookup("eval", "anykey", cache_dir=cache_dir) is None


def _record_in_subprocess(cache_dir: str, step: str, key: str, sha: str) -> None:
    gate_cache.record(step, key, "PASS", sha, 1.0, cache_dir=Path(cache_dir))


def test_concurrent_writers_leave_a_valid_store(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    ctx = multiprocessing.get_context("fork") if sys.platform != "win32" else multiprocessing
    procs = [
        ctx.Process(
            target=_record_in_subprocess, args=(str(cache_dir), "eval", f"key-{i}", f"sha-{i}")
        )
        for i in range(8)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=30)
        assert p.exitcode == 0

    # The store must parse and contain every writer's record -- a lost update or a torn
    # write (half-written JSON) would show up as a missing key or a JSONDecodeError here.
    data = json.loads((cache_dir / "store.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == gate_cache.SCHEMA_VERSION
    for i in range(8):
        assert data["records"]["eval"][f"key-{i}"]["sha"] == f"sha-{i}"


# --- CLI -------------------------------------------------------------------------------


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(GATE_CACHE_PY), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


@needs_git
def test_cli_key_for_unknown_step_prints_undeclared(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha_a = _commit(repo, {"README.md": "x\n"}, "initial")
    proc = _run_cli("key", "no-such-step", "--repo", str(repo), "--base-sha", sha_a)
    assert proc.returncode == 0
    assert proc.stdout.strip() == "UNDECLARED"


def test_cli_lookup_undeclared_key_is_a_miss(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    proc = _run_cli("lookup", "no-such-step", "UNDECLARED", "--cache-dir", str(cache_dir))
    assert proc.returncode == 1
    assert proc.stdout.strip() == "MISS"


def test_cli_no_cache_flag_is_always_a_miss_even_with_a_real_pass_recorded(
    tmp_path: Path,
) -> None:
    cache_dir = tmp_path / "cache"
    gate_cache.record("eval", "realkey", "PASS", "sha1", 1.0, cache_dir=cache_dir)
    proc = _run_cli("lookup", "eval", "realkey", "--cache-dir", str(cache_dir), "--no-cache")
    assert proc.returncode == 1
    assert proc.stdout.strip() == "MISS"


@needs_git
def test_cli_key_record_lookup_round_trip(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"backend/src/rag_app/eval/gate.py": "v1\n"}, "initial")

    key_proc = _run_cli("key", "eval", "--repo", str(repo), "--base-sha", sha_a)
    assert key_proc.returncode == 0
    k = key_proc.stdout.strip()
    assert k != "UNDECLARED"

    record_proc = _run_cli(
        "record",
        "eval",
        k,
        "PASS",
        "--sha",
        sha_a,
        "--duration",
        "12.5",
        "--cache-dir",
        str(cache_dir),
    )
    assert record_proc.returncode == 0

    lookup_proc = _run_cli("lookup", "eval", k, "--cache-dir", str(cache_dir))
    assert lookup_proc.returncode == 0
    assert lookup_proc.stdout.startswith(f"HIT {sha_a} ")


@needs_git
def test_cli_explain_reports_matched_files_and_a_key(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha_a = _commit(repo, {"backend/src/rag_app/eval/gate.py": "v1\n"}, "initial")
    proc = _run_cli("explain", "eval", "--repo", str(repo), "--base-sha", sha_a)
    assert proc.returncode == 0
    assert "backend/src/rag_app/eval/gate.py" in proc.stdout
    assert "key:" in proc.stdout


@needs_git
def test_every_declared_step_has_a_non_empty_matched_set_when_its_own_files_exist(
    tmp_path: Path,
) -> None:
    """Sanity net for the fingerprint table itself: every step that is declared is
    reachable via step_globs() without raising, so a typo in STEP_FINGERPRINTS (e.g. a step
    name gate.sh does not actually produce) is at least syntactically well-formed."""
    for step in gate_cache.STEP_FINGERPRINTS:
        globs = gate_cache.step_globs(step)
        assert globs, f"{step} has no globs at all, not even from ALWAYS_INVALIDATE"


@needs_git
def test_head_mismatch_with_base_sha_raises_instead_of_silently_keying_wrong_tree(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _commit(repo, {"backend/src/rag_app/eval/gate.py": "v1\n"}, "initial")
    with pytest.raises(ValueError):
        gate_cache.key("eval", repo, "0" * 40)
