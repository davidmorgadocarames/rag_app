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
import re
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
        "backend/alembic.ini",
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


# --- real-input coverage added by this fingerprint-completeness pass ---------------------
#
# Each test below targets one input the fingerprint table previously missed (an unrelated
# file could change and the cache would still replay a stale PASS). Every case fails against
# the pre-fix gate_cache.py -- see the block report for the red-on-old-code proof.


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "db/roles.sql",
        "scripts/db/apply_roles.sh",
        "scripts/db/scram_verifier.pl",
        "backend/src/rag_app/devtools/gate_compose.py",
    ],
)
def test_gate_stack_role_setup_change_invalidates_every_gate_stack_step(
    tmp_path: Path, changed_path: str
) -> None:
    """stack_up() (gate.sh) applies db/roles.sql through apply_roles.sh (which shells out to
    scram_verifier.pl) and checks isolation through gate_compose.py before every
    eval/zap-baseline/security-headers/backup-drill run -- a bug in any of those four files
    must bust all four steps' cached PASS."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    steps = ["eval", "zap-baseline", "security-headers", "backup-drill"]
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
def test_gate_stack_unrelated_file_does_not_invalidate(tmp_path: Path) -> None:
    """Edge case for the gate-stack family above: a file outside every gate-stack input and
    outside each step's own fingerprint must leave the key (and a recorded PASS) untouched."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"docs/unrelated.md": "before\n"}, "initial")
    key_a = gate_cache.key("eval", repo, sha_a)
    gate_cache.record("eval", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"docs/unrelated.md": "after\n"}, "unrelated doc change")
    key_b = gate_cache.key("eval", repo, sha_b)
    assert key_a == key_b
    assert gate_cache.lookup("eval", key_b, cache_dir=cache_dir) is not None


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "backend/Dockerfile.jobs",
        "backend/requirements-jobs.txt",
        "db/roles.sql",
        "scripts/db/apply_roles.sh",
        "scripts/db/scram_verifier.pl",
    ],
)
def test_restart_check_real_compose_stack_inputs_invalidate(
    tmp_path: Path, changed_path: str
) -> None:
    """restart-check runs the REAL docker-compose.yml, whose `db-roles` service applies
    db/roles.sql via apply_roles.sh/scram_verifier.pl and whose `migrate` service builds
    backend/Dockerfile.jobs (+ requirements-jobs.txt) -- restart-check uses its own compose
    files, not compose.gate.yml, so it needs its own copy of these inputs."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    key_a = gate_cache.key("restart-check", repo, sha_a)
    gate_cache.record("restart-check", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, f"change {changed_path}")
    key_b = gate_cache.key("restart-check", repo, sha_b)
    assert key_b != key_a
    assert gate_cache.lookup("restart-check", key_b, cache_dir=cache_dir) is None


@needs_git
def test_restart_check_unrelated_file_does_not_invalidate(tmp_path: Path) -> None:
    """Edge case for restart-check: frontend files are outside its fingerprint (it checks
    the backend + its own compose files only), so a frontend-only change must stay a hit."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"frontend/package.json": "before\n"}, "initial")
    key_a = gate_cache.key("restart-check", repo, sha_a)
    gate_cache.record("restart-check", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"frontend/package.json": "after\n"}, "frontend-only change")
    key_b = gate_cache.key("restart-check", repo, sha_b)
    assert key_a == key_b
    assert gate_cache.lookup("restart-check", key_b, cache_dir=cache_dir) is not None


# --- restart-check's ignored-.env-value digest --------------------------------------------
#
# docker-compose.yml's db-roles/migrate/backend services read several `${VAR:-default}`/
# `${VAR:?}` entries from an optional root .env (or the process environment, which compose
# prefers) -- key() folds a digest of those values into restart-check's own key. A minimal
# synthetic docker-compose.yml (not the real repo's) keeps each case focused: one secret-named
# var (SECRAG_APP_PASSWORD/DATA_MASTER_KEY/CLIENT_IP_HMAC_KEYS, by this repo's _SECRET/_KEY/
# _PASSWORD suffix convention) and a few non-secret ones (ENV, AUTH_MODE, DAILY_ANSWER_CAP).

# No literal "scheme://user:pass@host" connection string anywhere below (gitleaks'
# secrag-postgres-url-with-password rule matches that shape even with a dev placeholder
# password) -- only the `${VAR...}` interpolation forms this fixture actually needs to
# exercise _compose_env_var_names().
_MINIMAL_RESTART_CHECK_COMPOSE = """\
services:
  db:
    image: pgvector/pgvector:pg16
  db-roles:
    image: pgvector/pgvector:pg16
    environment:
      SECRAG_APP_PASSWORD: ${SECRAG_APP_PASSWORD:?set it}
  migrate:
    build: ./backend
    environment:
      ENV: ${ENV:-prod}
  backend:
    build: ./backend
    environment:
      DATA_MASTER_KEY: ${DATA_MASTER_KEY:?set it}
      AUTH_MODE: ${AUTH_MODE:-enterprise}
      DAILY_ANSWER_CAP: ${DAILY_ANSWER_CAP:-1000}
  frontend:
    build: ./frontend
    environment:
      CLIENT_IP_HMAC_KEYS: ${CLIENT_IP_HMAC_KEYS:?set it}
"""

_ENV_DIGEST_ENV_VARS = (
    "ENV",
    "AUTH_MODE",
    "DAILY_ANSWER_CAP",
    "SECRAG_APP_PASSWORD",
    "DATA_MASTER_KEY",
    "CLIENT_IP_HMAC_KEYS",
)


@pytest.fixture(autouse=True)
def _clean_env_digest_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    """None of this suite's cases should be influenced by the real shell environment."""
    for name in _ENV_DIGEST_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _commit_minimal_restart_check_repo(repo: Path) -> str:
    return _commit(repo, {"docker-compose.yml": _MINIMAL_RESTART_CHECK_COMPOSE}, "minimal compose")


@needs_git
def test_restart_check_env_var_change_invalidates(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)
    key_a = gate_cache.key("restart-check", repo, sha)
    gate_cache.record("restart-check", key_a, "PASS", sha, 1.0, cache_dir=cache_dir)

    (repo / ".env").write_text("AUTH_MODE=dev\n", encoding="utf-8")
    key_b = gate_cache.key("restart-check", repo, sha)

    assert key_b != key_a, "a changed docker-compose.yml-interpolated .env value must invalidate"
    assert gate_cache.lookup("restart-check", key_b, cache_dir=cache_dir) is None


@needs_git
def test_restart_check_unrelated_env_var_does_not_invalidate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)
    key_a = gate_cache.key("restart-check", repo, sha)
    gate_cache.record("restart-check", key_a, "PASS", sha, 1.0, cache_dir=cache_dir)

    (repo / ".env").write_text("SOME_UNRELATED_SETTING=hello\n", encoding="utf-8")
    key_b = gate_cache.key("restart-check", repo, sha)

    assert key_b == key_a, "a .env var no restart-check service interpolates must not invalidate"
    assert gate_cache.lookup("restart-check", key_b, cache_dir=cache_dir) is not None


@needs_git
def test_restart_check_secret_named_env_var_is_excluded_from_the_digest(tmp_path: Path) -> None:
    """DATA_MASTER_KEY/SECRAG_APP_PASSWORD/CLIENT_IP_HMAC_KEYS are credential-shaped (this
    repo's _KEY/_PASSWORD suffix convention) -- their VALUE is never read, so changing one
    alone must not change restart-check's key."""
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)
    key_a = gate_cache.key("restart-check", repo, sha)

    (repo / ".env").write_text(
        "DATA_MASTER_KEY=some-secret-value-one\n"
        "SECRAG_APP_PASSWORD=some-secret-value-two\n"
        "CLIENT_IP_HMAC_KEYS=some-secret-value-three\n",
        encoding="utf-8",
    )
    key_b = gate_cache.key("restart-check", repo, sha)

    assert key_b == key_a


@needs_git
def test_restart_check_missing_env_file_still_works(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)
    assert not (repo / ".env").exists()

    key_value = gate_cache.key("restart-check", repo, sha)

    assert isinstance(key_value, str) and len(key_value) == 64  # sha256 hex digest, no crash


@needs_git
def test_restart_check_process_env_overrides_env_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """compose prefers the shell/process environment over an optional root .env -- the digest
    must follow the same precedence."""
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)

    (repo / ".env").write_text("AUTH_MODE=from-env-file\n", encoding="utf-8")
    key_env_file = gate_cache.key("restart-check", repo, sha)

    monkeypatch.setenv("AUTH_MODE", "from-process-env")
    key_process_env = gate_cache.key("restart-check", repo, sha)
    assert key_process_env != key_env_file

    # Changing the (now-ignored) .env value while the process env var stays set must not
    # move the key again -- the process env value wins outright, not merely "first write".
    (repo / ".env").write_text("AUTH_MODE=a-different-env-file-value\n", encoding="utf-8")
    key_process_env_again = gate_cache.key("restart-check", repo, sha)
    assert key_process_env_again == key_process_env


@needs_git
def test_restart_check_env_value_never_appears_in_key_or_explain_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    sha = _commit_minimal_restart_check_repo(repo)
    canary_value = "CANARY-" + "VALUE-SHOULD-NEVER-LEAK-9f3c2a"
    (repo / ".env").write_text(
        f"AUTH_MODE={canary_value}\nDATA_MASTER_KEY={canary_value}\n", encoding="utf-8"
    )

    key_value = gate_cache.key("restart-check", repo, sha)
    assert canary_value not in key_value

    proc = subprocess.run(
        [
            sys.executable,
            str(GATE_CACHE_PY),
            "explain",
            "restart-check",
            "--repo",
            str(repo),
            "--base-sha",
            sha,
        ],
        capture_output=True,
        text=True,
        check=True,
        cwd=str(repo),
    )
    assert canary_value not in proc.stdout
    assert canary_value not in proc.stderr
    captured = capsys.readouterr()
    assert canary_value not in captured.out
    assert canary_value not in captured.err


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "backend/src/rag_app/mfa.py",
        "backend/src/rag_app/admin.py",
        "backend/src/rag_app/authz.py",
    ],
)
@pytest.mark.parametrize("step", ["zap-baseline", "security-headers"])
def test_zap_and_security_headers_whole_backend_source_invalidates(
    tmp_path: Path, step: str, changed_path: str
) -> None:
    """Both steps boot the real app via `create_app`, which imports essentially all of
    backend/src/rag_app/** -- a security-relevant module outside the old, narrow
    api.py/security.py/csp_report.py/csrf.py list must still bust the cache."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    key_a = gate_cache.key(step, repo, sha_a)
    gate_cache.record(step, key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, f"change {changed_path}")
    key_b = gate_cache.key(step, repo, sha_b)
    assert key_b != key_a
    assert gate_cache.lookup(step, key_b, cache_dir=cache_dir) is None


@needs_git
@pytest.mark.parametrize("step", ["backup-drill", "k8s-backup-objlock", "k8s-chaos"])
def test_s3_objlock_change_invalidates_every_step_that_calls_it(tmp_path: Path, step: str) -> None:
    """scripts/backup/local/s3_objlock.py is the object-lock enforcement logic all three
    steps exist to prove (backup-drill, k8s-backup-objlock directly; k8s-chaos through
    deploy-local.sh's own call to it) -- a bug there must bust all three caches."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"scripts/backup/local/s3_objlock.py": "old\n"}, "initial")
    key_a = gate_cache.key(step, repo, sha_a)
    gate_cache.record(step, key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"scripts/backup/local/s3_objlock.py": "new\n"}, "change s3_objlock.py")
    key_b = gate_cache.key(step, repo, sha_b)
    assert key_b != key_a
    assert gate_cache.lookup(step, key_b, cache_dir=cache_dir) is None


@needs_git
def test_backup_drill_test_file_invalidates_but_not_the_k8s_steps(tmp_path: Path) -> None:
    """test_s3_objlock.py is run directly by backup-drill (gate.sh) but never by
    k8s-backup-objlock or k8s-chaos -- it must invalidate only backup-drill."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    changed_path = "scripts/backup/local/test_s3_objlock.py"
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    steps = ["backup-drill", "k8s-backup-objlock", "k8s-chaos"]
    keys_a = {s: gate_cache.key(s, repo, sha_a) for s in steps}
    for s in steps:
        gate_cache.record(s, keys_a[s], "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, "change test_s3_objlock.py")
    key_b = {s: gate_cache.key(s, repo, sha_b) for s in steps}
    assert key_b["backup-drill"] != keys_a["backup-drill"]
    assert key_b["k8s-backup-objlock"] == keys_a["k8s-backup-objlock"]
    assert key_b["k8s-chaos"] == keys_a["k8s-chaos"]


@needs_git
def test_k8s_chaos_roles_admin_repair_change_invalidates(tmp_path: Path) -> None:
    """deploy-local.sh (k8s-chaos's declared fingerprint file) itself calls
    roles-admin-repair.sh as part of the same apply this step runs -- a change there must
    bust the cache even though deploy-local.sh's own content is unchanged."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    changed_path = "scripts/k8s/roles-admin-repair.sh"
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    key_a = gate_cache.key("k8s-chaos", repo, sha_a)
    gate_cache.record("k8s-chaos", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, "change roles-admin-repair.sh")
    key_b = gate_cache.key("k8s-chaos", repo, sha_b)
    assert key_b != key_a
    assert gate_cache.lookup("k8s-chaos", key_b, cache_dir=cache_dir) is None


@needs_git
def test_k8s_chaos_unrelated_k8s_script_does_not_invalidate(tmp_path: Path) -> None:
    """Edge case for the k8s-chaos family: a script outside its traced call graph (not
    deploy-local.sh, not s3_objlock.py, not roles-admin-repair.sh) must stay a hit."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {"scripts/k8s/install-tools.sh": "before\n"}, "initial")
    key_a = gate_cache.key("k8s-chaos", repo, sha_a)
    gate_cache.record("k8s-chaos", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"scripts/k8s/install-tools.sh": "after\n"}, "unrelated k8s script")
    key_b = gate_cache.key("k8s-chaos", repo, sha_b)
    assert key_a == key_b
    assert gate_cache.lookup("k8s-chaos", key_b, cache_dir=cache_dir) is not None


def _cache_steps_from_gate_sh() -> list[str]:
    """Parses the single `CACHE_STEPS="..."` line gate.sh declares (scripts/gate.sh) -- the
    authoritative list of step names the gate itself treats as cacheable."""
    gate_sh = REPO_ROOT / "scripts" / "gate.sh"
    text = gate_sh.read_text(encoding="utf-8")
    match = re.search(r'^CACHE_STEPS="([^"]*)"', text, re.MULTILINE)
    assert match, 'scripts/gate.sh has no CACHE_STEPS="..." line to parse'
    return match.group(1).split()


@needs_git
def test_every_cache_step_in_gate_sh_has_a_declared_fingerprint() -> None:
    """Guard test: every step name gate.sh's own CACHE_STEPS lists must have a
    STEP_FINGERPRINTS entry -- an UNDECLARED step is always run for real (never a silent
    full-repo match), so a step missing here would mean "no caching ever attempted",
    silently, which is safe but defeats the point of adding it to CACHE_STEPS at all."""
    cache_steps = _cache_steps_from_gate_sh()
    assert cache_steps, "CACHE_STEPS parsed empty -- parsing regressed"
    missing = [s for s in cache_steps if s not in gate_cache.STEP_FINGERPRINTS]
    assert not missing, f"CACHE_STEPS lists steps with no STEP_FINGERPRINTS entry: {missing}"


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


@needs_git
@pytest.mark.parametrize(
    "changed_path",
    [
        "deploy/k8s/sandbox/image/Dockerfile",
        "deploy/k8s/sandbox/image/smoke_test.sh",
        "deploy/k8s/sandbox/image/semgrep-rules/sql_injection.yaml",
        "deploy/k8s/sandbox/image/eslint-security.config.js",
        "deploy/k8s/sandbox/deployment.yaml",
        "backend/src/rag_app/codefix/sandbox_service.py",
        "backend/src/rag_app/__init__.py",
        "backend/eval/code_golden_set.json",
    ],
)
def test_sandbox_image_fingerprint_covers_every_real_build_and_fixture_input(
    tmp_path: Path, changed_path: str
) -> None:
    """smoke_test.sh builds the image from the Dockerfile (which COPYs only
    backend/src/rag_app/__init__.py and codefix/**, plus the semgrep rules/eslint config),
    reads the real runtime shape from deployment.yaml, and reads its 4 fixtures from
    code_golden_set.json -- a change to any one of them can change the step's outcome, so a
    stale cached PASS must never survive it."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(repo, {changed_path: "old\n"}, "initial")
    key_a = gate_cache.key("sandbox-image", repo, sha_a)
    gate_cache.record("sandbox-image", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {changed_path: "new\n"}, f"change {changed_path}")
    key_b = gate_cache.key("sandbox-image", repo, sha_b)

    assert key_b != key_a, f"sandbox-image fingerprint did not invalidate on {changed_path}"
    assert gate_cache.lookup("sandbox-image", key_b, cache_dir=cache_dir) is None


@needs_git
def test_sandbox_image_fingerprint_does_not_invalidate_on_an_unrelated_file(
    tmp_path: Path,
) -> None:
    """A file outside every one of sandbox-image's globs (and outside ALWAYS_INVALIDATE) must
    still be a cache hit -- the fingerprint must not have widened into a full-repo match."""
    repo = tmp_path / "repo"
    cache_dir = tmp_path / "cache"
    _init_repo(repo)
    sha_a = _commit(
        repo,
        {"deploy/k8s/sandbox/image/Dockerfile": "v1\n", "README.md": "before\n"},
        "initial",
    )
    key_a = gate_cache.key("sandbox-image", repo, sha_a)
    gate_cache.record("sandbox-image", key_a, "PASS", sha_a, 1.0, cache_dir=cache_dir)

    sha_b = _commit(repo, {"README.md": "after\n"}, "unrelated doc change")
    key_b = gate_cache.key("sandbox-image", repo, sha_b)

    assert key_a == key_b
    hit = gate_cache.lookup("sandbox-image", key_b, cache_dir=cache_dir)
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


def test_every_non_glob_fingerprint_path_exists_in_the_repo() -> None:
    """A literal (non-glob) path in STEP_FINGERPRINTS that no longer exists is a dead entry --
    it can never match anything in matched_entries() (which only ever sees `git ls-files`'
    tracked paths), so it silently stops fingerprinting whatever it used to cover. This test
    runs against the REAL repo tree (REPO_ROOT), not a throwaway git repo like the rest of this
    file, specifically so a file deleted by a later commit (e.g. the Azure Blob backup module
    removed during a cleanup pass) gets caught here instead of leaving a
    silent dead entry behind."""
    dead: list[tuple[str, str]] = []
    for step, paths in gate_cache.STEP_FINGERPRINTS.items():
        for path in paths:
            if any(ch in path for ch in "*?["):
                continue  # a glob pattern, not a literal path -- nothing to check for existence
            if not (REPO_ROOT / path).exists():
                dead.append((step, path))
    assert not dead, f"STEP_FINGERPRINTS has literal paths to files that no longer exist: {dead}"


@needs_git
def test_head_mismatch_with_base_sha_raises_instead_of_silently_keying_wrong_tree(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    _commit(repo, {"backend/src/rag_app/eval/gate.py": "v1\n"}, "initial")
    with pytest.raises(ValueError):
        gate_cache.key("eval", repo, "0" * 40)
