"""scripts/dev/worktree.sh add|list|remove (T13.14.5, Paralelo-B).

Exercised against a throwaway git repo copied into tmp_path, the same isolation pattern
test_gate_script.py uses for scripts/gate.sh -- these tests never touch the real clone.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKTREE_SH = REPO_ROOT / "scripts" / "dev" / "worktree.sh"
WORKTREE_ENV_SH = REPO_ROOT / "scripts" / "dev" / "worktree_env.sh"

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)
needs_ss = pytest.mark.skipif(shutil.which("ss") is None, reason="needs ss (iproute2)")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )


def _make_main_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "main"
    (repo / "scripts" / "dev").mkdir(parents=True)
    shutil.copy(WORKTREE_SH, repo / "scripts" / "dev" / "worktree.sh")
    (repo / "scripts" / "dev" / "worktree.sh").chmod(0o755)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def _wt(repo: Path, *args: str, **env: str) -> subprocess.CompletedProcess[str]:
    base = {
        k: v for k, v in os.environ.items() if not k.startswith("GATE_") and k != "SECRAG_WT_ROOT"
    }
    return subprocess.run(
        ["bash", str(repo / "scripts" / "dev" / "worktree.sh"), *args],
        cwd=repo,
        env={**base, **env},
        capture_output=True,
        text=True,
        timeout=60,
    )


@needs_tools
def test_add_creates_a_worktree_on_a_new_branch(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    proc = _wt(repo, "add", "demo-block", "demo-branch", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert (wt_root / "demo-block" / "README.md").exists()
    assert "ready (branch demo-branch)" in proc.stdout
    assert not (wt_root / "demo-block" / "WORKTREE_NOTE.md").exists()  # printed, not written
    branches = _git(repo, "branch", "--list", "demo-branch").stdout
    assert "demo-branch" in branches


@needs_tools
def test_add_defaults_the_branch_name_to_the_block_id(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    proc = _wt(repo, "add", "solo-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    branches = _git(repo, "branch", "--list", "solo-block").stdout
    assert "solo-block" in branches


@needs_tools
def test_add_refuses_when_the_worktree_already_exists(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "dup-block", SECRAG_WT_ROOT=str(wt_root)).returncode == 0
    proc = _wt(repo, "add", "dup-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    assert "already exists" in proc.stdout + proc.stderr


@needs_tools
def test_list_shows_only_worktrees_under_the_configured_root(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "list-block", SECRAG_WT_ROOT=str(wt_root)).returncode == 0
    proc = _wt(repo, "list", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "list-block" in proc.stdout
    assert str(repo) not in proc.stdout  # the main tree itself is not "under the root"


@needs_tools
def test_remove_cleans_up_the_worktree_and_prunes_metadata(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "rm-block", SECRAG_WT_ROOT=str(wt_root)).returncode == 0
    proc = _wt(repo, "remove", "rm-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (wt_root / "rm-block").exists()
    assert "rm-block" not in _git(repo, "worktree", "list").stdout


@needs_tools
def test_remove_refuses_with_uncommitted_changes_unless_forced(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "dirty-block", SECRAG_WT_ROOT=str(wt_root)).returncode == 0
    (wt_root / "dirty-block" / "README.md").write_text("changed\n", encoding="utf-8")

    proc = _wt(repo, "remove", "dirty-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    assert "uncommitted changes" in proc.stdout + proc.stderr
    assert (wt_root / "dirty-block").exists()

    proc = _wt(repo, "remove", "dirty-block", "--force", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (wt_root / "dirty-block").exists()


@needs_tools
def test_remove_refuses_on_the_main_working_tree_and_leaves_it_intact(tmp_path: Path) -> None:
    # SECRAG_WT_ROOT pointing at the main tree's own PARENT, with a block name equal to
    # the main tree's basename, makes $WT_ROOT/$block resolve to the main tree itself --
    # the exact misconfiguration DA-PB-1 described (e.g. SECRAG_WT_ROOT=$HOME/proyectos
    # + block=rag_app). Before the fix, `git worktree remove --force` on the main tree
    # fails (exit 128, "is a main working tree") and the old code fell back to a blind
    # `rm -rf`, deleting the main tree. This must now be refused before either happens.
    repo = _make_main_repo(tmp_path)
    proc = _wt(repo, "remove", repo.name, SECRAG_WT_ROOT=str(tmp_path))
    assert proc.returncode == 1
    assert "main working tree" in proc.stdout + proc.stderr
    assert repo.exists()
    assert (repo / "README.md").exists()


@needs_tools
def test_remove_refuses_on_an_ancestor_of_the_main_working_tree(tmp_path: Path) -> None:
    # SECRAG_WT_ROOT=tmp_path with block="." makes $WT_ROOT/$block resolve to tmp_path
    # itself, which is an ANCESTOR of the main repo (tmp_path/main) rather than the main
    # tree exactly -- the other half of the DA-PB-1 guard.
    repo = _make_main_repo(tmp_path)
    proc = _wt(repo, "remove", ".", SECRAG_WT_ROOT=str(tmp_path))
    assert proc.returncode == 1
    assert "ancestor of the main working tree" in proc.stdout + proc.stderr
    assert repo.exists()
    assert (repo / "README.md").exists()


@needs_tools
def test_remove_refuses_a_directory_git_does_not_know_is_a_worktree(tmp_path: Path) -> None:
    # A plain directory under SECRAG_WT_ROOT that was never created by `worktree.sh add`
    # (so it has no entry in `git worktree list --porcelain`) must never be deleted --
    # the old blind `|| rm -rf "$wt"` fallback would have removed it unconditionally.
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    stray = wt_root / "not-a-worktree"
    stray.mkdir(parents=True)
    (stray / "keepme.txt").write_text("not a worktree\n", encoding="utf-8")

    proc = _wt(repo, "remove", "not-a-worktree", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    assert "not a worktree registered" in proc.stdout + proc.stderr
    assert (stray / "keepme.txt").exists()


@needs_tools
def test_remove_never_deletes_the_branch_or_its_commits(tmp_path: Path) -> None:
    # DA-PB-2: `remove` only deletes the checkout, never the branch ref/commits shared
    # in .git -- make an unpushed commit inside the worktree, remove it, and confirm the
    # branch and that commit are still reachable from the main repo afterward.
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "survive-block", SECRAG_WT_ROOT=str(wt_root)).returncode == 0
    wt_dir = wt_root / "survive-block"

    (wt_dir / "unpushed.txt").write_text("unpushed work\n", encoding="utf-8")
    _git(wt_dir, "add", "-A")
    _git(wt_dir, "commit", "-q", "-m", "unpushed work")
    commit_sha = _git(wt_dir, "rev-parse", "HEAD").stdout.strip()

    proc = _wt(repo, "remove", "survive-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not wt_dir.exists()

    branches = _git(repo, "branch", "--list", "survive-block").stdout
    assert "survive-block" in branches
    assert _git(repo, "cat-file", "-e", commit_sha).returncode == 0
    log = _git(repo, "log", "survive-block", "--oneline").stdout
    assert "unpushed work" in log


@needs_tools
def test_add_symlinks_env_files_from_the_main_tree(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    # "backend/" must be a TRACKED directory (as it is in the real repo) so the new
    # worktree has it at all -- a new worktree only populates tracked paths.
    (repo / "backend").mkdir()
    (repo / "backend" / "dummy.txt").write_text("tracked\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add backend/")
    (repo / ".env").write_text("X=1\n", encoding="utf-8")  # never committed/tracked
    (repo / "backend" / ".env").write_text("Y=2\n", encoding="utf-8")  # same
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "env-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr

    root_link = wt_root / "env-block" / ".env"
    backend_link = wt_root / "env-block" / "backend" / ".env"
    assert root_link.is_symlink()
    assert root_link.resolve() == (repo / ".env").resolve()
    assert backend_link.is_symlink()
    assert backend_link.resolve() == (repo / "backend" / ".env").resolve()


@needs_tools
def test_add_symlinks_status_from_the_main_tree(tmp_path: Path) -> None:
    # worktree-policy-v2 S1 creation step 3: a new worktree also needs `status` symlinked
    # (it is git-excluded, same as .env -- a fresh `git worktree add` never populates it).
    repo = _make_main_repo(tmp_path)
    (repo / "status").mkdir()
    (repo / "status" / "marker.md").write_text("private\n", encoding="utf-8")
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "status-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr

    link = wt_root / "status-block" / "status"
    assert link.is_symlink()
    assert link.resolve() == (repo / "status").resolve()


# --- T13.20.3 `add --base <ref>` (Par-C, orchestration rules Concurrency C4) ------------------


def _make_main_repo_with_origin(tmp_path: Path) -> tuple[Path, Path, str]:
    """A main repo plus a bare 'origin' remote with its default branch pushed AND fetched
    back (so refs/remotes/origin/<branch> exists locally) -- the minimum setup `--base`
    needs to assert sync without this script itself ever running `git fetch`."""
    repo = _make_main_repo(tmp_path)
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, capture_output=True)
    default_branch = _git(repo, "symbolic-ref", "--short", "HEAD").stdout.strip()
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "push", "-q", "origin", f"{default_branch}:{default_branch}")
    _git(repo, "fetch", "-q", "origin")
    return repo, origin, default_branch


@needs_tools
def test_add_with_base_creates_a_blk_branch_from_the_asserted_base(tmp_path: Path) -> None:
    repo, _origin, default_branch = _make_main_repo_with_origin(tmp_path)
    wt_root = tmp_path / "wt"
    base_sha = _git(repo, "rev-parse", default_branch).stdout.strip()

    proc = _wt(repo, "add", "par-c", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "blk/par-c" in proc.stdout

    wt_dir = wt_root / "par-c"
    assert wt_dir.exists()
    branches = _git(repo, "branch", "--list", "blk/par-c").stdout
    assert "blk/par-c" in branches
    assert _git(wt_dir, "rev-parse", "HEAD").stdout.strip() == base_sha


@needs_tools
def test_add_with_base_defaults_the_branch_to_blk_prefixed_block_id(tmp_path: Path) -> None:
    repo, _origin, default_branch = _make_main_repo_with_origin(tmp_path)
    wt_root = tmp_path / "wt"
    proc = _wt(repo, "add", "solo-base", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "blk/solo-base" in _git(repo, "branch", "--list", "blk/solo-base").stdout


@needs_tools
def test_add_with_base_sets_upstream_by_config_without_a_push_or_fetch(
    tmp_path: Path,
) -> None:
    repo, origin, default_branch = _make_main_repo_with_origin(tmp_path)
    wt_root = tmp_path / "wt"
    proc = _wt(repo, "add", "cfg-block", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "upstream set by config" in proc.stdout

    wt_dir = wt_root / "cfg-block"
    remote = _git(wt_dir, "config", "--get", "branch.blk/cfg-block.remote").stdout.strip()
    merge = _git(wt_dir, "config", "--get", "branch.blk/cfg-block.merge").stdout.strip()
    assert remote == "origin"
    assert merge == "refs/heads/blk/cfg-block"

    # No push and no fetch ever happened for the new branch: the bare origin never heard
    # of it, and this repo's own remote-tracking ref for it was never created either.
    on_origin = subprocess.run(
        ["git", "ls-remote", str(origin), "blk/cfg-block"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert on_origin == ""
    no_tracking_ref = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "rev-parse",
            "-q",
            "--verify",
            "refs/remotes/origin/blk/cfg-block",
        ],
        capture_output=True,
        text=True,
    )
    assert no_tracking_ref.returncode != 0


@needs_tools
def test_add_with_base_refuses_when_local_is_out_of_sync_with_origin(tmp_path: Path) -> None:
    repo, _origin, default_branch = _make_main_repo_with_origin(tmp_path)
    # Advance the local base branch WITHOUT pushing -- origin/<branch> now lags behind.
    (repo / "unpushed.txt").write_text("local-only\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "local-only commit")
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "stale-base", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "not in sync with origin" in out
    assert not (wt_root / "stale-base").exists()


@needs_tools
def test_add_with_base_refuses_without_a_fetched_origin_ref(tmp_path: Path) -> None:
    # No remote at all -- this script must refuse rather than silently skip the assertion
    # (it never fetches itself, per C4: "only the orchestrator fetches").
    repo = _make_main_repo(tmp_path)
    default_branch = _git(repo, "symbolic-ref", "--short", "HEAD").stdout.strip()
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "no-origin", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    out = proc.stdout + proc.stderr
    assert "does not exist locally" in out
    assert "fetch first" in out
    assert not (wt_root / "no-origin").exists()


@needs_tools
def test_add_with_base_refuses_to_reuse_an_existing_branch(tmp_path: Path) -> None:
    repo, _origin, default_branch = _make_main_repo_with_origin(tmp_path)
    _git(repo, "branch", "blk/taken")
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "taken", "--base", default_branch, SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    assert "already exists" in proc.stdout + proc.stderr
    assert not (wt_root / "taken").exists()


@needs_tools
def test_add_with_base_never_leaves_main_as_the_upstream_even_under_autosetupmerge_inherit(
    tmp_path: Path,
) -> None:
    """F53: a worktree branch once ended up tracking origin/main because the start-point
    branch itself tracked origin/main and git's autoSetupMerge inheritance kicked in. This
    reproduces the exact precondition (`branch.autoSetupMerge=inherit` + a base branch that
    tracks origin/main) and asserts the new `blk/<block>` branch's upstream is still its own
    origin/blk/<block> -- never main -- because `--no-track` suppresses the inheritance and
    the explicit config write points it at the right place regardless."""
    repo, _origin, default_branch = _make_main_repo_with_origin(tmp_path)
    _git(repo, "config", "branch.autoSetupMerge", "inherit")
    # A "feature" branch that itself tracks origin/<default_branch> (standing in for main).
    _git(repo, "checkout", "-q", "-b", "feature", default_branch)
    _git(repo, "branch", f"--set-upstream-to=origin/{default_branch}", "feature")
    _git(repo, "push", "-q", "origin", "feature")
    _git(repo, "fetch", "-q", "origin")
    _git(repo, "checkout", "-q", default_branch)
    wt_root = tmp_path / "wt"

    proc = _wt(repo, "add", "inherit-block", "--base", "feature", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr

    wt_dir = wt_root / "inherit-block"
    merge = _git(wt_dir, "config", "--get", "branch.blk/inherit-block.merge").stdout.strip()
    assert merge == "refs/heads/blk/inherit-block"
    assert merge != f"refs/heads/{default_branch}"


# --- F77 (2026-12-04): `worktree.sh refresh` re-installs node_modules only when stale ----


def _make_main_repo_with_frontend(tmp_path: Path) -> Path:
    """Same as _make_main_repo, plus a minimal frontend/ with a package-lock.json pinning
    one package -- enough for frontend_node_modules_fresh() to compare against."""
    repo = _make_main_repo(tmp_path)
    frontend = repo / "frontend"
    frontend.mkdir()
    (frontend / "package.json").write_text('{"name":"x","version":"1.0.0"}\n', encoding="utf-8")
    (frontend / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"requires":true,'
        '"packages":{"node_modules/next":{"version":"16.5.0"}}}\n',
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add frontend")
    return repo


def _make_fake_npm(tmp_path: Path) -> tuple[Path, Path]:
    """A stub `npm` at `<scratch HOME>/.local/bin/npm`: both `cmd_add` and `cmd_refresh`
    explicitly set `PATH="$HOME/.local/bin:$PATH"` around their `npm ci` call (for a
    deterministic toolchain regardless of the caller's own PATH), so the stub must live
    there -- a plain PATH-prepended stub elsewhere would be shadowed by the real npm at the
    real `$HOME/.local/bin/npm`. `npm ci` copies the CURRENT package-lock.json into
    node_modules/.package-lock.json (mirrors npm's own real bookkeeping once node_modules
    matches the lock file) and appends the call's argv to a log file this test asserts
    against -- never a real install (no network, deterministic; `frontend_node_modules_fresh()`'s
    own comparison still runs the real system `node`, found via the test's otherwise-normal
    PATH)."""
    scratch_home = tmp_path / "scratch-home"
    stub_bin = scratch_home / ".local" / "bin"
    stub_bin.mkdir(parents=True)
    call_log = tmp_path / "npm-calls.log"
    npm = stub_bin / "npm"
    npm.write_text(
        "#!/usr/bin/env bash\n"
        'echo "$*" >> "$NPM_CALL_LOG"\n'
        'if [ "$1" = "ci" ]; then\n'
        "  mkdir -p node_modules\n"
        "  cp package-lock.json node_modules/.package-lock.json\n"
        "fi\n",
        encoding="utf-8",
    )
    npm.chmod(0o755)
    return scratch_home, call_log


def _npm_env(scratch_home: Path, call_log: Path) -> dict[str, str]:
    return {
        "HOME": str(scratch_home),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "NPM_CALL_LOG": str(call_log),
    }


def _ci_call_count(call_log: Path) -> int:
    if not call_log.exists():
        return 0
    return sum(
        1
        for line in call_log.read_text(encoding="utf-8").splitlines()
        if line.strip() == "ci --no-audit --no-fund --loglevel=error"
    )


@needs_tools
def test_refresh_is_a_noop_when_there_is_no_frontend(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)  # no frontend/ at all
    wt_root = tmp_path / "wt"
    assert _wt(repo, "add", "no-fe", SECRAG_WT_ROOT=str(wt_root)).returncode == 0

    proc = _wt(repo, "refresh", "no-fe", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "nothing to refresh" in proc.stdout


@needs_tools
def test_refresh_reinstalls_when_package_lock_changed(tmp_path: Path) -> None:
    repo = _make_main_repo_with_frontend(tmp_path)
    wt_root = tmp_path / "wt"
    scratch_home, call_log = _make_fake_npm(tmp_path)

    proc_add = _wt(
        repo, "add", "fe-block", SECRAG_WT_ROOT=str(wt_root), **_npm_env(scratch_home, call_log)
    )
    assert proc_add.returncode == 0, proc_add.stdout + proc_add.stderr
    assert _ci_call_count(call_log) == 1  # `add` always installs once, no frontend yet

    wt_dir = wt_root / "fe-block"
    installed_before = (wt_dir / "frontend" / "node_modules" / ".package-lock.json").read_text(
        encoding="utf-8"
    )
    assert '"16.5.0"' in installed_before

    # Simulate a merge bumping the pinned version in THIS worktree's own package-lock.json,
    # with nobody re-running npm ci (the exact F77 precondition).
    (wt_dir / "frontend" / "package-lock.json").write_text(
        '{"name":"x","lockfileVersion":3,"requires":true,'
        '"packages":{"node_modules/next":{"version":"17.0.0"}}}\n',
        encoding="utf-8",
    )

    proc = _wt(
        repo, "refresh", "fe-block", SECRAG_WT_ROOT=str(wt_root), **_npm_env(scratch_home, call_log)
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "stale" in proc.stdout
    assert "refreshed" in proc.stdout
    assert _ci_call_count(call_log) == 2  # one more real `npm ci`, only because it was stale

    installed_after = (wt_dir / "frontend" / "node_modules" / ".package-lock.json").read_text(
        encoding="utf-8"
    )
    assert '"17.0.0"' in installed_after


@needs_tools
def test_refresh_is_idempotent_when_already_fresh(tmp_path: Path) -> None:
    repo = _make_main_repo_with_frontend(tmp_path)
    wt_root = tmp_path / "wt"
    scratch_home, call_log = _make_fake_npm(tmp_path)

    assert (
        _wt(
            repo,
            "add",
            "fresh-block",
            SECRAG_WT_ROOT=str(wt_root),
            **_npm_env(scratch_home, call_log),
        ).returncode
        == 0
    )
    assert _ci_call_count(call_log) == 1

    # Nothing changed -- a second (and third) refresh must never re-install.
    for _ in range(2):
        proc = _wt(
            repo,
            "refresh",
            "fresh-block",
            SECRAG_WT_ROOT=str(wt_root),
            **_npm_env(scratch_home, call_log),
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "already matches package-lock.json -- nothing to do" in proc.stdout
    assert _ci_call_count(call_log) == 1  # still just the one install from `add`


@needs_tools
def test_refresh_fails_for_an_unknown_block(tmp_path: Path) -> None:
    repo = _make_main_repo(tmp_path)
    wt_root = tmp_path / "wt"
    proc = _wt(repo, "refresh", "ghost-block", SECRAG_WT_ROOT=str(wt_root))
    assert proc.returncode == 1
    assert "no worktree at" in proc.stdout + proc.stderr


# --- scripts/dev/worktree_env.sh: a linked worktree's dev-stack port block is probed for a
# genuinely free range, reused across runs, and never silently shared with a sibling --------


def _absolute_git_dir(path: Path) -> Path:
    out = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "--absolute-git-dir"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return Path(out)


def _make_repo_with_worktree_env(tmp_path: Path) -> Path:
    repo = tmp_path / "main"
    (repo / "scripts" / "dev").mkdir(parents=True)
    shutil.copy(WORKTREE_ENV_SH, repo / "scripts" / "dev" / "worktree_env.sh")
    (repo / "scripts" / "dev" / "worktree_env.sh").chmod(0o755)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def _worktree_env(wt_dir: Path) -> dict[str, str]:
    """Runs worktree_env.sh FROM inside a linked worktree and parses its `export NAME=VALUE`
    lines -- the same `eval "$(scripts/dev/worktree_env.sh)"` usage the dev docs describe."""
    proc = subprocess.run(
        ["bash", "scripts/dev/worktree_env.sh"],
        cwd=wt_dir,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    env: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("export "):
            name, _, value = line[len("export ") :].partition("=")
            env[name] = value
    return env


@needs_tools
@needs_ss
def test_worktree_env_probes_past_an_occupied_block_to_a_free_one(tmp_path: Path) -> None:
    """Two linked worktrees that share the exact same directory BASENAME ("demo-block",
    under two different parents) hash to the exact same starting port block -- a real,
    reproducible instance of the "~100 worktrees over 400 blocks collide" scenario, not a
    brute-forced hash preimage. Once the first worktree's block is occupied (a real listener,
    standing in for its dev stack already being up), the second must land on a DIFFERENT,
    genuinely free block. **Fails on old code**: the pure hash gives both worktrees the exact
    same DEV_DB_PORT, which is occupied -- `docker compose up` would fail with "address
    already in use"."""
    repo = _make_repo_with_worktree_env(tmp_path)
    parent_a = tmp_path / "ws-a"
    parent_b = tmp_path / "ws-b"
    parent_a.mkdir()
    parent_b.mkdir()
    wt_a = parent_a / "demo-block"
    wt_b = parent_b / "demo-block"
    _git(repo, "worktree", "add", "-b", "branch-a", str(wt_a))
    _git(repo, "worktree", "add", "-b", "branch-b", str(wt_b))

    env_a = _worktree_env(wt_a)
    port_a = int(env_a["DEV_DB_PORT"])

    import socket

    occupant = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupant.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        occupant.bind(("127.0.0.1", port_a))
        occupant.listen(1)

        env_b = _worktree_env(wt_b)
        port_b = int(env_b["DEV_DB_PORT"])

        assert port_b != port_a, "both worktrees got the same (occupied) port block"

        # The whole block must be genuinely free -- confirm by binding every port in it.
        probes = []
        try:
            for offset in range(6):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", port_b + offset))
                probes.append(s)
        finally:
            for s in probes:
                s.close()
    finally:
        occupant.close()


@needs_tools
@needs_ss
def test_worktree_env_reuses_its_saved_block_while_its_own_ports_are_busy(
    tmp_path: Path,
) -> None:
    """A SECOND run of worktree_env.sh in the SAME worktree -- e.g. a second shell, after the
    first shell's `docker compose up` already occupies the derived block -- must give back
    the exact SAME block, not re-probe past its own (now busy) port into a different one.
    **Fails on old code**: an older version of this script re-probed on every run with no
    notion of "my own stack already holds these ports", so occupying the first run's
    DEV_DB_PORT (standing in for the worktree's own dev stack being up) made the second run
    land on a different block."""
    repo = _make_repo_with_worktree_env(tmp_path)
    wt = tmp_path / "ws" / "solo-block"
    wt.parent.mkdir(parents=True)
    _git(repo, "worktree", "add", "-b", "branch-solo", str(wt))

    env_1 = _worktree_env(wt)
    base_1 = int(env_1["DEV_DB_PORT"])

    import socket

    occupant = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    occupant.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        occupant.bind(("127.0.0.1", base_1))
        occupant.listen(1)

        env_2 = _worktree_env(wt)
        base_2 = int(env_2["DEV_DB_PORT"])

        assert (
            base_2 == base_1
        ), "the same worktree got a different block once its own port was held"
    finally:
        occupant.close()


@needs_tools
def test_worktree_env_warns_and_fails_when_every_block_is_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the probe never finds a free block (stubbed `ss` always reports every candidate
    port as listening), the script must warn on stderr and exit non-zero, printing no
    DEV_*_PORT lines for a block it never confirmed was free. It must still print
    COMPOSE_PROJECT_NAME and DEV_PGDATA_VOLUME before that failure: a caller doing
    `eval "$(scripts/dev/worktree_env.sh)"` never sees the non-zero exit code (`eval` of a
    command substitution only ever returns the exit status of whatever was printed, here
    nothing), so those two exports are what keeps the worktree off the shared, real
    rag_ia_pgdata volume even when the port step fails."""
    repo = _make_repo_with_worktree_env(tmp_path)
    wt = tmp_path / "ws" / "all-busy-block"
    wt.parent.mkdir(parents=True)
    _git(repo, "worktree", "add", "-b", "branch-all-busy", str(wt))

    fake_ss = wt / "fake-bin" / "ss"
    fake_ss.parent.mkdir(parents=True)
    fake_ss.write_text(
        "#!/usr/bin/env bash\n"
        'for p in $(seq 25000 28995); do echo "LISTEN 0 0 0.0.0.0:$p 0.0.0.0:* "; done\n',
        encoding="utf-8",
    )
    fake_ss.chmod(0o755)

    proc = subprocess.run(
        ["bash", "scripts/dev/worktree_env.sh"],
        cwd=wt,
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "PATH": f"{fake_ss.parent}:{os.environ['PATH']}"},
    )
    assert proc.returncode != 0, proc.stdout + proc.stderr
    assert "busy" in proc.stderr.lower()
    assert "DEV_DB_PORT" not in proc.stdout
    assert "export COMPOSE_PROJECT_NAME=rag_ia_all-busy-block" in proc.stdout
    assert "export DEV_PGDATA_VOLUME=rag_ia_pgdata_all-busy-block" in proc.stdout


@needs_tools
@needs_ss
def test_worktree_env_treats_a_siblings_saved_block_as_busy_even_while_its_stack_is_down(
    tmp_path: Path,
) -> None:
    """Two linked worktrees sharing the exact same directory basename ("demo-block", under
    two different parents, as in the collision test above) hash to the same starting block.
    Worktree A's first run persists that block with NO real listener bound to it (its stack
    is down). Worktree B's first run must still treat that saved block as busy and land on a
    different one -- otherwise both worktrees would save the SAME block, and the very next
    time both stacks come up they would collide, with neither side ever probing past it again
    (the saved value is reused, not re-checked). **Fails on old code**: a version of this
    script that only consulted `ss` and ignored other worktrees' saved files would let B save
    the exact same block A already saved, since nothing is listening on it yet."""
    repo = _make_repo_with_worktree_env(tmp_path)
    parent_a = tmp_path / "ws-a2"
    parent_b = tmp_path / "ws-b2"
    parent_a.mkdir()
    parent_b.mkdir()
    wt_a = parent_a / "demo-block"
    wt_b = parent_b / "demo-block"
    _git(repo, "worktree", "add", "-b", "branch-a2", str(wt_a))
    _git(repo, "worktree", "add", "-b", "branch-b2", str(wt_b))

    env_a = _worktree_env(wt_a)
    base_a = int(env_a["DEV_DB_PORT"])
    assert (_absolute_git_dir(wt_a) / "secrag-dev-port-base").read_text().strip() == str(base_a)

    # Worktree A's stack is down (nothing listening on base_a) -- its saved file is the only
    # thing telling worktree B that block is taken.
    env_b = _worktree_env(wt_b)
    base_b = int(env_b["DEV_DB_PORT"])

    assert base_b != base_a, "worktree B reused worktree A's saved (but currently idle) block"


@needs_tools
@needs_ss
@pytest.mark.parametrize("stale_value", ["abc", "25005", "30000", ""])
def test_worktree_env_reprobes_and_overwrites_a_stale_or_corrupt_saved_value(
    tmp_path: Path, stale_value: str
) -> None:
    """A saved value that is not a plain number (`abc`), not on a 10-port boundary (`25005`),
    or outside the probed 25000-28990 range (`30000`), or an empty file, must be treated as
    stale: the script falls back to a fresh probe and overwrites the file with a valid block
    instead of using the bad value or leaving it on disk unchanged."""
    repo = _make_repo_with_worktree_env(tmp_path)
    wt = tmp_path / "ws" / "stale-block"
    wt.parent.mkdir(parents=True)
    _git(repo, "worktree", "add", "-b", "branch-stale", str(wt))

    save_file = _absolute_git_dir(wt) / "secrag-dev-port-base"
    save_file.write_text(stale_value, encoding="utf-8")

    env = _worktree_env(wt)
    base = int(env["DEV_DB_PORT"])
    assert 25000 <= base <= 28990
    assert (base - 25000) % 10 == 0

    assert save_file.read_text(encoding="utf-8").strip() == str(base)
