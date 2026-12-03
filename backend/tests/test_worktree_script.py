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

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)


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


# --- T13.20.3 `add --base <ref>` (Par-C, ORCHESTRATION Concurrency C4) ------------------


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
