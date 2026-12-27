"""The pre-push hook (DEBT-079 fix, AZ-freeze-fix, 2026-12-10): a commit already reachable
from a TRUSTED known remote-tracking ref skips the gate (and the --k8s requirement) entirely
-- except for a push to `refs/heads/main` itself, which is never skipped this way (see
`test_prepush_hook.py` for that case).

2026-12-10 incident: creating the read-only branch `azure` at an old `main` commit (DEC-098)
pointed a brand-new ref at a commit that was already pushed (and already gated) long ago --
the pre-push hook re-ran TODAY's gate against YESTERDAY's code, which legitimately failed
checks that old commit was never written to satisfy, blocking the push. `sha_known_on_remote()`
fixes this: a commit that is itself, or is an ancestor of, some already-known
`refs/remotes/origin/*` ref is skipped. A genuinely new commit is never an ancestor of any such
ref, so real work stays fail-closed (second test below). Scoped to `origin` only
(DA-AZ-freeze-fix-2, AZ-freeze-fix-fix): a commit known only under a DIFFERENT remote's
tracking ref (a fork, a mirror, a one-off comparison clone) was never gated by this hook on
that remote, so it must NOT be allowed to skip the gate (last test below).

"Known on origin" must also be scoped to the NAMESPACES this hook itself ever gates a push to
(`main`, `next`, `azure`, `blk/*`, `train/*`) -- never a ref GitHub itself creates and this
hook never gated, such as a `dependabot/*` branch or a merge queue's
`gh-readonly-queue/*`. The safety argument ("a ref this same hook already gated on a push to
origin") does not hold for those.

Same throwaway-repo pattern as `test_k8s_prepush_scope.py`'s `_make_repo` (never touches the
real clone's hook or `.gate/` state, never runs the real gate — `scripts/gate.sh` is stubbed
to always exit 0).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK_SRC = REPO_ROOT / ".githooks" / "pre-push"
ZERO = "0" * 40

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or not HOOK_SRC.exists(), reason="needs bash and the real hook"
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / ".githooks").mkdir()
    (repo / "scripts" / "gate.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    shutil.copy(HOOK_SRC, repo / ".githooks" / "pre-push")
    for path in (repo / "scripts" / "gate.sh", repo / ".githooks" / "pre-push"):
        path.chmod(0o755)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "init")
    return repo


def _run_hook(repo: Path, stdin: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(repo / ".githooks" / "pre-push"), "origin", "git@github.com:x/y.git"],
        cwd=repo,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _set_ref(repo: Path, ref: str, sha: str) -> None:
    _git(repo, "update-ref", ref, sha)


def _commit_file(repo: Path, relpath: str, content: str) -> str:
    path = repo / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _git(repo, "add", relpath)
    _git(repo, "commit", "-q", "-m", f"add {relpath}")
    return _git(repo, "rev-parse", "HEAD")


def test_a_commit_already_on_a_known_remote_ref_skips_the_gate_entirely(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    old = _git(repo, "rev-parse", "HEAD")
    _set_ref(repo, "refs/remotes/origin/main", old)
    # Creating a brand-new branch ("azure") pointing at the SAME, already-pushed commit —
    # exactly the DEC-098 freeze scenario.
    proc = _run_hook(repo, f"refs/heads/azure {old} refs/heads/azure {ZERO}\n")
    assert proc.returncode == 0, proc.stderr
    assert "already present on a known remote ref" in proc.stdout
    assert "(worktree" not in proc.stdout  # the gate loop was never entered for this SHA


def test_a_commit_that_is_an_ancestor_of_a_known_remote_ref_also_skips(tmp_path: Path) -> None:
    """Not just an exact match: a tag/branch at an OLDER commit still on a known remote ref
    (e.g. an ancestor of origin/main) must skip too."""
    repo = _make_repo(tmp_path)
    old = _git(repo, "rev-parse", "HEAD")
    newer = _commit_file(repo, "file2.txt", "x\n")
    _set_ref(repo, "refs/remotes/origin/main", newer)
    proc = _run_hook(repo, f"refs/heads/freeze-tag {old} refs/heads/freeze-tag {ZERO}\n")
    assert proc.returncode == 0, proc.stderr
    assert "already present on a known remote ref" in proc.stdout


def test_a_genuinely_new_commit_still_runs_the_gate(tmp_path: Path) -> None:
    """Fail-closed: real work (a commit not yet an ancestor of any known remote ref) must
    still reach the gate, even when SOME remote-tracking ref already exists."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    _set_ref(repo, "refs/remotes/origin/main", base)
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout  # the gate actually ran for this SHA
    assert "already present on a known remote ref" not in proc.stdout


def test_no_remote_tracking_refs_at_all_still_runs_the_gate(tmp_path: Path) -> None:
    """A fresh clone with no refs/remotes/* known yet (never fetched) never skips the gate."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout


def test_a_commit_known_only_on_a_non_origin_remote_ref_does_not_skip_the_gate(
    tmp_path: Path,
) -> None:
    """DA-AZ-freeze-fix-2: `sha_known_on_remote()` must be scoped to `refs/remotes/origin/*`
    only. A commit already reachable from SOME OTHER remote's tracking ref (a fork, a mirror,
    a one-off `git remote add` + `fetch` for comparison) was never gated by THIS hook on that
    remote, so pushing that exact commit to `origin` must still run the gate — it must NOT be
    treated as "already present on a known remote ref". This is exactly the scope gap
    DA-AZ-freeze-fix-2 found: it fails (incorrectly skips) against the hook as it stood at
    `35e445a`, before this fix scoped the scan to `refs/remotes/origin`."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    # A look-alike ref under a DIFFERENT remote's namespace (e.g. a fork fetched for
    # comparison) — never origin, never gated on this remote by this hook.
    _set_ref(repo, "refs/remotes/fork/pr-123", new)
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout  # the gate actually ran for this SHA
    assert "already present on a known remote ref" not in proc.stdout


def test_a_commit_known_only_on_a_dependabot_origin_ref_does_not_skip_the_gate(
    tmp_path: Path,
) -> None:
    """A commit reachable only from `refs/remotes/origin/dependabot/*` (a
    server-created branch this hook never gated) must NOT skip the gate on its first push to
    a trusted ref, even though it IS under `refs/remotes/origin/*`. This fails (incorrectly
    skips) against a hook that scans every `refs/remotes/origin/*` ref instead of only the
    trusted namespaces."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    _set_ref(repo, "refs/remotes/origin/dependabot/npm_and_yarn/x", new)
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "(worktree" in proc.stdout  # the gate actually ran for this SHA
    assert "already present on a known remote ref" not in proc.stdout


def test_a_commit_known_on_origin_blk_or_train_still_skips(tmp_path: Path) -> None:
    """Scoping the remote-ref scan to trusted namespaces did not drop the legitimate ones:
    `blk/*` and `train/*` (this hook's own push targets) still skip, same as
    `main`/`next`/`azure`."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    _set_ref(repo, "refs/remotes/origin/blk/some-block", new)
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "already present on a known remote ref" in proc.stdout
    assert "(worktree" not in proc.stdout
