"""T16.1.8: the pre-push hook requires a RECORDED ``scripts/gate.sh --k8s`` PASS only when
the pushed diff touches ``deploy/k8s/**``, a k8s probe implementation or a scaling path --
never for an unrelated branch/commit (the exact lesson from the gitleaks cross-branch
scoping issue: scope by the pushed DIFF, not by the branch name or by "this project ships
k8s manifests at all").

Builds a throwaway git repository (own ``.githooks/pre-push`` copy + a trivial ``scripts/
gate.sh`` stub that always exits 0, same pattern as ``test_gate_script.py``'s ``_make_repo``)
so these tests never touch the real clone's hook, gate or ``.gate/`` state, and never run the
real (slow) gate. Fails on the pre-T16.1.8 hook, which has no concept of ``deploy/k8s`` scope
at all and would happily push an unreviewed k8s manifest change with no ``--k8s`` evidence.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
HOOK_SRC = REPO_ROOT / ".githooks" / "pre-push"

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


def _commit_file(repo: Path, relpath: str, content: str) -> str:
    path = repo / relpath
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _git(repo, "add", relpath)
    _git(repo, "commit", "-q", "-m", f"add {relpath}")
    return _git(repo, "rev-parse", "HEAD")


def test_unrelated_commit_never_requires_a_k8s_pass(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "README.md", "hello\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "k8s scope" not in proc.stdout


ZERO = "0" * 40


def _set_ref(repo: Path, ref: str, sha: str) -> None:
    _git(repo, "update-ref", ref, sha)


def _new_branch_push_stdin(branch: str, new: str) -> str:
    """A brand-new branch push (old/remote_sha all-zero) — exercises the k8s_touch_required
    fallback path (no resolvable <old_sha>), never the normal old..new diff."""
    return f"refs/heads/{branch} {new} refs/heads/{branch} {ZERO}\n"


def test_blk_branch_fallback_diffs_against_origin_next_not_main(tmp_path: Path) -> None:
    """A fresh blk/* branch (T16.1.b1): k8s content already on origin/next (the integration
    branch, DEC-074) must not force a --k8s pass for a block that added no k8s change of its
    own on top of it."""
    repo = _make_repo(tmp_path)
    _git(repo, "checkout", "-b", "next")
    next_tip = _commit_file(repo, "deploy/k8s/base/shared.yaml", "kind: ConfigMap\n")
    _set_ref(repo, "refs/remotes/origin/next", next_tip)
    _git(repo, "checkout", "-b", "blk/foo")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    proc = _run_hook(repo, _new_branch_push_stdin("blk/foo", new))
    assert proc.returncode == 0, proc.stderr
    assert "no matching .gate/k8s-pass PASS" not in proc.stderr


def test_blk_branch_own_k8s_touch_still_required_with_origin_next_fallback(
    tmp_path: Path,
) -> None:
    """Same setup as above, but the block's own new commit touches deploy/k8s itself — the
    requirement must still trigger (scoped by the diff, not waived just because the branch is
    blk/*)."""
    repo = _make_repo(tmp_path)
    _git(repo, "checkout", "-b", "next")
    next_tip = _commit_file(repo, "deploy/k8s/base/shared.yaml", "kind: ConfigMap\n")
    _set_ref(repo, "refs/remotes/origin/next", next_tip)
    _git(repo, "checkout", "-b", "blk/foo")
    _commit_file(repo, "README2.md", "unrelated change\n")
    new = _commit_file(repo, "deploy/k8s/base/own.yaml", "kind: ConfigMap\n")
    proc = _run_hook(repo, _new_branch_push_stdin("blk/foo", new))
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_blk_branch_falls_back_to_main_when_origin_next_is_unknown(tmp_path: Path) -> None:
    """origin/next missing (never fetched) — the fallback must still work, against main."""
    repo = _make_repo(tmp_path)
    _git(repo, "checkout", "-b", "blk/qux")
    new = _commit_file(repo, "deploy/k8s/base/own.yaml", "kind: ConfigMap\n")
    proc = _run_hook(repo, _new_branch_push_stdin("blk/qux", new))
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_push_to_main_keeps_diffing_against_main_even_if_origin_next_exists(
    tmp_path: Path,
) -> None:
    """A push to refs/heads/main must never use origin/next as the fallback base: main
    already carries a k8s file (legacy.yaml) that origin/next's unrelated divergent history
    does not share an ancestor with past `init`, so using origin/next as the merge-base would
    wrongly pull `legacy.yaml` into the diff and require a --k8s pass that main's own diff
    (feature.md only) does not."""
    repo = _make_repo(tmp_path)
    init = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-b", "main-legacy")  # advance this label, not local "main" yet
    main_tip = _commit_file(repo, "deploy/k8s/base/legacy.yaml", "kind: ConfigMap\n")
    _git(repo, "branch", "-f", "main", main_tip)  # local "main" ref now at main_tip
    _git(repo, "checkout", "-b", "next-divergent", init)  # diverges from main at init
    next_tip = _commit_file(repo, "notes.txt", "unrelated to k8s\n")
    _set_ref(repo, "refs/remotes/origin/next", next_tip)
    _git(repo, "checkout", "-b", "topic", main_tip)  # local "main" stays at main_tip
    new = _commit_file(repo, "feature.md", "unrelated change\n")
    proc = _run_hook(repo, _new_branch_push_stdin("main", new))
    assert proc.returncode == 0, proc.stderr
    assert "no matching .gate/k8s-pass PASS" not in proc.stderr


def test_blk_branch_unaffected_when_origin_next_gains_k8s_after_branching(
    tmp_path: Path,
) -> None:
    """DEBT-079 (1): the DA noted no test covered a `blk/*` branched off an OLD `next`
    when `origin/next` LATER gains an unrelated k8s change (sound by construction via
    merge-base, but never exercised). Here `blk/foo` branches BEFORE `origin/next` moves —
    `git merge-base` must still find the ORIGINAL common ancestor regardless of which side
    advanced further, so the block's own (k8s-free) diff is never polluted by content
    `origin/next` only gained afterwards."""
    repo = _make_repo(tmp_path)
    _git(repo, "checkout", "-b", "next")
    base_next = _git(repo, "rev-parse", "HEAD")
    _set_ref(repo, "refs/remotes/origin/next", base_next)
    _git(repo, "checkout", "-b", "blk/foo")
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    # origin/next advances AFTER blk/foo branched off, with an unrelated k8s change.
    _git(repo, "checkout", "next")
    next_tip = _commit_file(repo, "deploy/k8s/base/later.yaml", "kind: ConfigMap\n")
    _set_ref(repo, "refs/remotes/origin/next", next_tip)
    proc = _run_hook(repo, _new_branch_push_stdin("blk/foo", new))
    assert proc.returncode == 0, proc.stderr
    assert "no matching .gate/k8s-pass PASS" not in proc.stderr


def test_same_sha_pushed_to_two_refs_in_one_invocation_only_the_first_refs_fallback_wins(
    tmp_path: Path,
) -> None:
    """DEBT-079 (2), documented not fixed (low severity, rare: one `git push` with two
    refspecs for the identical NEW commit). `remote_sha_of`/`remote_ref_of` key by
    `local_sha`, so only the FIRST ref's own `remote_sha` survives the dedupe. Here the same
    commit is pushed to 'blk/foo' first (its remote_sha is a real ancestor two commits back,
    so k8s_touch_required takes the DIRECT old..new diff path and sees the k8s file committed
    in between) and to 'main' second (remote_sha all-zero — its own fallback, diffing from
    main's tip, would see no k8s file at all). The first ref's conclusion (required) wins for
    the whole SHA, even though the SECOND ref alone would have said "not required" — pinned
    here so a future change to the dedupe is a deliberate, reviewed decision, not a silent
    behaviour change."""
    repo = _make_repo(tmp_path)
    init = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "-b", "mainline")
    main_tip = _commit_file(repo, "deploy/k8s/base/x.yaml", "kind: ConfigMap\n")
    _git(repo, "branch", "-f", "main", main_tip)
    _git(repo, "checkout", "-b", "blk/foo", main_tip)
    new = _commit_file(repo, "README2.md", "unrelated change\n")
    stdin = (
        f"refs/heads/blk/foo {new} refs/heads/blk/foo {init}\n"
        f"refs/heads/main {new} refs/heads/main {ZERO}\n"
    )
    proc = _run_hook(repo, stdin)
    assert proc.returncode == 1, proc.stderr
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_k8s_touching_commit_blocked_without_a_recorded_pass(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "deploy/k8s/base/foo.yaml", "kind: ConfigMap\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr
    assert "gate.sh --k8s" in proc.stderr


def test_k8s_touching_commit_passes_with_a_matching_recorded_pass(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "deploy/k8s/base/foo.yaml", "kind: ConfigMap\n")
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "k8s-pass").write_text(f"sha={new}\nat=2026-11-25T00:00:00Z\n", encoding="utf-8")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 0, proc.stderr
    assert "recorded --k8s PASS found" in proc.stdout


def test_k8s_pass_recorded_for_a_different_sha_still_blocks(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "deploy/k8s/base/foo.yaml", "kind: ConfigMap\n")
    gate_dir = repo / ".gate"
    gate_dir.mkdir()
    (gate_dir / "k8s-pass").write_text(
        "sha=" + "0" * 40 + "\nat=2026-11-25T00:00:00Z\n", encoding="utf-8"
    )
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_probe_implementation_change_also_requires_a_k8s_pass(tmp_path: Path) -> None:
    """Scope is not only deploy/k8s/** -- the probe's own backend route code counts too."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "backend/src/rag_app/api/app.py", "# probes live here\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_scripts_k8s_change_also_requires_a_k8s_pass(tmp_path: Path) -> None:
    """DEBT-083 (k8s-roles-fix deviation 4): a push that only changes scripts/k8s/** (e.g.
    deploy-local.sh) must still carry a recorded --k8s PASS -- the pre-DEBT-083 hook's
    K8S_TOUCH_PATTERNS had no entry for scripts/k8s/ at all, so a change to the deploy script
    itself slipped through unreviewed."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "scripts/k8s/deploy-local.sh", "#!/usr/bin/env bash\necho hi\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_k8s_test_file_change_also_requires_a_k8s_pass(tmp_path: Path) -> None:
    """DEBT-083: a push that only changes a backend/tests/test_k8s_*.py file (the suite that
    exercises the k8s-specific scripts/manifests) must also carry a recorded --k8s PASS."""
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "backend/tests/test_k8s_deploy_order.py", "# test\n")
    proc = _run_hook(repo, f"refs/heads/feature {new} refs/heads/feature {base}\n")
    assert proc.returncode == 1
    assert "no matching .gate/k8s-pass PASS" in proc.stderr


def test_dry_run_reports_the_plan_without_requiring_a_pass(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    new = _commit_file(repo, "deploy/k8s/base/foo.yaml", "kind: ConfigMap\n")
    proc = subprocess.run(
        ["bash", str(repo / ".githooks" / "pre-push"), "origin", "git@github.com:x/y.git"],
        cwd=repo,
        input=f"refs/heads/feature {new} refs/heads/feature {base}\n",
        env={**_dry_run_env(), "PATH": _path_env()},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 10
    assert "a recorded --k8s PASS will be required" in proc.stdout


def _dry_run_env() -> dict[str, str]:
    import os

    return {**os.environ, "SECRAG_PREPUSH_DRY_RUN": "1"}


def _path_env() -> str:
    import os

    return os.environ.get("PATH", "/usr/bin:/bin")
