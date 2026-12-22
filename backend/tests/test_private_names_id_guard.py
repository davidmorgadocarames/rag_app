"""Tests for the id-shape WARN reporting and `--fail-on-added` mode `private_names.main()`
gained on top of its existing private-file-name / wording checks (user OK 2026-12-23: the guard
starts WARN-only). None of this existed before this block -- every test here fails on the
pre-block code (the CLI had no `--fail-on-added` flag and never scanned for id shapes at all).

Fixture id-shaped strings are built from separate pieces at call time, never as a contiguous
literal in this file's own source -- see `test_private_ids.py`'s module docstring for why."""

from __future__ import annotations

import subprocess
from pathlib import Path

from rag_app.devtools import private_names


def _dec(n: str) -> str:
    return "-".join(("DEC", n))


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_id_hit_is_warn_only_exit_code_unchanged(tmp_path: Path, capsys) -> None:
    """A file that has ONLY an id-shaped line (no private file name, no denylisted wording)
    must still make `main()` return 0 -- id hits never fail the step by themselves -- while
    being reported on stderr with a WARN-ID marker and counted in the summary line."""
    doc = tmp_path / "doc.md"
    doc.write_text("See " + _dec("153") + " for context.\n", encoding="utf-8")

    rc = private_names.main([str(doc)])

    assert rc == 0
    captured = capsys.readouterr()
    assert "WARN-ID" in captured.err
    assert "1 private-id-shaped line(s) found" in captured.out


def test_existing_private_name_check_still_fails_regardless_of_id_hits(
    tmp_path: Path, capsys
) -> None:
    """A private planning FILE name still fails the step exactly as before, whether or not the
    same file also happens to carry an id-shaped line."""
    doc = tmp_path / "doc.md"
    doc.write_text(
        "Full plan lives in PARALLEL_PLAN.md, see also " + _dec("153") + ".\n", encoding="utf-8"
    )

    rc = private_names.main([str(doc)])

    assert rc == 1
    captured = capsys.readouterr()
    assert "NAMED" in captured.err
    assert "WARN-ID" in captured.err


def test_clean_file_has_no_id_warn_and_passes(tmp_path: Path, capsys) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text("Plain neutral public documentation, no ids here.\n", encoding="utf-8")

    rc = private_names.main([str(doc)])

    assert rc == 0
    captured = capsys.readouterr()
    assert "WARN-ID" not in captured.err
    assert "0 private-id-shaped line(s) found" in captured.out


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(["init", "-q"], repo)
    _git(["config", "user.email", "test@example.com"], repo)
    _git(["config", "user.name", "Test"], repo)
    (repo / "README.md").write_text("Public neutral readme.\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "base"], repo)
    return repo


def test_fail_on_added_is_off_by_default(tmp_path: Path) -> None:
    """Without `--fail-on-added`, a tracked file with an id-shaped line that main() scans
    directly by path still returns 0 (WARN-only) -- the default gate.sh invocation never
    passes the flag, so its exit code is untouched by this block."""
    repo = _init_repo(tmp_path)
    doc = repo / "notes.md"
    doc.write_text("References " + _dec("200") + ".\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "add a note"], repo)

    rc = private_names.main(["--root", str(repo)])
    assert rc == 0


def test_fail_on_added_fails_when_a_new_line_has_an_id(tmp_path: Path, capsys) -> None:
    repo = _init_repo(tmp_path)
    doc = repo / "notes.md"
    doc.write_text("References " + _dec("200") + ".\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "add a note"], repo)

    rc = private_names.main(["--root", str(repo), "--fail-on-added", "HEAD~1"])

    assert rc == 1
    captured = capsys.readouterr()
    assert "FAIL-ADDED" in captured.err


def test_fail_on_added_passes_when_the_id_line_is_pre_existing(tmp_path: Path) -> None:
    """A line that already carried an id BEFORE the base ref is not an "added" line against
    that base and must not fail `--fail-on-added`."""
    repo = _init_repo(tmp_path)
    doc = repo / "notes.md"
    doc.write_text("References " + _dec("200") + ".\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "add a note with an id"], repo)

    (repo / "other.md").write_text("Unrelated neutral addition.\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "unrelated change"], repo)

    rc = private_names.main(["--root", str(repo), "--fail-on-added", "HEAD~1"])
    assert rc == 0
