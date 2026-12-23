"""Tests for the id-shape WARN reporting and `--fail-on-added` mode `private_names.main()`
gained on top of its existing private-file-name / wording checks (user OK 2026-12-23: the guard
starts WARN-only). None of this existed before this block -- every test here fails on the
pre-block code (the CLI had no `--fail-on-added`/`--verbose-ids` flags and never scanned for id
shapes at all).

Fixture id-shaped strings -- and the one pre-existing private FILE name this suite must exercise
-- are built from separate pieces at call time, never as a contiguous literal in this file's own
source -- see `test_private_ids.py`'s module docstring for why."""

from __future__ import annotations

import stat
import subprocess
from pathlib import Path

from rag_app.devtools import private_names

_HOOK_PATH = Path(__file__).resolve().parents[2] / ".githooks" / "commit-msg"


def _dec(n: str) -> str:
    return "-".join(("DEC", n))


def _private_plan_name() -> str:
    """The one pre-existing private planning file name this suite must write as a fixture (to
    prove the NAMED check still fires alongside an id hit) -- built at runtime so this test
    file's own source carries no contiguous private file name literal."""
    return "_".join(("PARALLEL", "PLAN")) + ".md"


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_id_hit_is_warn_only_exit_code_unchanged(tmp_path: Path, capsys) -> None:
    """A file that has ONLY an id-shaped line (no private file name, no denylisted wording)
    must still make `main()` return 0 -- id hits never fail the step by themselves -- while
    being counted in the summary line and, with `--verbose-ids`, reported with a WARN-ID
    marker."""
    doc = tmp_path / "doc.md"
    doc.write_text("See " + _dec("153") + " for context.\n", encoding="utf-8")

    rc = private_names.main([str(doc), "--verbose-ids"])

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
        "Full plan lives in " + _private_plan_name() + ", see also " + _dec("153") + ".\n",
        encoding="utf-8",
    )

    rc = private_names.main([str(doc), "--verbose-ids"])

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


def test_fail_on_added_unknown_base_ref_is_a_clear_error_not_a_traceback(
    tmp_path: Path, capsys
) -> None:
    """A `--fail-on-added` base ref with no merge-base (unknown ref) must report a one-line
    error and exit 2 -- never let the underlying `CalledProcessError` traceback through."""
    repo = _init_repo(tmp_path)

    rc = private_names.main(["--root", str(repo), "--fail-on-added", "no-such-ref-at-all"])

    assert rc == 2
    captured = capsys.readouterr()
    assert "error" in captured.err.lower()
    assert "Traceback" not in captured.err


# ---------------------------------------------------------------------------
# Default WARN-ID output is a summary, not thousands of lines (--verbose-ids opts in to full)
# ---------------------------------------------------------------------------


def test_default_output_is_a_summary_not_one_line_per_hit(tmp_path: Path, capsys) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text(
        "\n".join(
            [
                "First reference " + _dec("100"),
                "Second reference " + _dec("101"),
                "Third reference " + _dec("102"),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rc = private_names.main([str(doc)])

    assert rc == 0
    captured = capsys.readouterr()
    # The summary headers legitimately say "WARN-ID by label"/"... total" -- only the per-line
    # hit marker ("  WARN-ID <hit>", two leading spaces) must be absent in the default mode.
    assert "\n  WARN-ID " not in captured.err
    assert "by label" in captured.err
    assert "DEC: 3" in captured.err
    assert "3 WARN-ID total" in captured.err


def test_verbose_ids_flag_prints_every_line(tmp_path: Path, capsys) -> None:
    doc = tmp_path / "doc.md"
    doc.write_text("Reference " + _dec("100") + "\n", encoding="utf-8")

    rc = private_names.main([str(doc), "--verbose-ids"])

    assert rc == 0
    captured = capsys.readouterr()
    assert "WARN-ID" in captured.err
    assert "by label" not in captured.err


# ---------------------------------------------------------------------------
# `.githooks/commit-msg`: word boundaries, noqa and scissors-line handling (shell hook review)
# ---------------------------------------------------------------------------


def _run_hook(message: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    msg_file = tmp_path / "COMMIT_EDITMSG"
    msg_file.write_text(message, encoding="utf-8")
    return subprocess.run(
        ["bash", str(_HOOK_PATH), str(msg_file)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_hook_exists_and_is_executable() -> None:
    assert _HOOK_PATH.is_file()
    mode = _HOOK_PATH.stat().st_mode
    assert mode & stat.S_IXUSR


def test_hook_does_not_warn_on_words_that_merely_contain_da_or_f_row_digits(tmp_path: Path) -> None:
    """Real-world tokens that are not private ids must never trip the hook: "CUDA-12" is a GPU
    toolkit version, "PDF417" is a barcode symbology (its tail digits alone would otherwise look
    like an F-row id)."""
    result = _run_hook("build: bump CUDA-12 toolkit, encode labels as PDF417\n", tmp_path)

    assert result.returncode == 0
    assert "WARN" not in result.stderr


def test_hook_warns_on_a_real_id_shape(tmp_path: Path) -> None:
    result = _run_hook("fix: adjust retry window (" + _dec("153") + ")\n", tmp_path)

    assert result.returncode == 0
    assert "WARN" in result.stderr
    assert _dec("153") in result.stderr


def test_hook_ignores_noqa_suppression_codes(tmp_path: Path) -> None:
    result = _run_hook("chore: silence a lint warning (noqa: F401)\n", tmp_path)

    assert result.returncode == 0
    assert "WARN" not in result.stderr


def test_hook_stops_at_the_scissors_line(tmp_path: Path) -> None:
    """`git commit -v` appends the diff below a scissors marker; content only below it (e.g. a
    diff hunk that happens to add a line with an id-shaped token) must never be scanned."""
    message = (
        "chore: tidy up\n"
        "\n"
        "# ------------------------ >8 ------------------------\n"
        "# Do not modify or remove the line above.\n"
        "+line added in the diff mentioning " + _dec("999") + "\n"
    )
    result = _run_hook(message, tmp_path)

    assert result.returncode == 0
    assert "WARN" not in result.stderr
