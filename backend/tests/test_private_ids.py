"""Tests for `rag_app.devtools.private_ids` (F-row guard brief, user OK 2026-12-23): the
generic id-shape detector (DEC-/DEBT-/DA-/T-row/F-row) plus the optional local block-name
denylist and the `--fail-on-added`-only diff helper.

None of this module existed before this block -- every test here fails on the pre-block code
with an ImportError, which is the "fails on old code" proof.

Fixture id-shaped strings are built from separate pieces at call time (never written as a
contiguous literal in this file's own source text): this test module is itself part of the
public, tracked repo, and the block's own id guard (run over the block's added diff lines
before hand-back) must find zero hits in files the block writes -- building the strings at
runtime keeps the literal source clean while still exercising the real detection shapes."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from rag_app.devtools import private_ids


def _id(*parts: str) -> str:
    """Join parts with '-' at runtime -- see module docstring."""
    return "-".join(parts)


def _dec(n: str) -> str:
    return _id("DEC", n)


def _debt(n: str) -> str:
    return _id("DEBT", n)


def _da(*parts: str) -> str:
    return _id("DA", *parts)


def _trow(phase: str, minor: str, leaf: str, letter: str = "") -> str:
    return f"T{phase}.{minor}{letter}.{leaf}"


def _trow2(phase: str, minor: str, letter: str = "") -> str:
    """Two-part T-row id (no leaf segment), e.g. a group-level task id."""
    return f"T{phase}.{minor}{letter}"


def _frow(n: str) -> str:
    return f"F{n}"


# ---------------------------------------------------------------------------
# Generic id shapes: real hits
# ---------------------------------------------------------------------------


def test_dec_id_is_detected() -> None:
    line = "fix: adjust the retry window (" + _dec("153") + ")"
    hits = private_ids.find_id_hits([line], "x.py")
    assert len(hits) == 1
    assert hits[0].label == "DEC"


def test_debt_id_is_detected() -> None:
    line = "# tracked as " + _debt("104") + " until the follow-up lands"
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "DEBT"


def test_da_id_is_detected() -> None:
    line = "# see " + _da("15", "C") + " for the review note"
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "DA"


@pytest.mark.parametrize(
    "da_id",
    [
        # The most common real-world shape: DA-<lowercase-block-slug>-<n>. Fictional slugs
        # (same "zz-"/"yy-" convention as the block-name-denylist tests above), never a real
        # block id -- this module's own self-check must find zero private ids in its own
        # tracked source, including a test fixture's literal text.
        _da(_id("zz", "fictional", "block"), "1"),
        _da(_id("yy", "other", "block"), "1"),
        # Mixed/upper-case block slugs also occur.
        _da("SAB", "1"),
        _da("15OSS", "2"),
    ],
)
def test_da_id_with_lowercase_or_mixed_block_slug_is_detected(da_id: str) -> None:
    line = "# see " + da_id + " for the review note"
    hits = private_ids.find_id_hits([line], "x.py")
    assert len(hits) == 1
    assert hits[0].label == "DA"


def test_t_row_id_is_detected() -> None:
    line = "# implements " + _trow("15", "3", "1")
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "T-row"


def test_t_row_id_with_letter_leaf_is_detected() -> None:
    line = "# implements " + _trow("12", "6", "2", letter="a")
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "T-row"


def test_two_part_t_row_id_is_detected() -> None:
    """A two-part task id (phase.minor, no leaf segment) must also match."""
    line = "# tracked under " + _trow2("12", "4")
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "T-row"


def test_two_part_t_row_id_with_letter_is_detected() -> None:
    line = "# tracked under " + _trow2("14", "7", letter="a")
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "T-row"


def test_f_row_id_is_detected() -> None:
    line = "# fixes " + _frow("122")
    hits = private_ids.find_id_hits([line], "x.py")
    assert hits[0].label == "F-row"


def test_f_row_pattern_skips_noqa_suppression_codes() -> None:
    """A ruff/flake8 `# noqa: F401`-style suppression is public tooling syntax, not a private
    F-row id, and must never WARN -- even though its shape (`F` + digits) is otherwise
    identical."""
    assert private_ids.find_id_hits(["x = 1  # noqa: F401"], "x.py") == []
    assert private_ids.find_id_hits(["y = 2  # noqa:F811,E501"], "x.py") == []


def test_clean_line_has_no_hits() -> None:
    assert private_ids.find_id_hits(["plain ordinary English prose, no ids here"], "x.py") == []


# ---------------------------------------------------------------------------
# False-positive guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "see " + _id("CVE", "2024", "31445") + " for the upstream advisory",
        "the endpoint returns 404 when the record is missing, 500 on a crash",
        "maps to ASVS V8.1.2 in the leaf-level matrix",
        "OWASP Top 10 A01 (broken access control) and LLM01 (prompt injection)",
        "pinned to k8s v1.28.3 / chart version 2.3.4",
        "the CSS class is named T1 and the ML metric reported is an F1 score",
        # Real-world tool/product names that merely contain the letters "DA" or an F-row-shaped
        # digit group must not match just because the DA suffix now also allows lower-case.
        "see CUDA-12 toolkit release notes for the new driver",
        "disassembled with IDA-Pro before the patch shipped",
        "encode the label as a PDF417 barcode",
    ],
)
def test_public_ids_are_not_false_positives(line: str) -> None:
    assert private_ids.find_id_hits([line], "x.py") == []


# ---------------------------------------------------------------------------
# Block-name denylist (optional, local, outside the repo)
# ---------------------------------------------------------------------------


def test_block_name_matches_only_with_denylist_file(tmp_path: Path) -> None:
    block_name = _id("zz", "sample", "block")
    # A numeric-only comment-adjacent entry is skipped (see the next test) -- built at runtime,
    # like `block_name` above, rather than written as a contiguous literal.
    numeric_entry = _id("77", "7")
    denylist = tmp_path / "blocks.txt"
    denylist.write_text(block_name + "\n# a comment\n" + numeric_entry + "\n", encoding="utf-8")

    patterns = private_ids.load_block_name_patterns_from_path(denylist)
    line = "touches the " + block_name + " worktree"
    hits = private_ids.find_id_hits([line], "x.py", patterns)
    assert len(hits) == 1
    assert hits[0].label == "block"


def test_purely_numeric_entries_are_skipped_in_denylist(tmp_path: Path) -> None:
    # Built at runtime (not a contiguous literal in this file's own source): a purely numeric
    # id could coincide with a real phase/version number already present in the private planning
    # file this check never reads -- see module docstring.
    numeric_entry = _id("99", "99")
    denylist = tmp_path / "blocks.txt"
    denylist.write_text(numeric_entry + "\n", encoding="utf-8")
    patterns = private_ids.load_block_name_patterns_from_path(denylist)
    assert patterns == ()


def test_missing_denylist_file_means_generic_patterns_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(private_ids.ENV_BLOCK_NAMES_FILE, "/nonexistent/path/blocks.txt")
    assert private_ids.load_block_name_patterns() == ()


def test_unset_env_var_means_generic_patterns_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(private_ids.ENV_BLOCK_NAMES_FILE, raising=False)
    assert private_ids.load_block_name_patterns() == ()


def test_env_var_wired_to_a_real_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    block_name = _id("yy", "another", "block")
    denylist = tmp_path / "blocks.txt"
    denylist.write_text(block_name + "\n", encoding="utf-8")
    monkeypatch.setenv(private_ids.ENV_BLOCK_NAMES_FILE, str(denylist))
    patterns = private_ids.load_block_name_patterns()
    assert len(patterns) == 1
    assert patterns[0].search("the " + block_name + " branch")


# ---------------------------------------------------------------------------
# Added-lines-only diffing (`--fail-on-added`)
# ---------------------------------------------------------------------------


def _git(args: list[str], cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def _init_repo_with_history(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(["init", "-q"], repo)
    _git(["config", "user.email", "test@example.com"], repo)
    _git(["config", "user.name", "Test"], repo)
    (repo / "notes.txt").write_text("line one\nline two\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "base"], repo)
    return repo


def test_find_added_id_hits_only_flags_new_lines(tmp_path: Path) -> None:
    repo = _init_repo_with_history(tmp_path)
    dec_id = _dec("200")
    (repo / "notes.txt").write_text(
        "line one\nline two\nline three mentions " + dec_id + "\n", encoding="utf-8"
    )
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "add a line"], repo)

    hits = private_ids.find_added_id_hits(repo, "HEAD~1")
    assert len(hits) == 1
    assert hits[0].label == "DEC"
    assert hits[0].line == 3


def test_find_added_id_hits_ignores_unchanged_lines(tmp_path: Path) -> None:
    """A pre-existing id-shaped line that a commit does not touch must never show up as
    'added' -- only genuinely new lines count."""
    repo = _init_repo_with_history(tmp_path)
    debt_id = _debt("77")
    (repo / "old.txt").write_text("already here: " + debt_id + "\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "pre-existing id"], repo)

    (repo / "notes.txt").write_text("line one\nline two\nunrelated addition\n", encoding="utf-8")
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "unrelated change"], repo)

    hits = private_ids.find_added_id_hits(repo, "HEAD~1")
    assert hits == []


def test_find_added_id_hits_no_hits_when_no_diff(tmp_path: Path) -> None:
    repo = _init_repo_with_history(tmp_path)
    assert private_ids.find_added_id_hits(repo, "HEAD") == []


def test_added_lines_raises_a_clear_error_when_there_is_no_merge_base(tmp_path: Path) -> None:
    """An unknown ref (or, in CI, a shallow clone with no common ancestor) must raise the
    dedicated `AddedLinesError`, not let `git`'s own `CalledProcessError` propagate -- callers
    then print a one-line message instead of a traceback."""
    repo = _init_repo_with_history(tmp_path)

    with pytest.raises(private_ids.AddedLinesError):
        private_ids.added_lines(repo, "no-such-ref-at-all")


def test_added_line_starting_with_two_pluses_is_not_misparsed_as_a_file_header(
    tmp_path: Path,
) -> None:
    """An added line whose own content starts with "++ " becomes "+++ ..." once diff's leading
    "+" marker is prepended -- indistinguishable, by prefix alone, from a real "+++ b/<path>"
    file-header line. It must still be reported as content."""
    repo = _init_repo_with_history(tmp_path)
    (repo / "notes.txt").write_text(
        "line one\nline two\n++ this content happens to start with two pluses\n",
        encoding="utf-8",
    )
    _git(["add", "-A"], repo)
    _git(["commit", "-q", "-m", "add a plus-plus line"], repo)

    lines = private_ids.added_lines(repo, "HEAD~1")

    assert ("notes.txt", 3, "++ this content happens to start with two pluses") in lines
