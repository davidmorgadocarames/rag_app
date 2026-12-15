"""DA-22-attack-inventory-2: `private_names.py` must catch a private planning path under
`status/` beyond the original `status/phase-` shape -- `status/blocks/`, `status/proposals/`
and `status/sessions/` are the same private, git-excluded `status/` tree (ORCHESTRATION.md
§1). Each test here reproduces exactly the leak the DA found (a doc naming
`status/blocks/21-0.md`) and fails on the pre-widening pattern set.
"""

from __future__ import annotations

from pathlib import Path

from rag_app.devtools import private_names


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_status_blocks_proposals_sessions_are_caught_in_a_new_file(tmp_path: Path) -> None:
    doc = _write(
        tmp_path / "doc.md",
        "Carried over from the 21-0 re-check (status/blocks/21-0.md, 2026-12-08).\n"
        "Full analysis in status/proposals/2026-12-05_x.md.\n"
        "See status/sessions/2026-12-15.md for the session log.\n",
    )
    hits = private_names.check_file(doc, "docs/some_new_doc.md")
    assert [h.line for h in hits] == [1, 2, 3]
    assert private_names.main([str(doc)]) == 1


def test_plain_english_status_slash_is_not_a_false_positive(tmp_path: Path) -> None:
    """`status/cancel` and `status/progress/attempts/last error` are ordinary prose ("status
    or cancel", "status or progress or attempts..."), not a path into the private tree --
    must not be flagged."""
    doc = _write(
        tmp_path / "doc.md",
        "The task's status/cancel flag and its status/progress/attempts/last error columns"
        " are updated on every event.\n",
    )
    assert private_names.check_file(doc, "docs/some_new_doc.md") == []


def test_grandfathered_pre_existing_adr_citation_still_passes() -> None:
    """A citation already in the grandfather list (pre-existing, already-shipped ADR text)
    is suppressed when scanned with its real repo-relative path -- it is not a NEW leak."""
    rel, text = next(iter(private_names._GRANDFATHERED))
    assert any(p.search(text) for p in private_names._PATTERNS)  # the pattern does match it
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        doc = _write(Path(td) / "x.md", text + "\n")
        assert private_names.check_file(doc, rel) == []  # grandfathered: no hit


def test_a_grandfathered_line_edited_is_no_longer_exempt() -> None:
    """Editing a grandfathered line (even by one character) drops it off the exact-text
    allowlist -- it is treated as a fresh occurrence, same as any other new leak."""
    rel, text = next(iter(private_names._GRANDFATHERED))
    edited = text + " (edited)"
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        doc = _write(Path(td) / "x.md", edited + "\n")
        assert private_names.check_file(doc, rel) != []


def test_a_new_status_path_in_an_otherwise_grandfathered_file_still_fails() -> None:
    """The grandfather list is keyed by (file, EXACT line text), not by file alone -- a brand
    new leak added to one of the already-grandfathered ADR files is still caught."""
    rel, _existing_text = next(iter(private_names._GRANDFATHERED))
    new_leak = "A brand new reference to status/blocks/some-other-block.md here."
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        doc = _write(Path(td) / "x.md", new_leak + "\n")
        assert private_names.check_file(doc, rel) != []
