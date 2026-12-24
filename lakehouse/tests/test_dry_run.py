"""The `lakehouse` gate step's dry-run logic: a tampered local raw file must make the
re-fetch dry run FAIL, and zero compared items must never look like a pass."""

from __future__ import annotations

from pathlib import Path

import pytest
from lakehouse.dry_run import RawFileMissing, run_dry_run


def _write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def test_matching_payload_and_local_file_passes(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw_md"
    _write(raw_dir / "a03.md", b"the real content")
    items = [
        {
            "slug": "top10-a03-injection",
            "filename": "a03.md",
            "url": "https://example.invalid/a03.md",
        }
    ]

    result = run_dry_run(items, [raw_dir], refetch=lambda _item: b"the real content")

    assert result.ok
    assert result.compared == 1
    assert result.mismatches == ()


def test_a_tampered_local_raw_file_makes_the_dry_run_fail(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw_md"
    _write(raw_dir / "a03.md", b"TAMPERED -- not what upstream actually serves")
    items = [
        {
            "slug": "top10-a03-injection",
            "filename": "a03.md",
            "url": "https://example.invalid/a03.md",
        }
    ]

    result = run_dry_run(
        items, [raw_dir], refetch=lambda _item: b"the real content upstream serves"
    )

    assert not result.ok
    assert result.compared == 1
    assert len(result.mismatches) == 1
    assert result.mismatches[0].slug == "top10-a03-injection"


def test_zero_compared_items_is_a_fail_never_a_vacuous_pass() -> None:
    result = run_dry_run([], [], refetch=lambda _item: b"")
    assert not result.ok
    assert result.compared == 0


def test_a_missing_local_raw_file_raises_loudly_instead_of_silently_skipping(
    tmp_path: Path,
) -> None:
    raw_dir = tmp_path / "raw_md"
    raw_dir.mkdir()
    items = [
        {
            "slug": "top10-a03-injection",
            "filename": "does-not-exist.md",
            "url": "https://example.invalid/x",
        }
    ]

    with pytest.raises(RawFileMissing):
        run_dry_run(items, [raw_dir], refetch=lambda _item: b"anything")


def test_searches_every_candidate_raw_dir_in_order(tmp_path: Path) -> None:
    raw_md = tmp_path / "raw_md"
    raw_md_extended = tmp_path / "raw_md_extended"
    _write(raw_md_extended / "only-in-extended.md", b"extended content")
    raw_md.mkdir()
    items = [
        {
            "slug": "cs-only-in-extended",
            "filename": "only-in-extended.md",
            "url": "https://example.invalid/x",
        }
    ]

    result = run_dry_run(
        items, [raw_md, raw_md_extended], refetch=lambda _item: b"extended content"
    )

    assert result.ok
    assert result.compared == 1


def test_multiple_items_all_matching_and_one_mismatching(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw_md"
    _write(raw_dir / "a.md", b"content a")
    _write(raw_dir / "b.md", b"content b")
    items = [
        {"slug": "top10-a", "filename": "a.md", "url": "https://example.invalid/a"},
        {"slug": "top10-b", "filename": "b.md", "url": "https://example.invalid/b"},
    ]
    refetched = {"top10-a": b"content a", "top10-b": b"DIFFERENT content b"}

    result = run_dry_run(items, [raw_dir], refetch=lambda item: refetched[item["slug"]])

    assert not result.ok
    assert result.compared == 2
    assert len(result.mismatches) == 1
    assert result.mismatches[0].slug == "top10-b"
