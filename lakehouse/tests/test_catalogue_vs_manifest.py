"""T19.0.2: the "already in v2?" column in docs/corpus/SOURCES.md must equal the COMPUTED diff
against the real corpus manifests, never a hand-typed value that can silently drift.

Uses a frozen fixture (tests/fixtures/corpus_v2_slug_prefixes.json) -- a snapshot of which slug
prefixes are present in data/corpus_manifest.json + data/corpus_manifest_extended.json, taken
once after running `scripts/fetch_corpus.py` + `scripts/fetch_corpus.py --extended` (2026-12-23)
-- so this test is reproducible in CI without needing those git-ignored files present."""

from __future__ import annotations

import json
import re
from pathlib import Path

from lakehouse.catalogue import CATALOGUE, already_in_v2

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCES_MD = REPO_ROOT / "docs" / "corpus" / "SOURCES.md"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "corpus_v2_slug_prefixes.json"


def _frozen_slugs() -> set[str]:
    """Reconstruct a minimal slug set that reproduces the frozen prefixes-present snapshot --
    enough for `already_in_v2()` (which only looks at the prefix before the first `-`)."""
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return {f"{prefix}-x" for prefix in data["prefixes_present"]}


def _parse_sources_md_column() -> dict[str, str]:
    """Parses the "Already in v2?" column of the one real markdown table in SOURCES.md, keyed
    by source_id (the first cell, backtick-quoted)."""
    text = SOURCES_MD.read_text(encoding="utf-8")
    header_match = re.search(r"^\|.*Already in v2\?.*\|$", text, re.MULTILINE)
    assert header_match, "SOURCES.md table header 'Already in v2?' not found"
    header_cols = [c.strip() for c in header_match.group(0).strip("|").split("|")]
    v2_col_index = header_cols.index("Already in v2?")

    result: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^\|\s*`([a-z0-9-]+)`\s*\|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        result[m.group(1)] = cells[v2_col_index]
    return result


def test_sources_md_already_in_v2_matches_computed_diff() -> None:
    slugs = _frozen_slugs()
    declared = _parse_sources_md_column()
    assert set(declared) == {s.source_id for s in CATALOGUE}, (
        "SOURCES.md table rows must match the catalogue's source_ids exactly"
    )
    for source in CATALOGUE:
        computed = "Yes" if already_in_v2(source, slugs) else "No"
        assert declared[source.source_id] == computed, (
            f"SOURCES.md declares already_in_v2={declared[source.source_id]!r} for "
            f"'{source.source_id}' but the computed diff says {computed!r}"
        )


def test_already_in_v2_is_computed_not_assumed() -> None:
    # Unit-level proof of the diff logic itself, independent of the doc file: a source with a
    # declared prefix is "in v2" only if that prefix is actually present in the manifest slugs.
    from lakehouse.catalogue import Source

    probe = Source(
        source_id="probe",
        url="n/a",
        format="n/a",
        licence="n/a",
        attribution="n/a",
        update_frequency="n/a",
        expected_size="n/a",
        personal_data="none",
        v2_slug_prefixes=("top10",),
    )
    assert already_in_v2(probe, {"top10-a03-injection"}) is True
    assert already_in_v2(probe, {"cs-sql-injection", "asvs-0x10"}) is False

    never_in_v2 = Source(
        source_id="probe-new",
        url="n/a",
        format="n/a",
        licence="n/a",
        attribution="n/a",
        update_frequency="n/a",
        expected_size="n/a",
        personal_data="none",
        v2_slug_prefixes=(),
    )
    assert already_in_v2(never_in_v2, {"top10-a03-injection", "cs-x", "asvs-y"}) is False
