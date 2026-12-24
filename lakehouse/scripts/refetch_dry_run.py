#!/usr/bin/env python3
"""The `lakehouse` gate step's re-fetch dry run: re-fetches every OWASP-family corpus-v2
manifest item over the network and compares its sha256 against the sha256 of the local raw
file the manifest already points to (`data/raw_md*/<filename>`). Never writes a bronze row
(no `write_deltalake` call anywhere in this script) -- a pure drift check between what is
committed locally and what upstream serves today.

The extended manifest (`data/corpus_manifest_extended.json`) is git-ignored -- if it is
absent in the tree being checked (a throwaway worktree) but present under `--main-root`, it
is copied in first: without it, zero items would be compared, which must FAIL, never
silently pass as "nothing to check".

Usage:

    python refetch_dry_run.py --repo-root /path/to/repo [--main-root /path/to/main/checkout]

Exit code: 0 all compared items match (and at least one was compared); 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lakehouse.catalogue import CATALOGUE  # noqa: E402
from lakehouse.dry_run import run_dry_run  # noqa: E402
from lakehouse.fetchers import (  # noqa: E402
    fetch_owasp_family,
    select_manifest_items_for_source,
)

MANIFEST_NAMES = ("corpus_manifest.json", "corpus_manifest_extended.json")
RAW_DIR_NAMES = ("raw_md", "raw_pdfs", "raw_md_extended", "raw_pdfs_extended")
OWASP_FAMILY_SOURCE_IDS = ("owasp-top10", "owasp-cheatsheets", "owasp-asvs")


def _ensure_manifests_present(repo_root: Path, main_root: Path | None) -> None:
    if main_root is None:
        return
    for name in MANIFEST_NAMES:
        dest = repo_root / "data" / name
        src = main_root / "data" / name
        if not dest.exists() and src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, dest)


def _load_manifest_items(repo_root: Path) -> list[dict]:
    items: list[dict] = []
    for name in MANIFEST_NAMES:
        path = repo_root / "data" / name
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        items.extend(data["items"])
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", required=True, type=Path)
    parser.add_argument("--main-root", default=None, type=Path)
    args = parser.parse_args(argv)

    _ensure_manifests_present(args.repo_root, args.main_root)
    manifest_items = _load_manifest_items(args.repo_root)
    if not manifest_items:
        print("FAIL: no corpus manifest items found -- run scripts/fetch_corpus.py first")
        return 1

    raw_dirs = [args.repo_root / "data" / name for name in RAW_DIR_NAMES]

    session = requests.Session()
    selected_items: list[dict] = []
    payload_by_slug: dict[str, bytes] = {}
    for source in CATALOGUE:
        if source.source_id not in OWASP_FAMILY_SOURCE_IDS:
            continue
        family_items = select_manifest_items_for_source(source, manifest_items)
        if not family_items:
            continue
        fetched = fetch_owasp_family(source, family_items, session=session)
        for payload in fetched:
            assert payload.lineage_slug is not None
            payload_by_slug[payload.lineage_slug] = payload.payload
        selected_items.extend(family_items)

    if not selected_items:
        print("FAIL: zero OWASP-family manifest items selected -- nothing to compare")
        return 1

    result = run_dry_run(selected_items, raw_dirs, lambda item: payload_by_slug[item["slug"]])

    print(f"compared {result.compared} item(s)")
    for mismatch in result.mismatches:
        print(
            f"  MISMATCH slug={mismatch.slug} "
            f"expected={mismatch.expected_sha256} actual={mismatch.actual_sha256}"
        )
    if result.ok:
        print("PASS: every re-fetched payload's sha256 matches its local raw file")
        return 0
    print("FAIL: re-fetch dry run found a sha256 mismatch or compared zero items")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
