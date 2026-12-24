"""The `lakehouse` gate step's re-fetch dry run. The corpus manifests
(`data/corpus_manifest*.json`) carry no hash field, so this compares the sha256 of each
RE-FETCHED raw payload against the sha256 of the LOCAL raw file the manifest item points to
(`data/raw_md*/<filename>`), keyed by slug -- never a manifest format change. Zero compared
items is always a FAIL, never a silent pass: a missing manifest/raw-file must never look
like "nothing to check".

Pure comparison logic lives here (hermetically testable -- no network, no real files beyond
a tmp_path fixture); `lakehouse/scripts/refetch_dry_run.py` wires this to a real network
re-fetch and the real `data/` directories for the gate step.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class RawFileMissing(FileNotFoundError):
    """A manifest item's local raw file does not exist under any candidate raw dir -- a
    silent skip here would let a corrupted/missing corpus file pass as "nothing to compare"."""


@dataclass(frozen=True)
class DryRunMismatch:
    slug: str
    expected_sha256: str
    actual_sha256: str


@dataclass(frozen=True)
class DryRunResult:
    compared: int
    mismatches: tuple[DryRunMismatch, ...]

    @property
    def ok(self) -> bool:
        # Zero compared items is a FAIL, not a vacuous pass.
        return self.compared > 0 and not self.mismatches


def local_raw_sha256_by_slug(
    manifest_items: Iterable[Mapping[str, Any]], raw_dirs: Sequence[Path]
) -> dict[str, str]:
    """slug -> sha256 of the local raw file the item's `filename` points to, searched across
    every dir in `raw_dirs` in order (the caller passes all plausible raw dirs -- this
    module does not know about `raw_md` vs `raw_pdfs` vs the `_extended` siblings)."""
    result: dict[str, str] = {}
    for item in manifest_items:
        slug = str(item["slug"])
        filename = str(item["filename"])
        found: Path | None = None
        for raw_dir in raw_dirs:
            candidate = raw_dir / filename
            if candidate.exists():
                found = candidate
                break
        if found is None:
            raise RawFileMissing(
                f"no local raw file for slug {slug!r} (filename {filename!r}) under "
                f"{[str(d) for d in raw_dirs]}"
            )
        result[slug] = hashlib.sha256(found.read_bytes()).hexdigest()
    return result


def run_dry_run(
    manifest_items: Sequence[Mapping[str, Any]],
    raw_dirs: Sequence[Path],
    refetch: Callable[[Mapping[str, Any]], bytes],
) -> DryRunResult:
    """Compares each item's freshly re-fetched payload sha256 against its local raw file's
    sha256. `refetch` is injected so this stays hermetically testable (tests pass a stub
    that returns canned bytes; `refetch_dry_run.py` passes a real network GET)."""
    local_hashes = local_raw_sha256_by_slug(manifest_items, raw_dirs)
    mismatches: list[DryRunMismatch] = []
    compared = 0
    for item in manifest_items:
        slug = str(item["slug"])
        actual = hashlib.sha256(refetch(item)).hexdigest()
        compared += 1
        expected = local_hashes[slug]
        if actual != expected:
            mismatches.append(
                DryRunMismatch(slug=slug, expected_sha256=expected, actual_sha256=actual)
            )
    return DryRunResult(compared=compared, mismatches=tuple(mismatches))
