"""TF52 / PHASE_PLANNING Phase-19 gate: "every source has a licence entry". Every catalogue
source_id must have its own level-2 markdown heading (## `source_id`) in LICENSES-DATA.md."""

from __future__ import annotations

import re
from pathlib import Path

from lakehouse.catalogue import CATALOGUE

REPO_ROOT = Path(__file__).resolve().parents[2]
LICENSES_DATA = REPO_ROOT / "LICENSES-DATA.md"


def _documented_source_ids() -> set[str]:
    text = LICENSES_DATA.read_text(encoding="utf-8")
    return set(re.findall(r"^## `([a-z0-9-]+)`$", text, re.MULTILINE))


def test_every_catalogue_source_has_a_licence_entry() -> None:
    documented = _documented_source_ids()
    missing = {s.source_id for s in CATALOGUE} - documented
    assert not missing, f"LICENSES-DATA.md has no entry for: {sorted(missing)}"


def test_licenses_data_has_no_entry_for_an_unknown_source() -> None:
    documented = _documented_source_ids()
    extra = documented - {s.source_id for s in CATALOGUE}
    assert not extra, f"LICENSES-DATA.md documents source_ids not in the catalogue: {sorted(extra)}"
