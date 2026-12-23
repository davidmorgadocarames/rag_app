"""T19.1.1 scope rule (DEC-139): fetchers may only read `source_id`s from the catalogue
allow-list, and no catalogue row may declare personal data. Both fail loudly (never silently
skip a bad source), matching the "no personal data ever enters the lakehouse" promise."""

from __future__ import annotations

import pytest
from lakehouse.catalogue import (
    CATALOGUE,
    PersonalDataRejected,
    Source,
    UnknownSourceId,
    get_source,
    load_catalogue,
)


def test_known_source_id_resolves() -> None:
    source = get_source("cwe")
    assert source.source_id == "cwe"
    assert source.personal_data == "none"


def test_unknown_source_id_is_rejected() -> None:
    with pytest.raises(UnknownSourceId):
        get_source("some-made-up-source-not-in-the-catalogue")


def test_real_catalogue_has_no_personal_data() -> None:
    # The canonical catalogue (docs/corpus/SOURCES.md's source) must load cleanly.
    loaded = load_catalogue()
    assert len(loaded) == len(CATALOGUE)
    assert all(s.personal_data == "none" for s in loaded.values())


def test_catalogue_row_with_personal_data_is_rejected_at_load() -> None:
    bad_row = Source(
        source_id="user-uploads",
        url="https://example.invalid/uploads",
        format="pdf",
        licence="n/a",
        attribution="n/a",
        update_frequency="n/a",
        expected_size="n/a",
        personal_data="user-uploaded documents",
    )
    with pytest.raises(PersonalDataRejected):
        load_catalogue((*CATALOGUE, bad_row))


def test_get_source_also_rejects_personal_data_before_lookup() -> None:
    bad_row = Source(
        source_id="cv-archive",
        url="https://example.invalid/cvs",
        format="pdf",
        licence="n/a",
        attribution="n/a",
        update_frequency="n/a",
        expected_size="n/a",
        personal_data="candidate CVs",
    )
    with pytest.raises(PersonalDataRejected):
        get_source("cv-archive", (*CATALOGUE, bad_row))
