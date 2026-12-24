"""The scope rule, enforced at the Dagster asset layer: an asset for a `source_id` that is
not in the catalogue allow-list must fail at DEFINITION LOAD time (when the factory is
called to build the asset), never deferred to materialization time."""

from __future__ import annotations

import pytest
from lakehouse.assets import (
    OWASP_FAMILY_SOURCE_IDS,
    make_bronze_asset,
    make_nvd_asset,
    make_owasp_family_asset,
)
from lakehouse.catalogue import UnknownSourceId
from lakehouse.definitions import BRONZE_ASSETS, defs


def test_unknown_source_id_fails_at_definition_load_not_materialization() -> None:
    with pytest.raises(UnknownSourceId):
        make_bronze_asset("some-made-up-source-not-in-the-catalogue")


def test_a_one_shot_asset_exists_for_every_cwe_capec_kev_source() -> None:
    for source_id in ("cwe", "capec", "cisa-kev"):
        asset_def = make_bronze_asset(source_id)
        assert asset_def is not None


def test_owasp_family_asset_rejects_a_non_owasp_source_id() -> None:
    with pytest.raises(ValueError, match="not an OWASP-family source_id"):
        make_owasp_family_asset("cwe")


def test_owasp_family_assets_build_for_every_declared_family() -> None:
    for source_id in OWASP_FAMILY_SOURCE_IDS:
        asset_def = make_owasp_family_asset(source_id)
        assert asset_def is not None


def test_nvd_asset_builds() -> None:
    assert make_nvd_asset() is not None


def test_definitions_load_cleanly_with_one_asset_per_catalogue_source() -> None:
    # Importing lakehouse.definitions already built every asset at module-load time -- if an
    # unknown/unwired source_id ever sneaks into the catalogue, importing this module itself
    # fails (caught by CI/the gate step, not by a developer starting Dagster locally).
    assert defs is not None
    assert len(BRONZE_ASSETS) == 7  # cwe, capec, cisa-kev, 3 owasp families, nvd = 7
