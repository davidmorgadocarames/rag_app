"""Dagster assets wrapping the bronze fetchers: one `bronze_<source_id>` asset per catalogue
`source_id`. `make_bronze_asset` resolves the `source_id` through `catalogue.get_source()`
AT DEFINITION-LOAD TIME (when this module/factory call runs, not when the asset later
materializes) -- so an asset built for a `source_id` outside the allow-list fails to even
load, the earliest possible point the scope rule can bite
(`lakehouse/tests/test_allowlist.py`).

CWE/CAPEC/KEV are one-shot fetches; NVD and the OWASP families need extra config the plain
`@asset` decorator does not take a plain Python argument for, so each gets its own thin
wrapper function with the same allow-list-at-load-time guarantee.
"""

# NOTE: no `from __future__ import annotations` here on purpose -- dagster 1.9.5's own
# `context` parameter validation (`_validate_context_type_hint`) reads the RAW
# `inspect.signature` annotation and only accepts the real `AssetExecutionContext` class (or
# a handful of others, or no annotation at all); PEP 563's postponed evaluation would turn it
# into the string `"AssetExecutionContext"`, which that check rejects outright.

from dagster import AssetExecutionContext, AssetsDefinition, Config, asset

from .catalogue import get_source
from .fetchers import FetchedPayload, fetch_capec, fetch_cisa_kev, fetch_cwe, fetch_nvd


def asset_name_for(source_id: str) -> str:
    return f"bronze_{source_id.replace('-', '_')}"


def make_bronze_asset(source_id: str) -> AssetsDefinition:
    """One `bronze_<source_id>` asset for a one-shot source (CWE/CAPEC/KEV). Raises
    `UnknownSourceId` immediately if `source_id` is not in the catalogue -- never deferred to
    materialization time."""
    source = get_source(source_id)  # allow-list enforcement at definition-load time
    fetch_by_source_id = {
        "cwe": fetch_cwe,
        "capec": fetch_capec,
        "cisa-kev": fetch_cisa_kev,
    }
    try:
        fetch_fn = fetch_by_source_id[source_id]
    except KeyError:
        raise ValueError(
            f"'{source_id}' is in the catalogue but has no one-shot fetcher wired in "
            "make_bronze_asset -- use make_nvd_asset/make_owasp_family_asset instead"
        ) from None

    @asset(name=asset_name_for(source_id))
    def _bronze_asset(context: AssetExecutionContext) -> FetchedPayload:
        payload = fetch_fn()
        context.log.info("fetched %s: %d bytes", source.source_id, len(payload.payload))
        return payload

    return _bronze_asset


class NvdAssetConfig(Config):
    """Dagster run config for `bronze_nvd` -- a human supplies the CWE ids to filter by when
    starting the run (no auto-derivation from the corpus in this block)."""

    cwe_ids: list[str] = []


def make_nvd_asset() -> AssetsDefinition:
    get_source("nvd")  # allow-list enforcement at definition-load time

    @asset(name=asset_name_for("nvd"))
    def _bronze_nvd(context: AssetExecutionContext, config: NvdAssetConfig) -> list[FetchedPayload]:
        payloads = fetch_nvd(cwe_ids=config.cwe_ids)
        context.log.info("fetched nvd: %d page(s)", len(payloads))
        return payloads

    return _bronze_nvd


OWASP_FAMILY_SOURCE_IDS = ("owasp-top10", "owasp-cheatsheets", "owasp-asvs")


class OwaspFamilyAssetConfig(Config):
    """A human (or the Dagster run launcher) supplies the already-loaded corpus-v2 manifest
    items for this source's family (see `fetchers.select_manifest_items_for_source`) -- this
    asset never reads `data/corpus_manifest*.json` itself, so it stays testable without disk
    I/O."""

    manifest_items: list[dict[str, str]] = []


def make_owasp_family_asset(source_id: str) -> AssetsDefinition:
    if source_id not in OWASP_FAMILY_SOURCE_IDS:
        raise ValueError(f"'{source_id}' is not an OWASP-family source_id")
    source = get_source(source_id)  # allow-list enforcement at definition-load time

    from .fetchers import fetch_owasp_family, select_manifest_items_for_source

    @asset(name=asset_name_for(source_id))
    def _bronze_owasp_family(
        context: AssetExecutionContext, config: OwaspFamilyAssetConfig
    ) -> list[FetchedPayload]:
        selected = select_manifest_items_for_source(source, config.manifest_items)
        payloads = fetch_owasp_family(source, selected)
        context.log.info("re-fetched %s: %d item(s) for lineage", source.source_id, len(payloads))
        return payloads

    return _bronze_owasp_family
