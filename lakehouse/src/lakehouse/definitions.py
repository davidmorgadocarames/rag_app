"""Dagster `Definitions` for the Phase 19 lakehouse. One `bronze_<source_id>` asset per
catalogue row (`assets.py`) -- covers every source the allow-list already enforces, so
adding a catalogue row with no fetcher wired fails at import time
(`make_bronze_asset`/`make_nvd_asset`/`make_owasp_family_asset` all resolve `get_source()`
immediately).

**Local-dev-only** (`docs/DEPLOYMENT_TARGETS.md`): run with

    cd lakehouse && .venv/bin/dagster dev -m lakehouse.definitions -h 127.0.0.1

`-h 127.0.0.1` binds the webserver to localhost only -- never `0.0.0.0`, this tooling has no
auth of its own and must never be reachable from outside the developer's own machine.

The KEV/NVD schedule below exists in code but is `DefaultScheduleStatus.STOPPED` -- it never
runs unless a human starts Dagster locally AND turns it on by hand in the UI (X13: nothing
here is dormant-in-the-app sense since there is no app route at all, but this is the
equivalent "off by default" discipline for a local scheduler).
"""

from __future__ import annotations

from dagster import DefaultScheduleStatus, Definitions, ScheduleDefinition, define_asset_job

from .assets import (
    OWASP_FAMILY_SOURCE_IDS,
    make_bronze_asset,
    make_nvd_asset,
    make_owasp_family_asset,
)

ONE_SHOT_SOURCE_IDS = ("cwe", "capec", "cisa-kev")

BRONZE_ASSETS = (
    [make_bronze_asset(source_id) for source_id in ONE_SHOT_SOURCE_IDS]
    + [make_owasp_family_asset(source_id) for source_id in OWASP_FAMILY_SOURCE_IDS]
    + [make_nvd_asset()]
)

# TF53: KEV/NVD change daily upstream, but a refresh is a manually-reviewed, human-started
# load (skill `corpus-change` / the gold loader) -- this schedule exists for a developer who
# wants a local convenience trigger, never an automatic promotion path. STOPPED by default.
kev_nvd_refresh_job = define_asset_job(
    "kev_nvd_refresh_job", selection=["bronze_cisa_kev", "bronze_nvd"]
)
kev_nvd_refresh_schedule = ScheduleDefinition(
    job=kev_nvd_refresh_job,
    cron_schedule="0 6 * * *",
    default_status=DefaultScheduleStatus.STOPPED,
)

defs = Definitions(
    assets=BRONZE_ASSETS,
    schedules=[kev_nvd_refresh_schedule],
)
