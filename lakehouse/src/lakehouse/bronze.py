"""Bronze Delta tables. Append-only, history/audit only: nothing here is ever read by the
app at request time, and nothing here decides which corpus version is active -- that stays
`corpus_versions.active` (`backend/src/rag_app/indexing.py`).

Idempotency: a payload whose sha256 is unchanged from the LATEST known row for the same URL
is skipped -- no new row/version on an unchanged upstream. A changed payload (different
sha256) always appends a new row, so the table is a full history, never a dedup-on-write
overwrite.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pyarrow as pa
from deltalake import DeltaTable, write_deltalake
from deltalake.exceptions import TableNotFoundError

from .fetchers import FetchedPayload

BRONZE_COLUMNS = (
    "source_id",
    "url",
    "fetched_at",
    "etag",
    "last_modified",
    "sha256",
    "payload",
    "lineage_slug",
)

# Explicit schema: an all-None column (e.g. every row's `etag` absent) would otherwise infer
# as pyarrow's `null` type, which delta-rs rejects outright ("Invalid data type for Delta
# Lake: Null") -- every nullable column is pinned to `string`/`binary` regardless of what the
# first batch happens to contain.
BRONZE_SCHEMA = pa.schema(
    [
        pa.field("source_id", pa.string(), nullable=False),
        pa.field("url", pa.string(), nullable=False),
        pa.field("fetched_at", pa.string(), nullable=False),
        pa.field("etag", pa.string(), nullable=True),
        pa.field("last_modified", pa.string(), nullable=True),
        pa.field("sha256", pa.string(), nullable=False),
        pa.field("payload", pa.binary(), nullable=False),
        pa.field("lineage_slug", pa.string(), nullable=True),
    ]
)


def sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _latest_sha256_by_url(table_uri: str, storage_options: dict[str, str] | None) -> dict[str, str]:
    """The most-recently-appended sha256 per URL, or `{}` if the table does not exist yet (a
    brand-new bronze table -- not a failure, just "nothing to compare against")."""
    try:
        dt = DeltaTable(table_uri, storage_options=storage_options)
    except TableNotFoundError:
        return {}
    table = dt.to_pyarrow_table(columns=["url", "sha256", "fetched_at"])
    if table.num_rows == 0:
        return {}
    sorted_table = table.sort_by([("fetched_at", "ascending")])
    latest: dict[str, str] = {}
    for url, sha in zip(
        sorted_table.column("url").to_pylist(),
        sorted_table.column("sha256").to_pylist(),
        strict=True,
    ):
        latest[url] = sha  # ascending order -> the last assignment per url is the latest row
    return latest


def append_bronze(
    table_uri: str,
    payloads: list[FetchedPayload],
    *,
    storage_options: dict[str, str] | None = None,
    now: datetime | None = None,
) -> int:
    """Appends one row per payload whose sha256 differs from the latest known row for the
    same URL. Returns the number of rows actually appended (0 means every payload was
    unchanged -- the expected idempotent result of fetching the same payload twice)."""
    if not payloads:
        return 0
    latest = _latest_sha256_by_url(table_uri, storage_options)
    fetched_at = (now or datetime.now(UTC)).isoformat()

    rows = []
    for payload in payloads:
        sha = sha256_hex(payload.payload)
        if latest.get(payload.url) == sha:
            continue
        rows.append(
            {
                "source_id": payload.source_id,
                "url": payload.url,
                "fetched_at": fetched_at,
                "etag": payload.etag,
                "last_modified": payload.last_modified,
                "sha256": sha,
                "payload": payload.payload,
                "lineage_slug": payload.lineage_slug,
            }
        )
    if not rows:
        return 0

    arrow_table = pa.table(
        {col: [row[col] for row in rows] for col in BRONZE_COLUMNS}, schema=BRONZE_SCHEMA
    )
    write_deltalake(table_uri, arrow_table, mode="append", storage_options=storage_options)
    return len(rows)
