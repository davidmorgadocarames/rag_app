"""Bronze Delta tables. Append-only, history/audit only: nothing here is ever read by the
app at request time, and nothing here decides which corpus version is active -- that stays
`corpus_versions.active` (`backend/src/rag_app/indexing.py`).

Idempotency: a payload whose sha256 is unchanged from the LATEST known row for the same URL
is skipped -- no new row/version on an unchanged upstream. A changed payload (different
sha256) always appends a new row, so the table is a full history, never a dedup-on-write
overwrite.

**Concurrency.** The read-latest-then-decide-then-write sequence is a check-then-act that is
not itself atomic, and appending a new Delta version is commutative (two concurrent appends
of the SAME unchanged payload would each independently see "no row yet" and each append one,
breaking the "exactly one row" guarantee) -- Delta's own optimistic-concurrency commit
protocol does not prevent that, since it only serialises conflicting WRITES, not this kind of
business-level duplicate decision made before either write happens. `append_bronze` instead
serialises the whole check-then-write critical section per `table_uri` with a real OS file
lock (`filelock.FileLock`, already a transitive dependency) rather than relying on a Delta
commit-conflict retry: a lock is simple to reason about and test (one process-local decision
point), whereas relying on delta-rs' own conflict/retry behaviour would depend on exactly how
the pinned store's commit semantics behave under contention -- still unproven for the real S3
store (see the TF55 evidence gap already recorded). The lock lives on the local filesystem
even for a remote (`s3://`) `table_uri`, so it only serialises writers on the SAME host; real
multi-host safety still depends on the store's own conditional-PUT support or a
single-concurrent-run Dagster queue, exactly as already documented.

For a remote `table_uri` the lock file cannot sit next to the table itself, so it lives in a
PER-USER PRIVATE directory (`_private_lock_dir`), never the shared system temp dir: a
predictable name in a world-writable shared directory would let another local user on the
same host pre-create it (a denial-of-service against this fetcher, or a symlink swapped in
before the real directory exists). The directory is created with mode `0700` on first use
and re-validated on every later use -- a symlink, a different owner or any mode other than
`0700` is refused outright rather than trusted.
"""

from __future__ import annotations

import hashlib
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
from deltalake import DeltaTable, write_deltalake
from deltalake.exceptions import TableNotFoundError
from filelock import FileLock

from .fetchers import FetchedPayload

LOCK_TIMEOUT_SECONDS = 30
PRIVATE_LOCK_DIR_MODE = 0o700


class UnsafeLockDir(RuntimeError):
    """The per-user private lock directory exists but is not safe to trust (a symlink, owned
    by a different user, or not exactly `0700`) -- refused rather than silently reused."""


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


def _private_lock_dir() -> Path:
    """Per-user private directory (`$XDG_CACHE_HOME/secrag/lakehouse-locks`, falling back to
    `~/.cache/secrag/lakehouse-locks`) for REMOTE `table_uri` lock files. Created with mode
    `0700` the first time; an already-existing directory is re-validated every time and
    refused (`UnsafeLockDir`) if it is a symlink, owned by a different user, or not exactly
    `0700` -- never silently trusted just because something is already there."""
    base = Path(os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache"))
    lock_dir = base / "secrag" / "lakehouse-locks"

    if lock_dir.is_symlink():
        raise UnsafeLockDir(f"{lock_dir}: refusing a symlink")
    if lock_dir.exists():
        st = lock_dir.lstat()
        if not stat.S_ISDIR(st.st_mode):
            raise UnsafeLockDir(f"{lock_dir}: exists but is not a directory")
        if st.st_uid != os.getuid():
            raise UnsafeLockDir(f"{lock_dir}: owned by a different user (uid {st.st_uid})")
        if stat.S_IMODE(st.st_mode) != PRIVATE_LOCK_DIR_MODE:
            raise UnsafeLockDir(
                f"{lock_dir}: exists with mode {oct(stat.S_IMODE(st.st_mode))}, "
                f"expected {oct(PRIVATE_LOCK_DIR_MODE)}"
            )
    else:
        lock_dir.parent.mkdir(parents=True, exist_ok=True)
        lock_dir.mkdir(mode=PRIVATE_LOCK_DIR_MODE)
        # mkdir()'s mode argument is masked by the process umask -- force it explicitly so
        # the directory is really 0700 regardless of the caller's umask.
        os.chmod(lock_dir, PRIVATE_LOCK_DIR_MODE)
    return lock_dir


def _lock_path_for(table_uri: str) -> Path:
    """A local lock file guarding `append_bronze`'s check-then-write critical section for a
    given `table_uri`. For a local filesystem URI the lock sits next to the table; for a
    remote (`s3://`/`http(s)://`) URI there is nowhere local to put it next to, so it lives
    in the per-user private lock directory instead (`_private_lock_dir`), named by the full
    sha256 of the URI (still only a same-host guarantee -- see this module's own
    docstring)."""
    if "://" in table_uri and not table_uri.startswith("file://"):
        digest = hashlib.sha256(table_uri.encode("utf-8")).hexdigest()
        return _private_lock_dir() / f"{digest}.lock"
    path = Path(table_uri.removeprefix("file://"))
    return path.parent / f".{path.name}.lock"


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
    unchanged -- the expected idempotent result of fetching the same payload twice).

    The whole read-latest / decide / write sequence runs under a per-`table_uri` file lock
    (see this module's own docstring) so concurrent callers never both decide to append the
    same unchanged payload."""
    if not payloads:
        return 0

    with FileLock(str(_lock_path_for(table_uri)), timeout=LOCK_TIMEOUT_SECONDS):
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
