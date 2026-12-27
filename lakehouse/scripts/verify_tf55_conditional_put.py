#!/usr/bin/env python3
"""TF55 evidence: does the pinned SeaweedFS build (chrislusf/seaweedfs@sha256:7ca46aea...,
same digest as the backup store) support the conditional PUT (`If-None-Match`) delta-rs needs
to commit safely with more than one writer? S3 has no atomic rename, so Delta's commit protocol
relies on the object store refusing to overwrite an existing `_delta_log/<version>.json` --
without that, two concurrent writers could silently corrupt the log (last write wins instead of
one of them failing with a conflict).

Two near-simultaneous `write_deltalake(..., mode="append")` calls, from two SEPARATE Python
processes (subprocess, not threads -- closer to two real concurrent Dagster runs, and avoids a
known deltalake/tokio-runtime teardown abort when multiple writers share one process's async
runtime), against the SAME table. Expected (conditional PUT works): BOTH commits land as two
DISTINCT, sequential versions (0000000000000000000{N}.json, {N+1}.json) -- delta-rs retries the
loser against the new version instead of losing data. A build WITHOUT conditional PUT would
either (a) have one process's commit silently overwrite the other's (data loss, never detected
by delta-rs) or (b) both commits racing to write the SAME version file with no refusal.

Usage (against the REAL lakehouse S3 store -- needs the user's sealed identity, a stop point
in the block that scaffolded this store; never run by an agent against real cluster
credentials):

    LAKEHOUSE_ACCESS_KEY_ID=... LAKEHOUSE_SECRET_ACCESS_KEY=... \\
    python verify_tf55_conditional_put.py --uri s3://lakehouse/tf55-probe \\
      --endpoint http://127.0.0.1:18339

Usage (mechanics-only smoke test, no S3/credentials -- what THIS block already ran, proves the
SCRIPT's own two-writer race detection logic works, not the store's conditional-PUT support):

    python verify_tf55_conditional_put.py --uri file:///tmp/tf55-local-probe --local
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pyarrow as pa
from deltalake import DeltaTable, write_deltalake

_WORKER_SNIPPET = """
import json, sys
import pyarrow as pa
from deltalake import write_deltalake
uri, worker_id, storage_options_json = sys.argv[1], int(sys.argv[2]), sys.argv[3]
storage_options = json.loads(storage_options_json) if storage_options_json != "null" else None
try:
    write_deltalake(uri, pa.table({"worker": [worker_id], "row": [0]}), mode="append",
                     storage_options=storage_options)
    print("ok")
except Exception as exc:
    print(f"error: {exc!r}")
    sys.exit(1)
"""


def _writer(uri: str, storage_options: dict[str, str] | None, worker_id: int) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", _WORKER_SNIPPET, uri, str(worker_id), json.dumps(storage_options)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def run(uri: str, storage_options: dict[str, str] | None) -> int:
    write_deltalake(
        uri,
        pa.table({"worker": [-1], "row": [0]}),
        mode="overwrite",
        storage_options=storage_options,
    )

    procs = {i: _writer(uri, storage_options, i) for i in (1, 2)}
    outputs = {i: p.communicate()[0] for i, p in procs.items()}
    results = {i: "ok" if p.returncode == 0 else outputs[i].strip() for i, p in procs.items()}

    print(f"worker 1: {results.get(1)}")
    print(f"worker 2: {results.get(2)}")

    dt = DeltaTable(uri, storage_options=storage_options)
    history = dt.history()
    versions = sorted(h["version"] for h in history)
    total_rows = dt.to_pyarrow_table().num_rows
    print(f"versions after both writers: {versions}")
    print(f"total rows (expected 3: the initial overwrite + 2 appends): {total_rows}")

    both_succeeded = results.get(1) == "ok" and results.get(2) == "ok"
    no_version_collision = len(versions) == len(set(versions))
    no_silent_data_loss = total_rows == 3

    if both_succeeded and no_version_collision and no_silent_data_loss:
        print("TF55: PASS -- the store supports safe concurrent commits (conditional PUT holds)")
        return 0
    if not both_succeeded:
        print(
            "TF55: one writer failed instead of retrying -- store refuses overwrite but "
            "delta-rs' retry did not recover. Record this and use single-writer "
            "(Dagster run queue max 1) until investigated."
        )
    if not no_silent_data_loss:
        print(
            "TF55: FAIL -- a write was silently lost. The store does NOT enforce "
            "conditional PUT; use single-writer (Dagster run queue max 1)."
        )
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--uri", required=True)
    parser.add_argument("--endpoint", default=None, help="S3 endpoint, e.g. http://127.0.0.1:18339")
    parser.add_argument("--local", action="store_true", help="file:// URI, no S3 storage_options")
    args = parser.parse_args()

    storage_options: dict[str, str] | None = None
    if not args.local:
        access_key = os.environ.get("LAKEHOUSE_ACCESS_KEY_ID")
        secret_key = os.environ.get("LAKEHOUSE_SECRET_ACCESS_KEY")
        if not access_key or not secret_key:
            raise SystemExit("LAKEHOUSE_ACCESS_KEY_ID / LAKEHOUSE_SECRET_ACCESS_KEY not set")
        storage_options = {
            "AWS_ENDPOINT_URL": args.endpoint or "",
            "AWS_ACCESS_KEY_ID": access_key,
            "AWS_SECRET_ACCESS_KEY": secret_key,
            "AWS_REGION": "us-east-1",
            "AWS_ALLOW_HTTP": "true",
        }
    else:
        local_path = Path(args.uri.removeprefix("file://"))
        if local_path.exists():
            shutil.rmtree(local_path)

    return run(args.uri, storage_options)


if __name__ == "__main__":
    _rc = main()
    # os._exit, not sys.exit/SystemExit: deltalake 0.21's Rust/tokio runtime can abort
    # (SIGABRT) during normal Python interpreter teardown after this script's own verdict has
    # already been printed and is correct -- skips that teardown entirely instead of letting a
    # cosmetic crash turn a real PASS into a non-zero exit code for a caller checking $?.
    sys.stdout.flush()
    os._exit(_rc)
