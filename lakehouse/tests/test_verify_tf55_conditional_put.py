"""S3 has no atomic rename for Delta commits, so the store's conditional-PUT support matters
for safe concurrent commits. The local-filesystem run of verify_tf55_conditional_put.py proves
the SCRIPT's own two-writer race detection logic (every commit lands, no version collision, no
silently lost row) -- it does not and cannot prove the real lakehouse S3 store's conditional-PUT
support, which needs the user's sealed identity (a stop point in this block). See
lakehouse/README.md "Known boundaries"."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_tf55_conditional_put.py"


def test_local_filesystem_run_passes(tmp_path: Path) -> None:
    uri = f"file://{tmp_path / 'tf55-probe'}"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--uri", uri, "--local"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "TF55: PASS" in proc.stdout
    assert "worker 1: ok" in proc.stdout and "worker 2: ok" in proc.stdout
    assert "versions after both writers: [0, 1, 2]" in proc.stdout
    assert "total rows (expected 3: the initial overwrite + 2 appends): 3" in proc.stdout
