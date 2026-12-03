"""T15.10.5: every real migration under ``backend/migrations/versions`` must pass
``scripts/ci/migration_guard.py`` with **no grandfather list** -- every destructive
statement already in this repo (0001..0013, checked by hand when the guard was written)
lives in a ``downgrade()``, which the guard deliberately does not scan (see
``scripts/ci/migration_guard.py``'s module docstring). This is the regression that would
fail the moment a future migration added a destructive ``upgrade()`` without a
``# contract: DEC-xxx`` tag -- a fresh-from-master run of this exact test on old code (no
migration_guard.py at all) would ``ImportError``/collection-fail, and on a planted
destructive migration without the tag it fails with a clear per-file report.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_PY = REPO_ROOT / "scripts" / "ci" / "migration_guard.py"
VERSIONS_DIR = REPO_ROOT / "backend" / "migrations" / "versions"


def _load_module():
    spec = importlib.util.spec_from_file_location("migration_guard_existing", TOOL_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["migration_guard_existing"] = module
    spec.loader.exec_module(module)
    return module


def test_every_real_migration_passes_with_no_grandfather_list() -> None:
    guard = _load_module()
    results = guard.check_directory(VERSIONS_DIR)
    assert results, "no migration files found under backend/migrations/versions"
    failed = [r for r in results if not r.ok]
    assert not failed, "destructive upgrade() without `# contract: DEC-xxx`: " + ", ".join(
        f"{r.path.name} ({'; '.join(str(f) for f in r.findings)})" for r in failed
    )


def test_at_least_the_known_migrations_are_present() -> None:
    """A sanity floor so a misconfigured ``--versions-dir`` (e.g. an empty directory) can
    never make the test above pass vacuously."""
    names = {p.name for p in VERSIONS_DIR.glob("*.py")}
    for expected in (
        "0001_initial.py",
        "0005_persistence_erasure.py",
        "0013_signup_invites.py",
    ):
        assert expected in names


def test_cli_passes_on_the_real_versions_directory() -> None:
    guard = _load_module()
    rc = guard.main(["--versions-dir", str(VERSIONS_DIR)])
    assert rc == 0
