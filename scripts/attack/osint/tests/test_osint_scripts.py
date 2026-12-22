"""scripts/attack/osint/tests/test_osint_scripts.py -- T22.0.5's own test coverage. Network-
and Docker-free: no gitleaks/trufflehog/registry/gh-api call (those were run manually for the
real triage in docs/security/OSINT_CHECKLIST.md, same convention as block 22-A's own
"tonight: run with bash, committed test for later --full" note). This file exercises
metadata_scan.py's pure logic against a disposable fixture git repo -- never this repo, never
any other real project (`rm -rf` is confined to a pytest tmp_path, never a plain path).

Not wired into scripts/gate.sh's `pytest` step (that step is scoped to backend/tests) -- run
directly: `python3 -m pytest scripts/attack/osint/tests/` (system python3, no shared venv
needed: metadata_scan.py only imports the stdlib at module scope).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import metadata_scan  # noqa: E402


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "fixture-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "test"], cwd=repo, check=True)
    return repo


def _commit_all(repo: Path) -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "fixture"], cwd=repo, check=True)


def test_scan_finds_nothing_when_no_tracked_media(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "README.md").write_text("no media here")
    _commit_all(repo)

    result = metadata_scan.scan(repo)

    assert result == {"files_scanned": 0, "findings": []}


def test_scan_reports_untracked_media_as_out_of_scope(tmp_path: Path) -> None:
    # An untracked file (never committed) must never show up: it cannot leak via the
    # repo's public history, which is the whole premise of this script's scope.
    repo = _init_repo(tmp_path)
    (repo / "README.md").write_text("no media here")
    _commit_all(repo)
    (repo / "untracked.png").write_bytes(b"not a real png")

    result = metadata_scan.scan(repo)

    assert result == {"files_scanned": 0, "findings": []}


def test_scan_handles_a_corrupt_tracked_image_without_crashing(tmp_path: Path) -> None:
    # A file with an image extension but garbage bytes must produce ONE findings entry
    # (graceful "none"/"error", never an uncaught exception that aborts the whole scan --
    # one bad committed asset must never hide every other finding).
    repo = _init_repo(tmp_path)
    (repo / "broken.png").write_bytes(b"not a real png")
    _commit_all(repo)

    result = metadata_scan.scan(repo)

    assert result["files_scanned"] == 1
    assert result["findings"][0]["file"] == "broken.png"
    assert "metadata" not in result["findings"][0] or result["findings"][0].get("extractor") in {
        "none",
        "pillow",
    }


def test_scan_reports_a_doc_extension_with_no_extractor(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "report.docx").write_bytes(b"not a real docx")
    _commit_all(repo)

    result = metadata_scan.scan(repo)

    assert result["files_scanned"] == 1
    assert result["findings"][0] == {
        "file": "report.docx",
        "extractor": "none",
        "note": "no extractor for .docx",
    }
