"""`scripts/gate/bundle_secret_scan.sh` (T15.11.3, 15-H-containers): `step_gitleaks`
(scripts/gate.sh) only ever scans TRACKED/staged files -- a secret baked into the Next.js
BUILD OUTPUT (most importantly a real value behind a NEXT_PUBLIC_ env var, which Next inlines
into the client bundle under frontend/.next/static and ships to every browser) would
otherwise never fail the gate, because `.next` is git-ignored by construction. This file runs
the REAL script as a subprocess (same pattern as `test_dormant_check_sh.py`) against a
throwaway directory -- never the real ~2 GB `frontend/.next` -- so these tests stay fast.

The planted "secret" below is generated at RUNTIME (random bytes, never a literal string in
this file) so this tracked test file itself never contains anything secret-shaped (F107/F109).
"""

from __future__ import annotations

import base64
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "gate" / "bundle_secret_scan.sh"
GATE_SH = REPO_ROOT / "scripts" / "gate.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _fake_fernet_key() -> str:
    """A 44-char urlsafe-base64 value shaped exactly like a real DATA_MASTER_KEY (the
    ``secrag-data-master-key`` custom gitleaks rule's own shape) -- freshly random every run,
    never hardcoded, so it is never itself a secret-shaped literal in this tracked file."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _gitleaks_available() -> bool:
    home = Path(os.environ.get("PRE_COMMIT_HOME", Path.home() / ".cache" / "pre-commit"))
    return any(home.glob("*/golangenv-default/bin/gitleaks"))


requires_gitleaks = pytest.mark.skipif(
    not _gitleaks_available(),
    reason="gitleaks binary not installed under ~/.cache/pre-commit (run "
    "'pre-commit run gitleaks --all-files' once)",
)


def _run(*args: str, gate_mode: str | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if gate_mode is not None:
        env["GATE_MODE"] = gate_mode
    else:
        env.pop("GATE_MODE", None)
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_usage_without_a_directory_argument() -> None:
    result = _run()
    assert result.returncode == 2
    assert "usage" in result.stderr.lower()


def test_fails_when_the_directory_does_not_exist() -> None:
    result = _run("/does/not/exist/anywhere")
    assert result.returncode == 1


@requires_gitleaks
def test_passes_on_a_clean_directory(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text('console.log("hello world");\n', encoding="utf-8")
    result = _run(str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr


@requires_gitleaks
def test_fails_when_a_secret_is_planted(tmp_path: Path) -> None:
    """Done when (T15.11.3): a planted secret in a built bundle fails the gate. The old
    code -- no such script at all -- could never have run or failed this check."""
    key = _fake_fernet_key()
    (tmp_path / "chunk.js").write_text(
        f'self.__ENV__={{DATA_MASTER_KEY:"{key}"}};\n', encoding="utf-8"
    )
    result = _run(str(tmp_path))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "leaks found" in (result.stdout + result.stderr).lower()


@requires_gitleaks
def test_nextjs_own_preview_metadata_is_allow_listed_but_a_real_secret_elsewhere_is_not(
    tmp_path: Path,
) -> None:
    """The scan's own config (bundle_secret_scan.gitleaks.toml) allow-lists Next.js's own
    internal preview/prerender build metadata by filename, never by directory -- a real
    secret planted in any OTHER file of the same scanned tree must still fail."""
    key = _fake_fernet_key()
    (tmp_path / "preview-props.json").write_text(
        '{"previewModeId": "0123456789abcdef0123456789abcdef"}', encoding="utf-8"
    )
    (tmp_path / "chunk.js").write_text(
        f'self.__ENV__={{DATA_MASTER_KEY:"{key}"}};\n', encoding="utf-8"
    )
    result = _run(str(tmp_path))
    assert result.returncode == 1, result.stdout + result.stderr


def test_missing_gitleaks_binary_skips_under_fast_mode(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text('console.log("hi");\n', encoding="utf-8")
    empty_cache = tmp_path / "no-pre-commit-cache"
    empty_cache.mkdir()
    env = dict(os.environ)
    env["PRE_COMMIT_HOME"] = str(empty_cache)
    env["GATE_MODE"] = "fast"
    env.pop("GITLEAKS_BIN", None)
    result = subprocess.run(
        ["bash", str(SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 3
    assert "SKIP" in result.stdout


def test_missing_gitleaks_binary_fails_under_full_mode(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text('console.log("hi");\n', encoding="utf-8")
    empty_cache = tmp_path / "no-pre-commit-cache"
    empty_cache.mkdir()
    env = dict(os.environ)
    env["PRE_COMMIT_HOME"] = str(empty_cache)
    env["GATE_MODE"] = "full"
    env.pop("GITLEAKS_BIN", None)
    result = subprocess.run(
        ["bash", str(SCRIPT), str(tmp_path)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 1
    assert "FAIL" in result.stdout


def test_gate_sh_wires_the_scan_into_step_frontend_after_the_build() -> None:
    """Static wiring check (same style as test_backend_image.py): `step_frontend` must call
    this script, AFTER `npm run build`, against the real built directory -- otherwise the
    script could exist and pass all its own tests while the gate never actually runs it."""
    text = GATE_SH.read_text(encoding="utf-8")
    start = text.index("step_frontend() {")
    end = text.index("\n}", start)
    body = text[start:end]
    assert "bundle_secret_scan.sh" in body
    assert "frontend/.next" in body
    assert body.index("npm run build") < body.index("bundle_secret_scan.sh")
