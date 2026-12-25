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
import re
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "gate" / "bundle_secret_scan.sh"
GATE_SH = REPO_ROOT / "scripts" / "gate.sh"
PRE_COMMIT_CONFIG = REPO_ROOT / ".pre-commit-config.yaml"
GITLEAKS_REPO = "https://github.com/gitleaks/gitleaks"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _fake_fernet_key() -> str:
    """A 44-char urlsafe-base64 value shaped exactly like a real DATA_MASTER_KEY -- freshly
    random every run, never hardcoded, so it is never itself a secret-shaped literal in this
    tracked file."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _minified_chunk(value: str) -> str:
    """What `next build` actually emits for `process.env.NEXT_PUBLIC_X` in a client chunk:
    the bare value inlined as a string literal, the variable name gone (DA-15-H-containers-2).
    """
    return (
        '"use strict";(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],'
        f'{{4242:function(e,t,n){{n.d(t,{{K:function(){{return r}}}});let r="{value}"}}}}]);\n'
    )


def _pinned_rev() -> str:
    match = re.search(
        rf"repo: {re.escape(GITLEAKS_REPO)}\s*\n\s*rev: (\S+)",
        PRE_COMMIT_CONFIG.read_text(encoding="utf-8"),
    )
    assert match, "no gitleaks rev pinned in .pre-commit-config.yaml"
    return match.group(1)


def _gitleaks_available() -> bool:
    """Mirrors the script's own lookup: pre-commit's repo database, at the pinned rev."""
    home = Path(os.environ.get("PRE_COMMIT_HOME", Path.home() / ".cache" / "pre-commit"))
    db = home / "db.db"
    if not db.is_file():
        return False
    row = (
        sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        .execute(
            "SELECT path FROM repos WHERE repo = ? AND ref = ?", (GITLEAKS_REPO, _pinned_rev())
        )
        .fetchone()
    )
    return bool(row) and (Path(row[0]) / "golangenv-default" / "bin" / "gitleaks").is_file()


requires_gitleaks = pytest.mark.skipif(
    not _gitleaks_available(),
    reason="pinned gitleaks not installed under ~/.cache/pre-commit (run "
    "'pre-commit run gitleaks --all-files' once)",
)


def _env(gate_mode: str | None = None, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("NEXT_PUBLIC_")}
    env.pop("GATE_MODE", None)
    if gate_mode is not None:
        env["GATE_MODE"] = gate_mode
    env.update(extra)
    return env


def _run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env if env is not None else _env(),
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
def test_fails_on_a_bare_inlined_key_in_a_minified_chunk(tmp_path: Path) -> None:
    """Done when (T15.11.3) + DA-15-H-containers-2: a NEXT_PUBLIC_ value inlined by the build
    is a bare literal with no variable name next to it -- the repo's name-anchored
    DATA_MASTER_KEY rule cannot see it, so the bundle-only bare-Fernet rule must."""
    static = tmp_path / "static" / "chunks"
    static.mkdir(parents=True)
    (static / "931-0a1b2c3d4e5f.js").write_text(
        _minified_chunk(_fake_fernet_key()), encoding="utf-8"
    )
    result = _run(str(tmp_path))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "leaks found" in (result.stdout + result.stderr).lower()


@requires_gitleaks
def test_a_low_entropy_44_char_literal_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text(_minified_chunk("A" * 43 + "="), encoding="utf-8")
    result = _run(str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr


@requires_gitleaks
def test_nextjs_own_preview_metadata_is_allow_listed_but_a_real_secret_elsewhere_is_not(
    tmp_path: Path,
) -> None:
    """The scan's own config (bundle_secret_scan.gitleaks.toml) allow-lists Next.js's own
    internal preview/prerender build metadata by filename, never by directory -- a real
    secret planted in any OTHER file of the same scanned tree must still fail."""
    (tmp_path / "preview-props.json").write_text(
        '{"previewModeId": "0123456789abcdef0123456789abcdef"}', encoding="utf-8"
    )
    (tmp_path / "chunk.js").write_text(_minified_chunk(_fake_fernet_key()), encoding="utf-8")
    result = _run(str(tmp_path))
    assert result.returncode == 1, result.stdout + result.stderr


@requires_gitleaks
def test_env_mode_refuses_a_secret_shaped_next_public_process_variable(tmp_path: Path) -> None:
    """DA-15-H-containers-2, build-time half: refused BEFORE `next build` inlines it."""
    result = _run("--env", str(tmp_path), env=_env(NEXT_PUBLIC_SOMETHING=_fake_fernet_key()))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "1 variable(s)" in result.stdout


@requires_gitleaks
def test_env_mode_refuses_a_secret_shaped_value_in_a_next_env_file(tmp_path: Path) -> None:
    key = _fake_fernet_key()
    (tmp_path / ".env.production").write_text(
        f"OTHER=1\nNEXT_PUBLIC_SOMETHING={key}\n", encoding="utf-8"
    )
    result = _run("--env", str(tmp_path))
    assert result.returncode == 1, result.stdout + result.stderr
    assert key not in result.stdout + result.stderr, "the value must never be printed"


@requires_gitleaks
def test_env_mode_passes_harmless_values_and_ignores_example_files(tmp_path: Path) -> None:
    (tmp_path / ".env.local").write_text('NEXT_PUBLIC_SITE_NAME="SecRAG"\n', encoding="utf-8")
    (tmp_path / ".env.example").write_text(
        f"NEXT_PUBLIC_X={_fake_fernet_key()}\n", encoding="utf-8"
    )
    result = _run("--env", str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1 variable(s)" in result.stdout


def test_env_mode_with_no_next_public_variables_is_a_no_op(tmp_path: Path) -> None:
    """Today's real state: the app uses no NEXT_PUBLIC_ variable at all (T12.1.7)."""
    if not _gitleaks_available():
        pytest.skip("pinned gitleaks not installed")
    result = _run("--env", str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "0 variable(s)" in result.stdout


def _fake_pre_commit_home(tmp_path: Path, rev: str) -> tuple[Path, Path]:
    """A pre-commit cache whose database knows gitleaks only at `rev`, with a stand-in binary
    that records it ran and reports "no leaks"."""
    home = tmp_path / "pre-commit-home"
    repo = home / "repoabc"
    bin_dir = repo / "golangenv-default" / "bin"
    bin_dir.mkdir(parents=True)
    marker = tmp_path / "ran"
    fake = bin_dir / "gitleaks"
    fake.write_text(f"#!/usr/bin/env bash\ntouch {marker}\nexit 0\n", encoding="utf-8")
    fake.chmod(0o755)
    con = sqlite3.connect(home / "db.db")
    con.execute("CREATE TABLE repos (repo TEXT NOT NULL, ref TEXT NOT NULL, path TEXT NOT NULL)")
    con.execute("INSERT INTO repos VALUES (?, ?, ?)", (GITLEAKS_REPO, rev, str(repo)))
    con.commit()
    con.close()
    return home, marker


def test_a_stale_cached_gitleaks_rev_is_never_used(tmp_path: Path) -> None:
    """DA-15-H-containers-6: an older rev left in the cache (until `pre-commit gc`) must not
    stand in for the pinned one -- the old `find | head -n1` picked whichever came first."""
    home, marker = _fake_pre_commit_home(tmp_path, "v0.0.1")
    (tmp_path / "chunk.js").write_text("x\n", encoding="utf-8")
    result = _run(str(tmp_path), env=_env("full", PRE_COMMIT_HOME=str(home)))
    assert result.returncode == 1
    assert _pinned_rev() in result.stdout
    assert not marker.exists(), "the stale binary must never run"


def test_the_pinned_gitleaks_rev_is_the_one_used(tmp_path: Path) -> None:
    home, marker = _fake_pre_commit_home(tmp_path, _pinned_rev())
    (tmp_path / "chunk.js").write_text("x\n", encoding="utf-8")
    result = _run(str(tmp_path), env=_env("full", PRE_COMMIT_HOME=str(home)))
    assert result.returncode == 0, result.stdout + result.stderr
    assert marker.exists()


def test_missing_gitleaks_binary_skips_under_fast_mode(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text('console.log("hi");\n', encoding="utf-8")
    empty_cache = tmp_path / "no-pre-commit-cache"
    empty_cache.mkdir()
    result = _run(str(tmp_path), env=_env("fast", PRE_COMMIT_HOME=str(empty_cache)))
    assert result.returncode == 3
    assert "SKIP" in result.stdout


def test_missing_gitleaks_binary_fails_under_full_mode(tmp_path: Path) -> None:
    (tmp_path / "chunk.js").write_text('console.log("hi");\n', encoding="utf-8")
    empty_cache = tmp_path / "no-pre-commit-cache"
    empty_cache.mkdir()
    result = _run(str(tmp_path), env=_env("full", PRE_COMMIT_HOME=str(empty_cache)))
    assert result.returncode == 1
    assert "FAIL" in result.stdout


def test_gate_sh_wires_both_scans_into_step_frontend_around_the_build() -> None:
    """Static wiring check (same style as test_backend_image.py): `step_frontend` must run the
    NEXT_PUBLIC_* env scan BEFORE `npm run build` and the bundle scan AFTER it, against the
    real built directory -- otherwise the script could exist and pass all its own tests while
    the gate never actually runs it."""
    text = GATE_SH.read_text(encoding="utf-8")
    start = text.index("step_frontend() {")
    end = text.index("\n}", start)
    body = text[start:end]
    env_scan = body.index('bundle_secret_scan.sh" --env frontend')
    build = body.index("npm run build")
    bundle_scan = body.index('bundle_secret_scan.sh" frontend/.next')
    assert env_scan < build < bundle_scan
