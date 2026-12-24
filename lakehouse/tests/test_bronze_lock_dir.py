"""The per-user private lock directory a remote `table_uri`'s lock file lives in must never
be trusted just because something is already there at that path: a symlink, a directory with
the wrong mode, or (untestable without root, but still enforced in code) a different owner
must all be refused rather than silently reused."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest
from lakehouse.bronze import PRIVATE_LOCK_DIR_MODE, UnsafeLockDir, _lock_path_for, _private_lock_dir


@pytest.fixture(autouse=True)
def _isolated_cache_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))


def test_lock_dir_is_created_with_mode_0700(tmp_path: Path) -> None:
    lock_dir = _private_lock_dir()

    assert lock_dir == tmp_path / "secrag" / "lakehouse-locks"
    assert lock_dir.is_dir()
    assert stat.S_IMODE(lock_dir.stat().st_mode) == PRIVATE_LOCK_DIR_MODE


def test_lock_dir_refuses_a_pre_existing_symlink(tmp_path: Path) -> None:
    secrag_dir = tmp_path / "secrag"
    secrag_dir.mkdir()
    real_other_dir = tmp_path / "attacker-controlled"
    real_other_dir.mkdir()
    (secrag_dir / "lakehouse-locks").symlink_to(real_other_dir, target_is_directory=True)

    with pytest.raises(UnsafeLockDir, match="symlink"):
        _private_lock_dir()


def test_lock_dir_refuses_a_wrong_mode_directory(tmp_path: Path) -> None:
    secrag_dir = tmp_path / "secrag"
    secrag_dir.mkdir()
    lock_dir = secrag_dir / "lakehouse-locks"
    lock_dir.mkdir(mode=0o755)
    lock_dir.chmod(0o755)  # mkdir's mode is masked by umask -- force it for the test too

    with pytest.raises(UnsafeLockDir, match="mode"):
        _private_lock_dir()


def test_same_table_uri_yields_the_same_lock_path() -> None:
    first = _lock_path_for("s3://lakehouse/bronze_cwe")
    second = _lock_path_for("s3://lakehouse/bronze_cwe")

    assert first == second


def test_different_table_uris_yield_different_lock_paths() -> None:
    a = _lock_path_for("s3://lakehouse/bronze_cwe")
    b = _lock_path_for("s3://lakehouse/bronze_capec")

    assert a != b
