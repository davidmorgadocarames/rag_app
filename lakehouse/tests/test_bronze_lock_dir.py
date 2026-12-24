"""The per-user private lock directory a remote `table_uri`'s lock file lives in must never
be trusted just because something is already there at that path -- a symlink, a directory
writable by group/other, or (untestable without root, but still enforced in code) a
different owner must all be refused rather than silently reused. EVERY component below the
(untouched) cache root is checked this way, not just the leaf `lakehouse-locks` directory --
including its `secrag` parent. A relative or empty `XDG_CACHE_HOME` must be ignored (XDG
spec), falling back to `~/.cache`, never resolved against the current working directory."""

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
    # The parent component is validated/created too, at the same safe mode.
    assert stat.S_IMODE((tmp_path / "secrag").stat().st_mode) == PRIVATE_LOCK_DIR_MODE


def test_lock_dir_refuses_a_pre_existing_symlink(tmp_path: Path) -> None:
    secrag_dir = tmp_path / "secrag"
    secrag_dir.mkdir(mode=0o700)
    secrag_dir.chmod(0o700)
    real_other_dir = tmp_path / "attacker-controlled"
    real_other_dir.mkdir()
    (secrag_dir / "lakehouse-locks").symlink_to(real_other_dir, target_is_directory=True)

    with pytest.raises(UnsafeLockDir, match="symlink"):
        _private_lock_dir()


def test_lock_dir_refuses_a_group_or_other_writable_directory(tmp_path: Path) -> None:
    secrag_dir = tmp_path / "secrag"
    secrag_dir.mkdir(mode=0o700)
    secrag_dir.chmod(0o700)
    lock_dir = secrag_dir / "lakehouse-locks"
    lock_dir.mkdir()
    lock_dir.chmod(0o777)  # world-writable -- mkdir's mode arg is masked by umask anyway

    with pytest.raises(UnsafeLockDir, match="writable"):
        _private_lock_dir()


def test_same_table_uri_yields_the_same_lock_path() -> None:
    first = _lock_path_for("s3://lakehouse/bronze_cwe")
    second = _lock_path_for("s3://lakehouse/bronze_cwe")

    assert first == second


def test_different_table_uris_yield_different_lock_paths() -> None:
    a = _lock_path_for("s3://lakehouse/bronze_cwe")
    b = _lock_path_for("s3://lakehouse/bronze_capec")

    assert a != b


# --- every component below the cache root is checked, not just the leaf ----------------


def test_parent_secrag_dir_symlink_is_refused(tmp_path: Path) -> None:
    real_other_dir = tmp_path / "attacker-controlled"
    real_other_dir.mkdir()
    (tmp_path / "secrag").symlink_to(real_other_dir, target_is_directory=True)

    with pytest.raises(UnsafeLockDir, match="symlink"):
        _private_lock_dir()


def test_parent_secrag_dir_group_writable_is_refused(tmp_path: Path) -> None:
    secrag_dir = tmp_path / "secrag"
    secrag_dir.mkdir()
    secrag_dir.chmod(0o770)  # group-writable, even though owner-only would be safe

    with pytest.raises(UnsafeLockDir, match="writable"):
        _private_lock_dir()


# --- XDG Base Directory spec: unset/empty/relative XDG_CACHE_HOME all fall back --------


def test_empty_xdg_cache_home_falls_back_to_home_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", "")

    lock_dir = _private_lock_dir()

    assert lock_dir == tmp_path / ".cache" / "secrag" / "lakehouse-locks"


def test_relative_xdg_cache_home_is_ignored_in_favour_of_home_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache/path")  # invalid per the XDG spec

    lock_dir = _private_lock_dir()

    assert lock_dir == tmp_path / ".cache" / "secrag" / "lakehouse-locks"
