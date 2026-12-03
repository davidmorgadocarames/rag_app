"""Single-alembic-head invariant (T13.20.8/Par-C-app, DEC-075).

Once `wt_merge.sh` starts assigning migration numbers + `down_revision` AT MERGE time (the
migration "token" DEC-075 describes), a broken chain -- two heads from a bad rebase, a
duplicate revision id, or a gap in the NN prefix after a rename -- is exactly the failure
mode that would corrupt a worktree's or the gate's dev database. This module is the cheap,
Docker-free check that catches it before any DB is touched: no ``db`` marker, so it runs in
`scripts/gate.sh` (`--fast` and `--full`, via the plain `pytest -m "not db"` step) and in CI's
``pytest -rs -m "not db"`` job.

Two kinds of test:
- Against the REAL `backend/migrations/versions/` tree (sanity: the repo's own chain must
  already satisfy the invariant).
- Against SYNTHETIC, intentionally-broken chains built in `tmp_path` (proves the checks
  actually detect a break -- before this module existed nothing in the test suite would have
  caught any of these).
"""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

BACKEND_DIR = Path(__file__).resolve().parents[1]
VERSIONS_DIR = BACKEND_DIR / "migrations" / "versions"

_NN_RE = re.compile(r"^(\d{4})_[^.]+\.py$")


def _script_directory(backend_dir: Path) -> ScriptDirectory:
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    return ScriptDirectory.from_config(cfg)


def _version_filenames(versions_dir: Path) -> list[str]:
    return sorted(p.name for p in versions_dir.glob("*.py") if p.name != "__init__.py")


def _nn_prefixes(filenames: list[str]) -> list[int]:
    numbers = []
    for name in filenames:
        m = _NN_RE.match(name)
        assert m, f"{name} does not start with a 4-digit NN prefix (NNNN_<name>.py)"
        numbers.append(int(m.group(1)))
    return numbers


_REVISION_TEMPLATE = textwrap.dedent(
    '''\
    """synthetic test migration."""

    from __future__ import annotations

    revision: str = "{revision}"
    down_revision: str | None = {down_revision!r}


    def upgrade() -> None:
        pass


    def downgrade() -> None:
        pass
    '''
)


def _write_chain(versions_dir: Path, chain: list[tuple[str, str | None]]) -> None:
    """Writes one file per (revision, down_revision) pair, named "<revision>.py"."""
    versions_dir.mkdir(parents=True, exist_ok=True)
    for revision, down_revision in chain:
        (versions_dir / f"{revision}.py").write_text(
            _REVISION_TEMPLATE.format(revision=revision, down_revision=down_revision)
        )


def _synthetic_backend(tmp_path: Path, chain: list[tuple[str, str | None]]) -> Path:
    backend_dir = tmp_path / "backend"
    migrations_dir = backend_dir / "migrations"
    _write_chain(migrations_dir / "versions", chain)
    (backend_dir / "alembic.ini").write_text(
        "[alembic]\nscript_location = migrations\nsqlalchemy.url =\n"
    )
    return backend_dir


# --- against the real repo chain --------------------------------------------------------


def test_the_real_chain_has_exactly_one_head() -> None:
    heads = _script_directory(BACKEND_DIR).get_heads()
    assert len(heads) == 1, f"alembic has {len(heads)} heads, expected 1: {heads}"


def test_the_real_chain_has_unique_revision_ids() -> None:
    ids = [rev.revision for rev in _script_directory(BACKEND_DIR).walk_revisions()]
    assert len(ids) == len(set(ids)), f"duplicate revision ids: {ids}"


def test_the_real_chain_nn_prefixes_are_contiguous_from_0001() -> None:
    filenames = _version_filenames(VERSIONS_DIR)
    numbers = sorted(_nn_prefixes(filenames))
    expected = list(range(1, len(numbers) + 1))
    assert numbers == expected, f"NN prefixes are not contiguous from 0001: {numbers}"


# --- synthetic, intentionally-broken chains ----------------------------------------------


def test_a_fork_produces_two_heads(tmp_path: Path) -> None:
    """0001 -> two children (0002a, 0002b) that never merge: a classic rebase/merge
    mistake. Must be detected as 2 heads, never silently picked as 1."""
    chain = [
        ("0001_initial", None),
        ("0002a_fork", "0001_initial"),
        ("0002b_fork", "0001_initial"),
    ]
    backend_dir = _synthetic_backend(tmp_path, chain)
    heads = _script_directory(backend_dir).get_heads()
    assert len(heads) == 2, "the synthetic fork must be detected as two heads"


def test_a_duplicate_revision_id_is_detected(tmp_path: Path) -> None:
    """Two files declaring the SAME revision id (e.g. a bad copy-paste) -- the invariant
    this block's revision-uniqueness check exists for. Alembic itself refuses to walk a
    chain with a duplicate id (a cycle), which is exactly the detection this test pins down
    -- the real repo's own uniqueness test (below) relies on this same failure mode never
    being silently swallowed."""
    chain = [
        ("0001_initial", None),
        ("0002_second", "0001_initial"),
    ]
    backend_dir = _synthetic_backend(tmp_path, chain)
    # Duplicate "0001_initial" under a different filename, same revision id.
    (backend_dir / "migrations" / "versions" / "0003_dup.py").write_text(
        _REVISION_TEMPLATE.format(revision="0001_initial", down_revision="0002_second")
    )
    sd = _script_directory(backend_dir)
    with pytest.raises(Exception, match="(?i)cycle|more than once"):
        list(sd.walk_revisions())


def test_a_gap_in_the_nn_prefix_is_detected(tmp_path: Path) -> None:
    """A rename that skips a number (e.g. 0001, 0002, 0004 -- 0003 missing): the kind of
    mistake a merge renumbering a migration by hand could introduce."""
    chain = [
        ("0001_initial", None),
        ("0002_second", "0001_initial"),
        ("0004_fourth", "0002_second"),
    ]
    backend_dir = _synthetic_backend(tmp_path, chain)
    filenames = _version_filenames(backend_dir / "migrations" / "versions")
    numbers = sorted(_nn_prefixes(filenames))
    expected = list(range(1, len(numbers) + 1))
    assert numbers != expected, "the synthetic gap (missing 0003) must be detected"


def test_a_clean_synthetic_chain_passes_every_check(tmp_path: Path) -> None:
    """Control case: a well-formed synthetic chain must pass all three checks, so the
    synthetic-chain tests above are proven to fail for the RIGHT reason, not by accident."""
    chain = [
        ("0001_initial", None),
        ("0002_second", "0001_initial"),
        ("0003_third", "0002_second"),
    ]
    backend_dir = _synthetic_backend(tmp_path, chain)
    sd = _script_directory(backend_dir)
    heads = sd.get_heads()
    assert len(heads) == 1
    ids = [rev.revision for rev in sd.walk_revisions()]
    assert len(ids) == len(set(ids))
    filenames = _version_filenames(backend_dir / "migrations" / "versions")
    numbers = sorted(_nn_prefixes(filenames))
    assert numbers == list(range(1, len(numbers) + 1))


@pytest.mark.parametrize("bad_name", ["abc_no_number.py", "1_too_short.py"])
def test_a_filename_without_a_4_digit_nn_prefix_is_rejected(tmp_path: Path, bad_name: str) -> None:
    backend_dir = _synthetic_backend(tmp_path, [("0001_initial", None)])
    (backend_dir / "migrations" / "versions" / bad_name).write_text("# not a real migration\n")
    filenames = _version_filenames(backend_dir / "migrations" / "versions")
    with pytest.raises(AssertionError, match="does not start with a 4-digit NN prefix"):
        _nn_prefixes(filenames)
