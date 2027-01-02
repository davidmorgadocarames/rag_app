"""T15.10.5 (DEC-075/076): "previous image against the new DB" -- the expand-only proof.

The app code as it existed BEFORE the two newest migrations landed must still start/query
against the schema AFTER them: ``rag_app.db.models.User`` at a git revision that predates
the two newest migration FILES (see ``find_base_sha``'s own docstring: this window SLIDES
forward every time a block adds a new migration) is loaded as an isolated module (same
``importlib.util`` pattern as ``test_key_recovery.py``, via ``git show`` -- never a
checkout/worktree/branch switch, which the senior-engineer role may not do) and used to
INSERT/SELECT a user against a database migrated all the way to the current HEAD. If either
newest migration had done anything non-expand (dropped/narrowed a column the old model
relies on, for instance), the old model's INSERT/SELECT would fail outright -- this is a
real regression check, not a vacuous one
(``test_previous_image_user_model_lacks_the_newest_columns`` proves the "previous image"
genuinely predates both).

Runs entirely in the gate's own isolated harness database (``db_engine``/``db_url``,
``backend/tests/conftest.py`` + ``db_harness.py`` -- a fresh database created, ``roles.sql``
applied and migrated to ``head`` for this session, dropped at teardown). Never the developer's
shared dev volume.

``find_base_sha`` is generic, not hard-coded to any migration numbers: it always resolves to
the commit BEFORE the second-newest migration FILE under ``backend/migrations/versions`` was
added, so a future migration block's own ``migrations-roundtrip``-style gate step keeps
exercising a real, two-migrations-wide expand-only gap without this file needing an edit --
``test_previous_image_queries_the_head_migrated_schema`` uses exactly that.
``test_previous_image_user_model_lacks_the_newest_columns`` is the ONE exception: an
"ormless" migration (raw SQL only, no `db.models` class -- 0017 `answer_cache_generation`,
0019 `corpus_versions`, see either migration's own docstring) shifts the plain FILE-position
window WITHOUT changing what the old model class set looks like, so that one test uses
``find_base_sha_for_model_changes`` instead, which skips ormless migrations (block 17-A,
DA-17-A-1 -- this file's own claim above about "without this file needing an edit" was
disproved for that specific test, hence this fix; DA-17-A-2's merge-time note added 0018
`switches` -- another model-touching migration, `Switch` -- to the window this function
walks, which is exactly why the skip-ormless logic generalizes instead of hardcoding
0015/0016; block dsar-export's 0020 `data_exports` (`DataExport`) is the same kind of slide
again (dropping 0016 `MfaLockout` out of the window), and block 15-reqpanel-be's own 0021
`request_log` (`RequestLog`, renumbered from 0020 onto `next`'s actual head at update-merge
time, DEC-075) slides it once more, dropping 0018 `Switch` out in turn)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import uuid
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSIONS_DIR = REPO_ROOT / "backend" / "migrations" / "versions"
MODELS_PATH = "backend/src/rag_app/db/models.py"


def _git_in(repo_root: Path, args: list[str]) -> str:
    result = subprocess.run(
        ["git", *args], cwd=repo_root, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def _git(args: list[str]) -> str:
    return _git_in(REPO_ROOT, args)


def _rename_source(repo_root: Path, parent: str, commit: str, path: str) -> str | None:
    """If ``path`` is a rename TARGET in ``commit`` relative to this one specific ``parent``
    (default ~50% similarity, same threshold ``--follow`` itself uses), return the OLD path
    name; otherwise ``None``. Works the same whether ``commit`` has one parent (a standalone
    "write new + remove old" renumber commit) or two (the renumber resolved as one side of a
    merge, e.g. ``wt_merge.sh``/``wt_train.sh`` landing a block whose migration was renumbered
    onto the current head during conflict resolution) -- callers probe every parent in turn."""
    out = _git_in(
        repo_root, ["diff-tree", "-M", "--no-commit-id", "--name-status", "-r", parent, commit]
    )
    for line in out.splitlines():
        parts = line.split("\t")
        if parts[0].startswith("R") and len(parts) == 3 and parts[2] == path:
            return parts[1]
    return None


def _add_commit_for(path: Path, repo_root: Path = REPO_ROOT, start: str = "HEAD") -> str:
    """The real "add" commit for ``path``.

    Deliberately NOT ``git log --follow``: its default (non-``--first-parent``) traversal can
    silently lose a rename that was resolved as one side of a TWO-parent merge commit (the
    normal shape once a block's migration gets renumbered while landing) -- probed directly
    against this repo's own history, plain ``--follow --diff-filter=A`` returned an EMPTY
    result for a real such case, while ``--follow --first-parent`` found it; relying on
    "whichever parent happens to be first" is not a real fix; see
    ``test_add_commit_for_finds_a_migration_renamed_inside_a_two_parent_merge`` for the
    reproduction this was built against.

    Also deliberately NOT a second ``git log -- <old name>`` query issued from the original
    starting point: once a path no longer exists ANYWHERE at that starting point, it is
    "TREESAME" (both absent) to whichever parent never had it either, so plain log silently
    follows that unrelated parent's history instead and finds nothing -- confirmed directly
    (``git log -- <old path>`` from the tip returned nothing, while the SAME query anchored at
    the exact parent commit that still had the old path returned the correct, full history).

    So: resolve one hop at a time, always anchored at the exact commit/parent pair where a
    rename was just found, never by re-querying from the original starting point.
    """
    rel = path.relative_to(repo_root).as_posix() if path.is_absolute() else path.as_posix()
    anchor = start
    current = rel
    seen: set[str] = set()
    while True:
        commits = _git_in(repo_root, ["log", "--format=%H", anchor, "--", current]).splitlines()
        assert commits, f"no commit found that added {rel} (lost the trail at {current})"
        oldest = commits[-1]
        parents = _git_in(repo_root, ["rev-list", "--parents", "-n", "1", oldest]).split()[1:]
        rename: tuple[str, str] | None = None  # (parent, old_path)
        for parent in parents:
            found = _rename_source(repo_root, parent, oldest, current)
            if found is not None:
                rename = (parent, found)
                break
        if rename is None or rename[1] in seen:
            return oldest  # genuinely new here -- the real add commit
        rename_parent, old_path = rename
        seen.add(old_path)
        anchor, current = rename_parent, old_path


def find_base_sha(versions_dir: Path = VERSIONS_DIR) -> str:
    """The commit right before the second-newest migration file was added -- "the previous
    image": app code that predates both the newest and the second-newest migration, so the
    gap is at least two real migrations wide, never a single trivially-unrelated one."""
    files = sorted(p for p in versions_dir.glob("*.py") if p.name[0].isdigit())
    assert len(files) >= 2, "need at least two migrations to pick a meaningful previous image"
    return _git(["rev-parse", f"{_add_commit_for(files[-2])}^"])


def find_base_sha_for_model_changes(versions_dir: Path = VERSIONS_DIR) -> str:
    """Like :func:`find_base_sha`, but skips "ormless" migrations -- raw-SQL-only tables
    never mapped as a `db.models` class (0017 `answer_cache_generation`, 0019
    `corpus_versions`/`chunks.corpus_version`, block 17-A -- see either migration's own
    docstring for why neither adds a `db.models` class).

    Without this, :func:`find_base_sha` alone would anchor
    ``test_previous_image_user_model_lacks_the_newest_columns`` on "right before the
    second-NEWEST FILE", which an ormless migration shifts forward without changing what
    the OLD model class set actually looks like -- silently landing AFTER an earlier
    migration's real class additions (0016's `MfaLockout`, or 0015's `StreamTask`/
    `StreamEvent` before block 15-switches-be's 0018 `Switch` took their place in the
    window) and making "lacks the newest columns" false, exactly the failure this block's
    own gate run hit when its migration was added (DA-17-A-1) and that DA-17-A-2's
    merge-time note confirmed still holds once 0018 `switches` (model-touching) lands
    between 0016 and this block's own (renumbered) migration."""
    files = sorted((p for p in versions_dir.glob("*.py") if p.name[0].isdigit()), reverse=True)
    model_touching: list[Path] = []
    for path in files:
        add_commit = _add_commit_for(path)
        changed = _git(["diff-tree", "--no-commit-id", "--name-only", "-r", add_commit])
        if MODELS_PATH in changed.splitlines():
            model_touching.append(path)
        if len(model_touching) == 2:
            break
    assert len(model_touching) == 2, (
        "need at least two migrations whose own add-commit also touched "
        f"{MODELS_PATH} to pick a meaningful previous image"
    )
    return _git(["rev-parse", f"{_add_commit_for(model_touching[1])}^"])


def load_models_module_at(sha: str, module_name: str, tmp_path: Path) -> ModuleType:
    """``rag_app.db.models`` as it existed at ``sha``, loaded as an independent module (its
    own SQLAlchemy ``Base``/metadata, no relation to the currently-installed ``rag_app``
    package) -- via ``git show`` only, never a checkout/branch switch."""
    source = _git(["show", f"{sha}:{MODELS_PATH}"])
    path = tmp_path / f"{module_name}.py"
    path.write_text(source, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


# --- the git helper itself (no database needed) --------------------------------------------


def test_find_base_sha_predates_the_two_newest_migrations() -> None:
    base_sha = find_base_sha()
    base_names = {
        Path(f).name
        for f in _git(
            ["ls-tree", "-r", "--name-only", base_sha, "--", "backend/migrations/versions"]
        ).splitlines()
    }
    newest_two = {p.name for p in sorted(VERSIONS_DIR.glob("*.py"))[-2:]}
    assert newest_two, "expected at least two real migrations"
    assert not (newest_two & base_names), (
        f"find_base_sha() picked {base_sha}, which already has {newest_two & base_names} --"
        " it must predate both of the two newest migrations"
    )


def _run(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def _widget_body(rev: str) -> str:
    return (
        f'"""widgets\n\nRevision ID: {rev}\nRevises: \n"""\n'
        f'revision: str = "{rev}"\n'
        "down_revision: str | None = None\n\n"
        "from alembic import op\n\n\n"
        "def upgrade() -> None:\n"
        '    op.execute("CREATE TABLE widgets (id serial PRIMARY KEY)")\n\n\n'
        "def downgrade() -> None:\n"
        '    op.execute("DROP TABLE widgets")\n'
    )


def _init_toy_repo(repo: Path) -> None:
    repo.mkdir()
    _run(repo, "init", "-q")
    _run(repo, "config", "user.email", "test@example.com")
    _run(repo, "config", "user.name", "Test")
    (repo / "versions").mkdir()


def test_add_commit_for_finds_a_never_renamed_file(tmp_path: Path) -> None:
    """Baseline/edge case: the newest migration is unchanged (never renamed) -- the plain,
    overwhelmingly common case. :func:`_add_commit_for` must resolve straight to its own
    single add commit, not walk anywhere."""
    repo = tmp_path / "repo"
    _init_toy_repo(repo)
    path = repo / "versions" / "0001_widgets.py"
    path.write_text(_widget_body("0001_widgets"), encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "add 0001_widgets")
    add_commit = _run(repo, "rev-parse", "HEAD")

    resolved = _add_commit_for(Path("versions/0001_widgets.py"), repo_root=repo)
    assert resolved == add_commit


def test_add_commit_for_survives_a_single_parent_renumber_commit(tmp_path: Path) -> None:
    """``tools/ops/wt_merge.sh``'s own ``migrations_renumber`` never uses ``git mv``: it
    WRITES the new-name file and ``os.remove()``s the old one, both staged and committed
    together in one, single-parent commit (``renumber_if_needed``: ``git add -A`` then one
    ``git commit``). Proves :func:`_add_commit_for` still resolves the renumbered path back to
    the ORIGINAL add commit, not the renumber commit itself. No database needed."""
    repo = tmp_path / "repo"
    _init_toy_repo(repo)

    old_path = repo / "versions" / "0001_widgets.py"
    old_path.write_text(_widget_body("0001_widgets"), encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "add 0001_widgets")
    add_commit = _run(repo, "rev-parse", "HEAD")

    # Unrelated intervening history, same as a real repo between a migration's addition and
    # a later merge/renumber.
    (repo / "versions" / "NOTES.md").write_text("notes\n", encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "unrelated change")

    # Simulate migrations_renumber(): write the new-name file (only the header lines
    # change), os.remove the old one, stage + commit BOTH in one commit -- never `git mv`.
    new_path = repo / "versions" / "0002_widgets.py"
    new_path.write_text(_widget_body("0002_widgets"), encoding="utf-8")
    old_path.unlink()
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "chore(migrations): renumber onto next's head (wt_merge.sh)")

    resolved = _add_commit_for(Path("versions/0002_widgets.py"), repo_root=repo)
    assert resolved == add_commit, (
        f"_add_commit_for resolved the renumbered file's add-commit to {resolved}, expected"
        f" the original add commit {add_commit}"
    )


def test_add_commit_for_finds_a_migration_renamed_inside_a_two_parent_merge(tmp_path: Path) -> None:
    """The real shape that broke plain ``git log --follow`` (confirmed directly against this
    block's own history -- see :func:`_add_commit_for`'s docstring): a block adds a migration
    under its own number on its own branch; ``next`` never has that file at all under any
    name; landing the block renumbers it as PART OF the merge commit's own conflict
    resolution (a ``git mv``-equivalent rename resolved on one, two-parent merge commit), not
    as a separate follow-up commit. Proves :func:`_add_commit_for` still finds the original,
    single-parent add commit through that merge."""
    repo = tmp_path / "repo"
    _init_toy_repo(repo)
    (repo / "README.md").write_text("root\n", encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "root")
    root = _run(repo, "rev-parse", "HEAD")

    # "next" side: moves on with its own, unrelated migration -- never touches this one.
    _run(repo, "checkout", "-q", "-b", "next")
    (repo / "versions" / "0005_other.py").write_text("other\n", encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "next: unrelated migration 0005")

    # block's own branch: adds its migration under its OWN number. Git never tracks an empty
    # "versions" dir, so checking out `root` alone does not materialize it -- recreate it.
    _run(repo, "checkout", "-q", "-b", "block", root)
    old_path = repo / "versions" / "0003_widgets.py"
    old_path.parent.mkdir(exist_ok=True)
    old_path.write_text(_widget_body("0003_widgets"), encoding="utf-8")
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "feat: add 0003_widgets")
    add_commit = _run(repo, "rev-parse", "HEAD")

    # Land: merge next in, resolving the clash by renumbering ONLY as part of the merge
    # commit itself (two parents) -- never a follow-up commit.
    _run(repo, "merge", "-q", "--no-ff", "--no-commit", "next")
    new_path = repo / "versions" / "0006_widgets.py"
    new_path.write_text(_widget_body("0006_widgets"), encoding="utf-8")
    old_path.unlink()
    _run(repo, "add", "-A")
    _run(repo, "commit", "-q", "-m", "merge: next into block (renumber 0003->0006)")
    merge_commit = _run(repo, "rev-parse", "HEAD")
    parents = _run(repo, "rev-list", "--parents", "-n", "1", merge_commit).split()[1:]
    assert len(parents) == 2, "expected a real two-parent merge commit"

    resolved = _add_commit_for(Path("versions/0006_widgets.py"), repo_root=repo)
    assert resolved == add_commit, (
        f"_add_commit_for resolved the merge-renumbered file's add-commit to {resolved},"
        f" expected the original single-parent add commit {add_commit} -- this is the exact"
        " shape plain `git log --follow` (without --first-parent) lost on this repo's own"
        " history"
    )


def test_previous_image_user_model_lacks_the_newest_columns(tmp_path: Path) -> None:
    """Not a vacuous check: the old model genuinely does not know about the columns/tables
    the two newest MODEL-CHANGING migrations add, so the INSERT/SELECT test below is a real
    proof, not a no-op that would pass regardless of what those migrations did.

    Uses :func:`find_base_sha_for_model_changes`, not plain :func:`find_base_sha` (block
    17-A, DA-17-A-1/DA-17-A-2): 0017 (`answer_cache_generation`) and 0019 (`corpus_versions`,
    block 17-A) are both "ormless" migrations (raw SQL only, no `db.models` class), so the
    plain FILE-position window would have silently anchored AFTER 0020/0021's real class
    additions instead of before them. The two newest MODEL-CHANGING migrations are now 0020
    (``data_exports``, block dsar-export -- adds ``DataExport``) and 0021 (``request_log``,
    block 15-reqpanel-be, renumbered from 0020 onto `next`'s actual head at update-merge
    time, DEC-075 -- adds ``RequestLog``); this assertion slides forward (via that function)
    every time a later block's migration actually touches `db/models.py`; a future such
    block's own assertions need updating to match, same as THIS merge did for 0018/0020
    (``Switch`` dropped out of the window once 0021 `RequestLog` took its place as the newer
    of the two model-touching migrations, so the "previous image" model now has `Switch`
    again, same as it had before 0018 dropped out `MfaLockout`).

    Slides forward once more: a later migration adds a boolean flag to the existing
    ``Chunk`` class (same commit also edits ``db/models.py``), becoming the new newest
    model-touching migration. The actual second-newest model-touching migration turns out to
    be 0024 (adds ``Department``/``UserDepartment``/``DepartmentGrantPending``), NOT 0021 --
    0024 also edited ``db/models.py`` in its own add-commit and sorts after 0021 by file name,
    so it is found first by the newest-first walk. The "previous image" now predates
    ``Department`` but keeps every earlier addition (``RequestLog``, ``DataExport``,
    ``Switch``), same "slides forward" pattern as every earlier note above.

    Slides forward again, and this time BOTH of the two newest model-touching migrations only
    add COLUMNS to an already-existing class, never a brand-new one: the newest adds
    ``deactivation_kind`` to the existing ``Switch`` class, the second-newest adds
    ``hidden_text``/``hidden_text_reasons`` to the existing ``Chunk`` class. Every class
    checked below (``Switch``, ``DataExport``, ``RequestLog``, ``Department``) now predates
    the window and is present on the previous image -- what is genuinely absent is those two
    specific COLUMNS, not a class, so the proof moves from ``hasattr(old, <class>)`` to
    checking the relevant table's own column names."""
    base_sha = find_base_sha_for_model_changes()
    old = load_models_module_at(base_sha, "rag_app_prev_models_check", tmp_path)
    assert hasattr(old, "Switch")
    assert hasattr(old, "DataExport")
    assert hasattr(old, "RequestLog")
    assert hasattr(old, "Department")
    switch_columns = {c.name for c in old.Switch.__table__.columns}
    assert "deactivation_kind" not in switch_columns
    chunk_columns = {c.name for c in old.Chunk.__table__.columns}
    assert "hidden_text" not in chunk_columns


# --- the expand-only proof itself (gate's isolated harness database) -----------------------


@pytest.mark.db
def test_previous_image_queries_the_head_migrated_schema(db_engine: Engine, tmp_path: Path) -> None:
    """``db_engine`` is already migrated all the way to ``head`` (``conftest.db_url``). The
    OLD ``User`` model -- from before the two newest migration FILES (whichever they are;
    see ``find_base_sha``'s own docstring -- unlike
    ``test_previous_image_user_model_lacks_the_newest_columns``, this test does not care
    whether those migrations touch `db/models.py` at all, only that `User` itself predates
    them) -- INSERTs and SELECTs a row through that schema: it must succeed exactly as it
    did before those migrations existed, proving they were expand-only."""
    base_sha = find_base_sha()
    old = load_models_module_at(base_sha, "rag_app_prev_models_query", tmp_path)
    old_user = old.User(
        email=f"prev-image-{uuid.uuid4()}@example.com",
        password_hash="not-a-real-hash",
        email_verified=True,
    )
    with Session(db_engine) as session:
        session.add(old_user)
        session.commit()
        user_id = old_user.id

    with Session(db_engine) as session:
        fetched = session.get(old.User, user_id)
        assert fetched is not None
        assert fetched.email == old_user.email
        assert fetched.role == "user"
