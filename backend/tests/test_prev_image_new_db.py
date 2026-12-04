"""T15.10.5 (DEC-075/076): "previous image against the new DB" -- the expand-only proof.

The app code as it existed BEFORE the two newest migrations landed must still start/query
against the schema AFTER them: ``rag_app.db.models.User`` at a git revision that predates
the two newest migrations (0015 ``stream_tasks``/``stream_events``, block 15-stream-be, and
0016 ``mfa_lockouts``, block 15-H-mfa, renumbered onto next's head by the 15-H-mfa-update
merge -- see ``find_base_sha``'s own docstring: this window SLIDES forward every time a
block adds a new migration, so whichever two are newest at any given time are what
``test_previous_image_user_model_lacks_the_newest_columns`` actually checks for) is loaded
as an isolated module (same ``importlib.util`` pattern as
``test_key_recovery.py``, via ``git show`` -- never a checkout/worktree/branch switch, which
the senior-engineer role may not do) and used to INSERT/SELECT a user against a database
migrated all the way to the current HEAD. If either newest migration had done anything
non-expand (dropped/narrowed a column the old model relies on, for instance), the old
model's INSERT/SELECT would fail outright -- this is a real regression check, not a vacuous
one (``test_previous_image_user_model_lacks_the_newest_columns`` proves the "previous image"
genuinely predates both).

Runs entirely in the gate's own isolated harness database (``db_engine``/``db_url``,
``backend/tests/conftest.py`` + ``db_harness.py`` -- a fresh database created, ``roles.sql``
applied and migrated to ``head`` for this session, dropped at teardown). Never the developer's
shared dev volume.

``find_base_sha`` is generic, not hard-coded to 0012/0013: it always resolves to the commit
BEFORE the second-newest migration file under ``backend/migrations/versions`` was added, so a
future migration block's own ``migrations-roundtrip``-style gate step keeps exercising a real,
two-migrations-wide expand-only gap without this file needing an edit.
"""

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


def _git(args: list[str]) -> str:
    result = subprocess.run(
        ["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def find_base_sha(versions_dir: Path = VERSIONS_DIR) -> str:
    """The commit right before the second-newest migration file was added -- "the previous
    image": app code that predates both the newest and the second-newest migration, so the
    gap is at least two real migrations wide, never a single trivially-unrelated one."""
    files = sorted(p for p in versions_dir.glob("*.py") if p.name[0].isdigit())
    assert len(files) >= 2, "need at least two migrations to pick a meaningful previous image"
    target = files[-2]
    rel = target.relative_to(REPO_ROOT).as_posix()
    log = _git(["log", "--follow", "--diff-filter=A", "--format=%H", "--", rel])
    add_commits = log.splitlines()
    assert add_commits, f"no commit found that added {rel}"
    add_commit = add_commits[-1]  # oldest entry in the --follow log = the real add
    return _git(["rev-parse", f"{add_commit}^"])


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


def test_follow_rename_detection_survives_wt_merge_style_renumber(tmp_path: Path) -> None:
    """``find_base_sha`` relies on ``git log --follow --diff-filter=A`` pairing an old
    migration path to its new one purely through git's content-similarity rename heuristic
    (DA-15-migr-guard-static finding 4) -- ``tools/ops/wt_merge.sh``'s own
    ``migrations_renumber`` never uses ``git mv``: it WRITES the new-name file and
    ``os.remove()``s the old one, both staged and committed together in one commit
    (``renumber_if_needed``: ``git add -A`` then a single ``git commit``). This builds a
    throwaway temp git repo, reproduces that exact shape (small header-line diff, otherwise
    unchanged body -- the realistic case for this repo's migrations) and proves ``--follow``
    still resolves the renumbered path back to the ORIGINAL add commit, not the renumber
    commit. No database needed."""

    def run(*args: str) -> str:
        result = subprocess.run(
            ["git", *args], cwd=repo, check=True, capture_output=True, text=True
        )
        return result.stdout.strip()

    repo = tmp_path / "repo"
    repo.mkdir()
    run("init", "-q")
    run("config", "user.email", "test@example.com")
    run("config", "user.name", "Test")

    versions = repo / "versions"
    versions.mkdir()
    old_path = versions / "0001_widgets.py"
    old_body = (
        '"""widgets\n\nRevision ID: 0001_widgets\nRevises: \n"""\n'
        'revision: str = "0001_widgets"\n'
        "down_revision: str | None = None\n\n"
        "from alembic import op\n\n\n"
        "def upgrade() -> None:\n"
        '    op.execute("CREATE TABLE widgets (id serial PRIMARY KEY)")\n\n\n'
        "def downgrade() -> None:\n"
        '    op.execute("DROP TABLE widgets")\n'
    )
    old_path.write_text(old_body, encoding="utf-8")
    run("add", "-A")
    run("commit", "-q", "-m", "add 0001_widgets")
    add_commit = run("rev-parse", "HEAD")

    # Unrelated intervening history, same as a real repo between a migration's addition and
    # a later merge/renumber.
    (versions / "NOTES.md").write_text("notes\n", encoding="utf-8")
    run("add", "-A")
    run("commit", "-q", "-m", "unrelated change")

    # Simulate migrations_renumber(): write the new-name file (only the header lines
    # change), os.remove the old one, stage + commit BOTH in one commit -- never `git mv`.
    new_path = versions / "0002_widgets.py"
    new_body = old_body.replace("Revision ID: 0001_widgets", "Revision ID: 0002_widgets").replace(
        'revision: str = "0001_widgets"', 'revision: str = "0002_widgets"'
    )
    new_path.write_text(new_body, encoding="utf-8")
    old_path.unlink()
    run("add", "-A")
    run("commit", "-q", "-m", "chore(migrations): renumber onto next's head (wt_merge.sh)")

    log = run("log", "--follow", "--diff-filter=A", "--format=%H", "--", "versions/0002_widgets.py")
    add_commits = log.splitlines()
    assert add_commits, "git --follow lost the rename across the renumber commit"
    oldest = add_commits[-1]
    assert oldest == add_commit, (
        f"--follow resolved the renumbered file's add-commit to {oldest}, expected the"
        f" original add commit {add_commit} -- git's rename-similarity heuristic did not"
        " survive the write-new+remove-old renumber shape wt_merge.sh actually uses"
    )


def test_previous_image_user_model_lacks_the_newest_columns(tmp_path: Path) -> None:
    """Not a vacuous check: the old model genuinely does not know about the columns/tables
    the two newest migrations add, so the INSERT/SELECT test below is a real proof, not a
    no-op that would pass regardless of what those migrations did.

    After the 15-H-mfa-update merge (next merged into blk/15-H-mfa, mfa_lockout renumbered
    0015 -> 0016 onto next's head) the two newest migrations are 0015 (``stream_tasks``/
    ``stream_events``, block 15-stream-be) and 0016 (``mfa_lockouts``, block 15-H-mfa) --
    this assertion slides forward with ``find_base_sha`` every time a later block adds a new
    migration (see that function's own docstring); a future block's migration shifts the
    window again and this test's own assertions need updating to match, same as THIS merge
    just did for 0014/0015 (``SecurityAlert``/``SecurityAlertDaily`` dropped out of the
    window -- the base image now predates only 0015/0016, so it already has them;
    ``StreamTask``/``StreamEvent``/``MfaLockout`` take their place)."""
    base_sha = find_base_sha()
    old = load_models_module_at(base_sha, "rag_app_prev_models_check", tmp_path)
    assert not hasattr(old, "StreamTask")
    assert not hasattr(old, "StreamEvent")
    assert not hasattr(old, "MfaLockout")


# --- the expand-only proof itself (gate's isolated harness database) -----------------------


@pytest.mark.db
def test_previous_image_queries_the_head_migrated_schema(db_engine: Engine, tmp_path: Path) -> None:
    """``db_engine`` is already migrated all the way to ``head`` (``conftest.db_url``). The
    OLD ``User`` model -- from before the two newest migrations (0015/0016 after the
    15-H-mfa-update merge; see ``find_base_sha``) -- INSERTs and SELECTs a row through that
    schema: it must succeed exactly as it did before those migrations existed, proving they
    were expand-only."""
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
