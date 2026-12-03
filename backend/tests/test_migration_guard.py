"""scripts/ci/migration_guard.py (T15.10.5, DEC-075/076): a migration's ``upgrade()``
containing destructive SQL/ops fails the static guard unless the file also carries a
``# contract: DEC-xxx`` comment. No database, no alembic run -- pure AST analysis against
synthetic migration files written to ``tmp_path``, same ``importlib.util`` pattern as
``test_key_recovery.py`` for loading a script that lives outside ``backend/src`` (not an
installed package).

See ``test_migration_guard_existing.py`` for the "every real migration (0001..0013) passes,
no grandfather list" regression check, kept in its own file so this one stays about the
detection logic only.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOL_PY = REPO_ROOT / "scripts" / "ci" / "migration_guard.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("migration_guard", TOOL_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["migration_guard"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def guard():
    return _load_module()


HEADER = '''"""synthetic test migration"""
from __future__ import annotations

from alembic import op

revision = "test"
down_revision = None
'''


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(HEADER + body, encoding="utf-8")
    return path


def _body(upgrade_call: str, tag: str = "") -> str:
    """One statement in ``upgrade()``, an empty ``downgrade()``, an optional
    ``# contract: DEC-xxx`` line -- the shape most of this file's cases need."""
    prefix = f"\n{tag}\n" if tag else "\n"
    return (
        f"{prefix}\ndef upgrade() -> None:\n"
        f"    {upgrade_call}\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )


# --- drop_* / rename_table calls -------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        'op.drop_table("widgets")',
        'op.drop_column("widgets", "name")',
        'op.drop_index("ix_widgets_name")',
        'op.drop_constraint("ck_widgets", "widgets")',
        'op.rename_table("widgets", "gadgets")',
    ],
)
def test_destructive_op_call_fails_without_contract_tag(guard, tmp_path: Path, call: str) -> None:
    path = _write(tmp_path, "0001_drop.py", _body(call))
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings
    assert not result.has_contract_tag


@pytest.mark.parametrize(
    "call",
    [
        'op.drop_table("widgets")',
        'op.rename_table("widgets", "gadgets")',
    ],
)
def test_destructive_op_call_passes_with_contract_tag(guard, tmp_path: Path, call: str) -> None:
    body = _body(call, tag="# contract: DEC-999")
    path = _write(tmp_path, "0002_drop_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert result.findings  # still flagged, just acknowledged
    assert result.has_contract_tag


# --- alter_column narrowing --------------------------------------------------------------


def test_alter_column_nullable_false_fails_without_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.alter_column("widgets", "name", nullable=False)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0003_narrow.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_alter_column_type_change_fails_without_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.alter_column("widgets", "name", type_="Integer")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0004_type.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_alter_column_widening_nullable_true_is_not_flagged(guard, tmp_path: Path) -> None:
    """Expand-only: relaxing a NOT NULL constraint (``nullable=True``) is never destructive."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.alter_column("widgets", "name", nullable=True)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0005_widen.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_alter_column_narrowing_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n# contract: DEC-123\n\ndef upgrade() -> None:\n"
        '    op.alter_column("widgets", "name", nullable=False)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0006_narrow_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


# --- raw SQL inside op.execute -------------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE widgets",
        "DROP COLUMN name",
        "ALTER TABLE widgets RENAME TO gadgets",
        "ALTER TABLE widgets RENAME COLUMN name TO label",
        "TRUNCATE widgets",
        "RENAME TO gadgets",
    ],
)
def test_raw_destructive_sql_in_execute_fails_without_tag(guard, tmp_path: Path, sql: str) -> None:
    path = _write(tmp_path, "0007_raw.py", _body(f'op.execute("{sql}")'))
    result = guard.check_file(path)
    assert not result.ok


def test_raw_destructive_sql_in_execute_passes_with_tag(guard, tmp_path: Path) -> None:
    body = (
        '\n# contract: DEC-42\n\ndef upgrade() -> None:\n    op.execute("DROP TABLE widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0008_raw_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_additive_sql_is_never_flagged(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.execute("CREATE TABLE widgets (id serial PRIMARY KEY)")\n'
        '    op.execute("ALTER TABLE widgets ADD COLUMN extra varchar")\n'
        '    op.execute("CREATE INDEX ix_widgets_extra ON widgets (extra)")\n\n\n'
        "def downgrade() -> None:\n"
        '    op.execute("DROP TABLE widgets")\n'
    )
    path = _write(tmp_path, "0009_additive.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


# --- downgrade() is out of scope ----------------------------------------------------------


def test_downgrade_destructive_sql_is_never_flagged(guard, tmp_path: Path) -> None:
    """A migration whose upgrade() is purely additive must pass even though its downgrade()
    (correctly) reverses it with DROP/RENAME/etc -- scanning downgrade() would make every
    expand-only migration in this repo fail (see module docstring)."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.execute("ALTER TABLE widgets ADD COLUMN extra varchar")\n\n\n'
        "def downgrade() -> None:\n"
        '    op.drop_column("widgets", "extra")\n'
        '    op.execute("DROP TABLE widgets")\n'
        '    op.alter_column("widgets", "name", nullable=False)\n'
    )
    path = _write(tmp_path, "0010_downgrade_only.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


# --- symbol / loop-variable resolution (this repo's own convention) -----------------------


def test_module_level_constant_resolved_into_execute(guard, tmp_path: Path) -> None:
    body = (
        '\nSAFE_TABLE = "CREATE TABLE widgets (id serial PRIMARY KEY)"\n\n'
        "def upgrade() -> None:\n    op.execute(SAFE_TABLE)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0011_const_safe.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_module_level_constant_with_destructive_sql_is_caught(guard, tmp_path: Path) -> None:
    body = (
        '\nDANGEROUS = "DROP TABLE widgets"\n\n'
        "def upgrade() -> None:\n    op.execute(DANGEROUS)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0012_const_bad.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_for_loop_over_dict_values_is_resolved(guard, tmp_path: Path) -> None:
    """``for ddl in NEW_TABLES.values(): op.execute(ddl)`` -- the exact pattern used by
    ``backend/migrations/versions/0005_persistence_erasure.py``."""
    body = (
        "\nNEW_TABLES: dict[str, str] = {\n"
        '    "widgets": "CREATE TABLE widgets (id serial PRIMARY KEY)",\n'
        "}\n\n"
        "def upgrade() -> None:\n"
        "    for ddl in NEW_TABLES.values():\n"
        "        op.execute(ddl)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0013_loop_safe.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_for_loop_over_dict_with_destructive_value_is_caught(guard, tmp_path: Path) -> None:
    body = (
        "\nNEW_TABLES: dict[str, str] = {\n"
        '    "widgets": "DROP TABLE widgets",\n'
        "}\n\n"
        "def upgrade() -> None:\n"
        "    for ddl in NEW_TABLES.values():\n"
        "        op.execute(ddl)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0014_loop_bad.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_unresolved_execute_argument_fails_closed(guard, tmp_path: Path) -> None:
    """A dynamically-built ``op.execute()`` argument this script cannot statically resolve
    (here, a function-local variable with no module-level binding) is treated as
    potentially destructive, never silently passed."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    stmt = "CREATE TABLE " + "widgets"\n'
        "    op.execute(stmt)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0015_unresolved.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert "cannot be statically resolved" in result.findings[0].description


def test_unresolved_execute_argument_passes_with_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n# contract: DEC-7\n\ndef upgrade() -> None:\n"
        '    stmt = "CREATE TABLE " + "widgets"\n'
        "    op.execute(stmt)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0016_unresolved_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


# --- directory sweep + CLI ------------------------------------------------------------------


def test_check_directory_reports_one_result_per_file(guard, tmp_path: Path) -> None:
    _write(tmp_path, "0001_a.py", _body("pass"))
    _write(tmp_path, "0002_b.py", _body('op.drop_table("widgets")'))
    results = guard.check_directory(tmp_path)
    assert len(results) == 2
    assert sum(1 for r in results if not r.ok) == 1


def test_cli_exit_code_nonzero_without_tag_zero_with_tag(guard, tmp_path: Path, capsys) -> None:
    path = _write(tmp_path, "0001_drop.py", _body('op.drop_table("widgets")'))
    rc = guard.main(["--versions-dir", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "FAIL (no contract tag)" in out

    tagged = HEADER + _body('op.drop_table("widgets")', tag="# contract: DEC-1")
    path.write_text(tagged, encoding="utf-8")
    rc = guard.main(["--versions-dir", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "OK (contract tag present)" in out
