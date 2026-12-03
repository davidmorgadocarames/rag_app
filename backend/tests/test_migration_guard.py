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
    ``# contract: DEC-xxx`` line immediately above the call -- the tag only excuses a
    finding on the same line or the line immediately above it (DA-15-migr-guard-static
    blocker 2), so it must sit right next to the call, not just "somewhere in the file"."""
    call_line = f"    {tag}\n    {upgrade_call}\n" if tag else f"    {upgrade_call}\n"
    return "\n\ndef upgrade() -> None:\n" f"{call_line}\n\n" "def downgrade() -> None:\n    pass\n"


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
        "\n\ndef upgrade() -> None:\n"
        "    # contract: DEC-123\n"
        '    op.alter_column("widgets", "name", nullable=False)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0006_narrow_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_alter_column_server_default_none_fails_without_tag(guard, tmp_path: Path) -> None:
    """Dropping a default (``server_default=None``) is destructive-adjacent: old app code
    that relies on the DB default when inserting without that column can start hitting
    NOT-NULL violations."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.alter_column("widgets", "name", server_default=None)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0006b_drop_default.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_alter_column_server_default_none_passes_with_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        "    # contract: DEC-55\n"
        '    op.alter_column("widgets", "name", server_default=None)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0006c_drop_default_tagged.py", body)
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
        "\n\ndef upgrade() -> None:\n"
        '    # contract: DEC-42\n    op.execute("DROP TABLE widgets")\n\n\n'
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
        "\n\ndef upgrade() -> None:\n"
        '    stmt = "CREATE TABLE " + "widgets"\n'
        "    # contract: DEC-7\n"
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


# --- op alias resolution (DA-15-migr-guard-static blocker 1) ------------------------------


def test_op_import_alias_is_resolved(guard, tmp_path: Path) -> None:
    """``from alembic import op as o`` -- ``o.drop_table(...)`` must be caught exactly like
    ``op.drop_table(...)``, not silently skipped because the receiver isn't the literal
    name ``"op"``."""
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "from alembic import op as o\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    o.drop_table("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0017_alias.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_op_module_import_alias_is_resolved(guard, tmp_path: Path) -> None:
    """``import alembic.op as x`` -- ``x.drop_column(...)`` must also be caught."""
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "import alembic.op as x\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    x.drop_column("widgets", "name")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0018_alias_module.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_op_import_alias_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "from alembic import op as o\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        "    # contract: DEC-321\n"
        '    o.drop_table("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0019_alias_tagged.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert result.ok


# --- `with op.batch_alter_table(...) as batch_op:` target (DA-15-migr-guard-static blocker 1)


def test_batch_alter_table_drop_column_is_caught(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    with op.batch_alter_table("widgets") as batch_op:\n'
        '        batch_op.drop_column("name")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0020_batch_drop.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_batch_alter_table_alter_column_narrowing_is_caught(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    with op.batch_alter_table("widgets") as batch_op:\n'
        '        batch_op.alter_column("name", nullable=False)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0021_batch_narrow.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_batch_alter_table_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    with op.batch_alter_table("widgets") as batch_op:\n'
        "        # contract: DEC-11\n"
        '        batch_op.drop_column("name")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0022_batch_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


# --- `.execute(...)`/`.exec_driver_sql(...)` on an unresolved receiver --------------------
# (op.get_bind().execute(...), `conn = op.get_bind(); conn.exec_driver_sql(...)`)


def test_get_bind_execute_destructive_sql_is_caught(guard, tmp_path: Path) -> None:
    """``op.get_bind().execute(...)`` -- the receiver is a Call, not ``Name("op")``; must
    still fail closed on destructive SQL, not be skipped entirely."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    op.get_bind().execute("DROP TABLE widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0023_get_bind.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_conn_exec_driver_sql_destructive_is_caught(guard, tmp_path: Path) -> None:
    """``conn = op.get_bind(); conn.exec_driver_sql(...)`` -- the receiver ``conn`` is not a
    resolved op alias at all; must still fail closed on destructive SQL."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        "    conn = op.get_bind()\n"
        '    conn.exec_driver_sql("DROP TABLE widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0024_conn_exec.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_conn_exec_driver_sql_safe_sql_is_not_flagged(guard, tmp_path: Path) -> None:
    """An unresolved receiver with SQL that resolves to non-destructive text is never
    flagged -- the exception explicitly carved out by the blocker fix ("...unless the SQL
    resolves to non-destructive text")."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        "    conn = op.get_bind()\n"
        '    conn.exec_driver_sql("CREATE INDEX ix_widgets_name ON widgets (name)")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0025_conn_exec_safe.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_conn_exec_driver_sql_unresolved_argument_fails_closed(guard, tmp_path: Path) -> None:
    """An unresolved receiver AND an unresolved argument must still fail closed (never
    silently skipped just because the receiver isn't a known op alias)."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        "    conn = op.get_bind()\n"
        '    stmt = "CREATE TABLE " + "widgets"\n'
        "    conn.exec_driver_sql(stmt)\n\n\n"
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0026_conn_exec_unresolved.py", body)
    result = guard.check_file(path)
    assert not result.ok


# --- contract tag scoping (DA-15-migr-guard-static blocker 2) -----------------------------


def test_docstring_mention_does_not_excuse(guard, tmp_path: Path) -> None:
    """A ``# contract: DEC-xxx``-shaped STRING inside the module docstring is not a real
    comment token and must never excuse anything."""
    body = (
        '"""synthetic migration.\n\n# contract: DEC-999\n"""\n'
        "from __future__ import annotations\n\n"
        "from alembic import op\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    op.drop_table("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0027_docstring_only.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok
    assert not result.has_contract_tag


def test_one_tag_does_not_cover_a_second_finding(guard, tmp_path: Path) -> None:
    """A contract tag immediately above the FIRST destructive call must not blanket-excuse
    a SECOND, unrelated destructive call elsewhere in the same file."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        "    # contract: DEC-1\n"
        '    op.drop_table("widgets")\n'
        '    op.drop_table("gadgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0028_two_findings.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert len(result.findings) == 2
    excused = {f.excused for f in result.findings}
    assert excused == {True, False}
