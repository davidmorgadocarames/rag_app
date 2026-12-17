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


# --- fully-qualified `alembic.op.<x>` receivers (DA-15-migr-guard-static re-check) ------


def test_fully_qualified_attribute_chain_drop_table_is_caught(guard, tmp_path: Path) -> None:
    """`import alembic` then `alembic.op.drop_table(...)` must be caught exactly like
    `op.drop_table(...)` -- the receiver is an attribute chain, never assumed to be a flat
    `ast.Name`."""
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "import alembic\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    alembic.op.drop_table("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0029_fully_qualified.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_fully_qualified_attribute_chain_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "import alembic\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        "    # contract: DEC-500\n"
        '    alembic.op.drop_table("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0030_fully_qualified_tagged.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert result.ok


def test_alembic_package_import_alias_fully_qualified_is_resolved(guard, tmp_path: Path) -> None:
    """`import alembic as a` -- `a.op.drop_column(...)` must also be caught."""
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "import alembic as a\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    a.op.drop_column("widgets", "name")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0031_alembic_alias.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok


def test_fully_qualified_batch_alter_table_drop_column_is_caught(guard, tmp_path: Path) -> None:
    body = (
        '"""synthetic"""\nfrom __future__ import annotations\n\n'
        "import alembic\n\n"
        'revision = "test"\ndown_revision = None\n\n\n'
        "def upgrade() -> None:\n"
        '    with alembic.op.batch_alter_table("widgets") as batch_op:\n'
        '        batch_op.drop_column("name")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = tmp_path / "0032_fully_qualified_batch.py"
    path.write_text(body, encoding="utf-8")
    result = guard.check_file(path)
    assert not result.ok


# --- `getattr(op, ...)` obfuscated callees (DA-15-migr-guard-static re-check) -----------


def test_getattr_literal_destructive_callee_is_caught(guard, tmp_path: Path) -> None:
    """`getattr(op, "drop_table")(...)` must be caught exactly like `op.drop_table(...)` --
    the OUTER call's `.func` is itself a `getattr(...)` call, never a plain attribute
    access."""
    body = _body('getattr(op, "drop_table")("widgets")')
    path = _write(tmp_path, "0033_getattr.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_getattr_literal_destructive_callee_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = _body('getattr(op, "drop_table")("widgets")', tag="# contract: DEC-501")
    path = _write(tmp_path, "0034_getattr_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_getattr_safe_literal_callee_is_not_flagged(guard, tmp_path: Path) -> None:
    """A getattr-obfuscated call to a non-destructive op method (e.g. `add_column`) is
    never flagged just because it goes through `getattr`."""
    body = _body('getattr(op, "add_column")("widgets", "name")')
    path = _write(tmp_path, "0035_getattr_safe.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_getattr_execute_callee_literal_destructive_is_caught(guard, tmp_path: Path) -> None:
    body = _body('getattr(op, "execute")("DROP TABLE widgets")')
    path = _write(tmp_path, "0036_getattr_execute.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_getattr_dynamic_callee_name_fails_closed(guard, tmp_path: Path) -> None:
    """A dynamic (non-literal) attribute name passed to `getattr` cannot be statically
    resolved -- must fail closed, exactly like an unresolved `op.execute(...)` argument."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    method_name = "drop_table"\n'
        '    getattr(op, method_name)("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0037_getattr_dynamic.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert not result.has_contract_tag


def test_getattr_dynamic_callee_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    method_name = "drop_table"\n'
        "    # contract: DEC-502\n"
        '    getattr(op, method_name)("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0038_getattr_dynamic_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_getattr_with_a_non_op_receiver_is_ignored(guard, tmp_path: Path) -> None:
    """`getattr` on something that is not the alembic `op` module (or a batch handle) is
    simply not alembic-related -- never flagged."""
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    config = {"drop_table": "widgets"}\n'
        '    getattr(config, "get")("drop_table")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0039_getattr_non_op.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


# --- code-owner approval / CODEOWNERS (15-OSS-migr, DEC-127) ----------------------------


def test_owner_approval_gap_is_none_when_no_migration_is_tagged(guard, tmp_path: Path) -> None:
    path = _write(tmp_path, "0040_untagged_drop.py", _body('op.drop_table("widgets")'))
    results = [guard.check_file(path)]
    assert guard.owner_approval_gap(results, tmp_path / "CODEOWNERS") is None


def test_owner_approval_gap_is_pending_when_codeowners_is_absent(guard, tmp_path: Path) -> None:
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-600")
    path = _write(tmp_path, "0041_tagged.py", body)
    results = [guard.check_file(path)]
    gap = guard.owner_approval_gap(results, tmp_path / "CODEOWNERS")
    assert gap is not None
    assert gap.startswith("PENDING")


def test_owner_approval_gap_fails_when_codeowners_does_not_cover_migrations(
    guard, tmp_path: Path
) -> None:
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-601")
    path = _write(tmp_path, "0042_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("docs/ @docs-team\n", encoding="utf-8")
    results = [guard.check_file(path)]
    gap = guard.owner_approval_gap(results, codeowners)
    assert gap is not None
    assert gap.startswith("FAIL")


def test_owner_approval_gap_is_none_when_codeowners_covers_migrations(
    guard, tmp_path: Path
) -> None:
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-602")
    path = _write(tmp_path, "0043_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/migrations/versions/** @db-owner\n", encoding="utf-8")
    results = [guard.check_file(path)]
    assert guard.owner_approval_gap(results, codeowners) is None


def test_migrations_codeowner_last_matching_pattern_wins(guard, tmp_path: Path) -> None:
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text(
        "backend/migrations/versions/** @first-owner\n"
        "backend/migrations/versions/** @second-owner\n",
        encoding="utf-8",
    )
    assert guard.migrations_codeowner(codeowners) == "@second-owner"


def test_migrations_codeowner_ignores_comments_and_blank_lines(guard, tmp_path: Path) -> None:
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text(
        "# migrations zone\n\nbackend/migrations/versions/** @db-owner\n",
        encoding="utf-8",
    )
    assert guard.migrations_codeowner(codeowners) == "@db-owner"


def test_migrations_codeowner_is_none_when_file_absent(guard, tmp_path: Path) -> None:
    assert guard.migrations_codeowner(tmp_path / "CODEOWNERS") is None


def test_main_cli_fails_when_a_tagged_migration_has_no_codeowners_coverage(
    guard, tmp_path: Path
) -> None:
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-603")
    _write(tmp_path, "0044_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("docs/ @docs-team\n", encoding="utf-8")
    exit_code = guard.main(["--versions-dir", str(tmp_path), "--codeowners-path", str(codeowners)])
    assert exit_code == 1


def test_main_cli_passes_when_codeowners_covers_migrations(guard, tmp_path: Path) -> None:
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-604")
    _write(tmp_path, "0045_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/migrations/versions/** @db-owner\n", encoding="utf-8")
    exit_code = guard.main(["--versions-dir", str(tmp_path), "--codeowners-path", str(codeowners)])
    assert exit_code == 0


# --- obfuscation round 3 (DA-15-OSS-migr-1, fix round 1) ---------------------------------


def test_dunder_getattribute_literal_destructive_callee_is_caught(guard, tmp_path: Path) -> None:
    """`op.__getattribute__("drop_table")(...)` -- the dunder equivalent of
    `getattr(op, "drop_table")(...)` -- must be caught, not silently skipped."""
    body = _body('op.__getattribute__("drop_table")("widgets")')
    path = _write(tmp_path, "0047_dunder_getattribute.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_dunder_getattribute_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = _body('op.__getattribute__("drop_table")("widgets")', tag="# contract: DEC-700")
    path = _write(tmp_path, "0048_dunder_getattribute_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_dunder_getattribute_dynamic_name_fails_closed(guard, tmp_path: Path) -> None:
    body = (
        "\n\ndef upgrade() -> None:\n"
        '    method_name = "drop_table"\n'
        '    op.__getattribute__(method_name)("widgets")\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0049_dunder_getattribute_dynamic.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert not result.has_contract_tag


def test_dunder_getattribute_safe_literal_callee_is_not_flagged(guard, tmp_path: Path) -> None:
    body = _body('op.__getattribute__("add_column")("widgets", "name")')
    path = _write(tmp_path, "0050_dunder_getattribute_safe.py", body)
    result = guard.check_file(path)
    assert result.ok
    assert not result.findings


def test_operator_methodcaller_is_caught(guard, tmp_path: Path) -> None:
    """`operator.methodcaller("drop_table", "foo")(op)` must be caught -- the mere
    construction of a methodcaller bound to `operator` is flagged unconditionally."""
    body = (
        "\n\nimport operator\n\n"
        "def upgrade() -> None:\n"
        '    operator.methodcaller("drop_table", "widgets")(op)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0051_methodcaller.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_operator_methodcaller_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = (
        "\n\nimport operator\n\n"
        "def upgrade() -> None:\n"
        "    # contract: DEC-701\n"
        '    operator.methodcaller("drop_table", "widgets")(op)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0052_methodcaller_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_operator_methodcaller_from_import_alias_is_caught(guard, tmp_path: Path) -> None:
    """`from operator import methodcaller` -- a direct alias, no `operator.` prefix."""
    body = (
        "\n\nfrom operator import methodcaller\n\n"
        "def upgrade() -> None:\n"
        '    methodcaller("drop_table", "widgets")(op)\n\n\n'
        "def downgrade() -> None:\n    pass\n"
    )
    path = _write(tmp_path, "0053_methodcaller_from_import.py", body)
    result = guard.check_file(path)
    assert not result.ok


def test_exec_call_is_caught(guard, tmp_path: Path) -> None:
    body = _body('exec("op.drop_table(\\"widgets\\")")')
    path = _write(tmp_path, "0054_exec.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


def test_exec_call_passes_with_contract_tag(guard, tmp_path: Path) -> None:
    body = _body('exec("op.drop_table(\\"widgets\\")")', tag="# contract: DEC-702")
    path = _write(tmp_path, "0055_exec_tagged.py", body)
    result = guard.check_file(path)
    assert result.ok


def test_eval_call_is_caught(guard, tmp_path: Path) -> None:
    body = _body('eval("op.drop_table(\\"widgets\\")")')
    path = _write(tmp_path, "0056_eval.py", body)
    result = guard.check_file(path)
    assert not result.ok
    assert result.findings


# --- broader CODEOWNERS pattern coverage (DA-15-OSS-migr-2, fix round 1) ------------------


def test_owner_approval_gap_is_none_when_codeowners_covers_parent_directory(
    guard, tmp_path: Path
) -> None:
    """`backend/migrations/**` names a PARENT directory, not the exact `versions` path --
    still legitimately covers it."""
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-800")
    path = _write(tmp_path, "0057_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/migrations/** @db-owner\n", encoding="utf-8")
    results = [guard.check_file(path)]
    assert guard.owner_approval_gap(results, codeowners) is None


def test_owner_approval_gap_is_none_when_codeowners_covers_bare_parent_directory(
    guard, tmp_path: Path
) -> None:
    """`backend/migrations/` (trailing slash, no glob) also covers `versions/`."""
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-801")
    path = _write(tmp_path, "0058_tagged.py", body)
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/migrations/ @db-owner\n", encoding="utf-8")
    results = [guard.check_file(path)]
    assert guard.owner_approval_gap(results, codeowners) is None


def test_migrations_codeowner_matches_grandparent_directory_pattern(
    guard, tmp_path: Path
) -> None:
    """`backend/**` is broader still, and must also resolve to an owner."""
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/** @db-owner\n", encoding="utf-8")
    assert guard.migrations_codeowner(codeowners) == "@db-owner"


def test_migrations_codeowner_does_not_match_unrelated_sibling_directory(
    guard, tmp_path: Path
) -> None:
    """`backend/migrations_archive/**` is NOT a parent of `backend/migrations/versions` --
    must not match just because it shares a string prefix."""
    codeowners = tmp_path / "CODEOWNERS"
    codeowners.write_text("backend/migrations_archive/** @other-owner\n", encoding="utf-8")
    assert guard.migrations_codeowner(codeowners) is None


def test_main_cli_does_not_fail_when_codeowners_is_pending(guard, tmp_path: Path) -> None:
    """No CODEOWNERS file at all -- a tagged migration still passes the exit code (the
    static SQL check is excused by its own tag); the owner-approval line is advisory only
    until 15-OSS-gh lands CODEOWNERS."""
    body = _body('op.drop_table("widgets")', tag="# contract: DEC-605")
    _write(tmp_path, "0046_tagged.py", body)
    exit_code = guard.main(
        ["--versions-dir", str(tmp_path), "--codeowners-path", str(tmp_path / "CODEOWNERS")]
    )
    assert exit_code == 0
