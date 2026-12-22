"""Generated check for ``docs/security/DATA_CLASSIFICATION.md`` (ASVS V14.1.1/V14.1.2,
block ``asvs-data-docs``, T15.24.10): parses the Table/Column -> Level markdown table and
cross-checks it against the LIVE SQLAlchemy schema (``rag_app.db.models.Base.metadata``) --
not a hand-maintained duplicate list. A column that exists in the schema but has no
classification entry (exact match or a ``*`` wildcard for its table) fails; a classification
row naming a table/column that no longer exists in the schema fails too (catches a rename/
drop the doc was never updated for).

Pure metadata/text introspection -- no database connection, no running app."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from rag_app.db.models import Base

pytestmark = pytest.mark.security

DOC_PATH = (
    Path(__file__).resolve().parents[3] / "docs" / "security" / "DATA_CLASSIFICATION.md"
)

VALID_LEVELS = {"L1", "L2", "L3", "L4"}

# One row: "| `table` | `col1`, `col2` | L3 | note |" or "| `table` | `*` | L1 | note |".
# Column cell may be backtick-wrapped, comma-separated, and may itself contain a
# parenthesised aside like "`last_error`)" -- split on commas after stripping backticks.
_ROW_RE = re.compile(
    r"^\|\s*`(?P<table>[a-z_]+)`\s*\|\s*(?P<cols>.+?)\s*\|\s*(?P<level>L[1-4])\s*\|",
)


def _parse_classification_table(text: str) -> dict[str, dict[str, str]]:
    """Returns ``{table: {column_or_*: level}}``. Only reads rows inside the ``## 2.``
    section (the per-table/column table) -- ``## 1.``'s level-definition table uses a
    different column shape and would otherwise false-match if it ever gained a `L1`..`L4`
    literal in a later edit."""
    section = text.split("## 2. Table / column", 1)[1]
    section = section.split("## 3.", 1)[0]
    result: dict[str, dict[str, str]] = {}
    for line in section.splitlines():
        match = _ROW_RE.match(line.strip())
        if not match:
            continue
        table = match.group("table")
        level = match.group("level")
        cols_cell = match.group("cols")
        for raw in cols_cell.split(","):
            col = raw.strip().strip("`").strip()
            # Drop a trailing parenthetical alias list, e.g. "* (`a`, `b`)" already split
            # above; a lone "*" or a bare identifier survives untouched.
            col = col.split("(")[0].strip()
            if not col:
                continue
            result.setdefault(table, {})[col] = level
    return result


def _schema_columns() -> dict[str, set[str]]:
    return {
        table_name: set(table.columns.keys())
        for table_name, table in Base.metadata.tables.items()
    }


def _level_for(doc: dict[str, dict[str, str]], table: str, column: str) -> str | None:
    table_rows = doc.get(table)
    if table_rows is None:
        return None
    if column in table_rows:
        return table_rows[column]
    return table_rows.get("*")


def test_every_live_column_has_a_documented_level() -> None:
    doc = _parse_classification_table(DOC_PATH.read_text(encoding="utf-8"))
    schema = _schema_columns()
    assert schema, "no table found in rag_app.db.models.Base.metadata"
    missing = [
        f"{table}.{column}"
        for table, columns in schema.items()
        for column in columns
        if _level_for(doc, table, column) is None
    ]
    assert missing == [], (
        "columns with no entry in docs/security/DATA_CLASSIFICATION.md: " + ", ".join(missing)
    )


def test_every_documented_level_is_one_of_the_four_defined_levels() -> None:
    doc = _parse_classification_table(DOC_PATH.read_text(encoding="utf-8"))
    bad = [
        f"{table}.{column}={level}"
        for table, columns in doc.items()
        for column, level in columns.items()
        if level not in VALID_LEVELS
    ]
    assert bad == []


def test_every_documented_table_exists_in_the_live_schema() -> None:
    """Catches a stale row for a renamed/dropped table (the doc's table name no longer
    resolves to anything real)."""
    doc = _parse_classification_table(DOC_PATH.read_text(encoding="utf-8"))
    schema = _schema_columns()
    unknown_tables = sorted(set(doc) - set(schema))
    assert unknown_tables == [], unknown_tables


def test_every_documented_column_exists_in_the_live_schema() -> None:
    """Catches a stale column row (``*`` is exempt -- it is a wildcard, not a column
    name)."""
    doc = _parse_classification_table(DOC_PATH.read_text(encoding="utf-8"))
    schema = _schema_columns()
    unknown = [
        f"{table}.{column}"
        for table, columns in doc.items()
        for column in columns
        if column != "*" and table in schema and column not in schema[table]
    ]
    assert unknown == []


def test_the_check_has_teeth_against_a_planted_unclassified_column() -> None:
    """Proves the lookup logic itself would fail on a column the doc never mentions --
    without touching the real doc or the real schema."""
    doc = {"users": {"email": "L3"}}
    assert _level_for(doc, "users", "email") == "L3"
    assert _level_for(doc, "users", "totally_new_unclassified_column") is None
    assert _level_for(doc, "a_table_the_doc_never_mentions", "id") is None
