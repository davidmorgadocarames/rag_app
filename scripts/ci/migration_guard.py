#!/usr/bin/env python3
"""Static migration guard (T15.10.5, DEC-075/076).

A migration's ``upgrade()`` may not contain destructive SQL/ops -- ``op.drop_table``,
``op.drop_column``, ``op.drop_index``, ``op.drop_constraint``, ``op.rename_table``, a
narrowing ``op.alter_column`` (``nullable=False``, an explicit ``type_=``, or
``new_column_name=``), or raw ``DROP TABLE/COLUMN/INDEX/CONSTRAINT``, ``ALTER TABLE ...
RENAME``, ``RENAME TO`` or ``TRUNCATE`` inside ``op.execute(...)`` -- unless the migration
file also carries a ``# contract: DEC-xxx`` comment, documenting an owner-approved breaking
change (DEC-075/076, dormant-code cascade: a destructive migration ships on the single
integration branch `next` as soon as it is reviewed, so the static check runs BEFORE merge,
not only at promotion time).

Scope, deliberately narrow (see docs/DORMANT_FEATURES.md, "Migrations of dormant features
are still expand-only"): only ``upgrade()`` is scanned. ``downgrade()`` legitimately reverses
an additive change (e.g. ``DROP COLUMN`` to undo an ``ADD COLUMN``) and is never run against a
database with real users -- the gate's own ``migrations-roundtrip`` step is the only place a
downgrade runs, on a throwaway database it creates and drops itself. Flagging destructive SQL
inside ``downgrade()`` would make every existing expand-only migration in this repo fail.
Existing migrations 0001..0013 all pass through this guard with **no grandfather list**:
every destructive statement already in this repo today lives in a ``downgrade()`` (verified
by hand when this guard was written, and re-verified by
``backend/tests/test_migration_guard_existing.py`` on every run).

Resolution of ``op.execute(<name>)`` / a ``for x in <name>.values(): op.execute(x)`` loop
against module-level string/dict/tuple/list constants (this repo's own
``SOME_TABLE = "CREATE TABLE ..."`` convention, e.g. ``backend/migrations/versions/
0005_persistence_erasure.py``'s ``NEW_TABLES``) is best-effort and FAILS CLOSED: an
``op.execute(...)`` argument this script cannot statically resolve to a literal string is
itself reported as a finding requiring a contract tag, rather than being silently treated as
safe. An f-string's dynamic ``{...}`` parts are never resolved (only its literal text is
checked) -- safe in this repo's real usage (interpolated table/role/privilege names, never a
whole SQL verb), documented as a self-reported limitation: a migration that built the verb
itself dynamically (e.g. ``f"{op_name} TABLE ..."``) would not be caught and must rely on a
human/code reviewer, same as any other static analysis tool.
"""

from __future__ import annotations

import argparse
import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VERSIONS_DIR = REPO_ROOT / "backend" / "migrations" / "versions"

CONTRACT_RE = re.compile(r"#\s*contract:\s*DEC-\d+")

DESTRUCTIVE_SQL_RE = re.compile(
    r"\bDROP\s+(TABLE|COLUMN|INDEX|CONSTRAINT)\b"
    r"|\bALTER\s+TABLE\b[^;]*\bRENAME\b"
    r"|\bRENAME\s+TO\b"
    r"|\bTRUNCATE\b",
    re.IGNORECASE,
)

# alembic op.<name>(...) calls that are always destructive, regardless of arguments.
DESTRUCTIVE_OP_CALLS = frozenset(
    {"drop_table", "drop_column", "drop_index", "drop_constraint", "rename_table"}
)


class UnresolvedExecuteArgument(Exception):
    """Raised internally when an ``op.execute(...)``/loop argument cannot be statically
    resolved to a literal string -- the caller turns this into a fail-closed Finding."""


@dataclass
class Finding:
    line: int
    description: str

    def __str__(self) -> str:  # pragma: no cover - trivial
        return f"line {self.line}: {self.description}"


@dataclass
class CheckResult:
    path: Path
    findings: list[Finding] = field(default_factory=list)
    has_contract_tag: bool = False

    @property
    def ok(self) -> bool:
        return not self.findings or self.has_contract_tag


def _literal_strings(node: ast.AST) -> list[str]:
    """Flatten a literal string / f-string / tuple / list / set / dict AST node to the list
    of literal string fragments it contains. Non-literal pieces (an f-string's interpolated
    ``{...}``, a dict's non-literal values, anything else) are simply absent from the
    result -- never raises; callers that need "nothing resolvable" to be an error check for
    an empty result explicitly where it matters (`_resolve_iterable`)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return ["".join(p.value for p in node.values if isinstance(p, ast.Constant))]
    if isinstance(node, ast.Tuple | ast.List | ast.Set):
        out: list[str] = []
        for elt in node.elts:
            out.extend(_literal_strings(elt))
        return out
    if isinstance(node, ast.Dict):
        out = []
        for value in node.values:
            if value is not None:
                out.extend(_literal_strings(value))
        return out
    return []


def _collect_module_symbols(tree: ast.Module) -> dict[str, list[str]]:
    """Module-level ``NAME = <literal>`` / ``NAME: <type> = <literal>`` assignments,
    resolved to the literal string(s) they contain (this repo's migrations annotate most of
    these, e.g. ``NEW_TABLES: dict[str, str] = {...}`` in 0005 -- ``ast.AnnAssign``, not
    plain ``ast.Assign``). Reassignment overwrites (last one wins, same as Python's own name
    binding)."""
    symbols: dict[str, list[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            target = node.target
            value = node.value
        else:
            continue
        if not isinstance(target, ast.Name):
            continue
        symbols[target.id] = _literal_strings(value)
    return symbols


def _resolve_iterable(node: ast.AST, symbols: dict[str, list[str]]) -> list[str] | None:
    """``for x in NAME:`` / ``for x in NAME.values()/.keys()/.items():`` -> the literal
    strings module-level ``NAME`` resolves to, or ``None`` if ``NAME`` isn't a known literal
    symbol (the caller then leaves the loop variable unresolved -- fail closed). ``.values()``
    etc. are CALLS (``NAME.values()``), not bare attribute access -- unwrap the call first."""
    if isinstance(node, ast.Name):
        return symbols.get(node.id)
    if isinstance(node, ast.Call):
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr in ("values", "keys", "items")
            and isinstance(func.value, ast.Name)
        ):
            return symbols.get(func.value.id)
    return None


def _collect_loop_var_strings(
    func: ast.FunctionDef, symbols: dict[str, list[str]]
) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for node in ast.walk(func):
        if not isinstance(node, ast.For) or not isinstance(node.target, ast.Name):
            continue
        resolved = _resolve_iterable(node.iter, symbols)
        if resolved is not None:
            out[node.target.id] = resolved
    return out


def _resolve_execute_argument(
    node: ast.AST, symbols: dict[str, list[str]], loop_vars: dict[str, list[str]]
) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return ["".join(p.value for p in node.values if isinstance(p, ast.Constant))]
    if isinstance(node, ast.Name):
        if node.id in loop_vars:
            return loop_vars[node.id]
        if node.id in symbols:
            return symbols[node.id]
    raise UnresolvedExecuteArgument()


def _is_op_call(node: ast.Call, name: str) -> bool:
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "op"
        and func.attr == name
    )


def _alter_column_findings(node: ast.Call) -> list[Finding]:
    findings: list[Finding] = []
    for kw in node.keywords:
        is_false = isinstance(kw.value, ast.Constant) and kw.value.value is False
        if kw.arg == "nullable" and is_false:
            findings.append(
                Finding(
                    node.lineno,
                    "op.alter_column(..., nullable=False) narrows an existing column",
                )
            )
        elif kw.arg == "type_":
            findings.append(
                Finding(node.lineno, "op.alter_column(..., type_=...) changes a column's type")
            )
        elif kw.arg == "new_column_name":
            findings.append(
                Finding(node.lineno, "op.alter_column(..., new_column_name=...) renames a column")
            )
    return findings


def _execute_findings(
    node: ast.Call, symbols: dict[str, list[str]], loop_vars: dict[str, list[str]]
) -> list[Finding]:
    if not node.args:
        return []
    try:
        strings = _resolve_execute_argument(node.args[0], symbols, loop_vars)
    except UnresolvedExecuteArgument:
        return [
            Finding(
                node.lineno,
                "op.execute(...) argument cannot be statically resolved to a literal SQL"
                " string -- treated as potentially destructive (fail closed)",
            )
        ]
    findings: list[Finding] = []
    for text in strings:
        match = DESTRUCTIVE_SQL_RE.search(text)
        if match:
            findings.append(
                Finding(
                    node.lineno,
                    f"op.execute(...) contains destructive SQL ({match.group(0)!r}):"
                    f" {text.strip()[:80]!r}",
                )
            )
    return findings


def destructive_findings(path: Path) -> list[Finding]:
    """The destructive findings in ``path``'s ``upgrade()`` function only -- see the module
    docstring for why ``downgrade()`` is out of scope."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    symbols = _collect_module_symbols(tree)
    upgrade_func = next(
        (
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "upgrade"
        ),
        None,
    )
    if upgrade_func is None:
        return [Finding(1, "no upgrade() function found in this migration")]
    loop_vars = _collect_loop_var_strings(upgrade_func, symbols)
    findings: list[Finding] = []
    for node in ast.walk(upgrade_func):
        if not isinstance(node, ast.Call):
            continue
        if not (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)):
            continue
        if node.func.value.id != "op":
            continue
        name = node.func.attr
        if name in DESTRUCTIVE_OP_CALLS:
            findings.append(Finding(node.lineno, f"op.{name}(...) is destructive"))
        elif name == "alter_column":
            findings.extend(_alter_column_findings(node))
        elif name == "execute":
            findings.extend(_execute_findings(node, symbols, loop_vars))
    return findings


def check_file(path: Path) -> CheckResult:
    source = path.read_text(encoding="utf-8")
    findings = destructive_findings(path)
    has_tag = bool(CONTRACT_RE.search(source))
    return CheckResult(path=path, findings=findings, has_contract_tag=has_tag)


def check_directory(versions_dir: Path) -> list[CheckResult]:
    files = sorted(p for p in versions_dir.glob("*.py") if p.name[0].isdigit())
    return [check_file(p) for p in files]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--versions-dir",
        type=Path,
        default=DEFAULT_VERSIONS_DIR,
        help="directory of alembic migration files (default: backend/migrations/versions)",
    )
    args = parser.parse_args(argv)
    results = check_directory(args.versions_dir)
    failed = [r for r in results if not r.ok]
    for result in results:
        if not result.findings:
            continue
        status = (
            "OK (contract tag present)" if result.has_contract_tag else "FAIL (no contract tag)"
        )
        print(f"{result.path.name}: {status}")
        for finding in result.findings:
            print(f"  {finding}")
    print(f"migration_guard: {len(results)} migration(s) checked, {len(failed)} failing")
    if failed:
        print(
            "Add a `# contract: DEC-xxx` comment to the migration file to acknowledge an"
            " owner-approved breaking change, or make the change expand-only instead."
        )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
