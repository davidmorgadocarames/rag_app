#!/usr/bin/env python3
"""Static migration guard (T15.10.5, DEC-075/076).

A migration's ``upgrade()`` may not contain destructive SQL/ops -- ``op.drop_table``,
``op.drop_column``, ``op.drop_index``, ``op.drop_constraint``, ``op.rename_table``, a
narrowing ``op.alter_column`` (``nullable=False``, an explicit ``type_=``,
``new_column_name=``, or ``server_default=None``), or raw ``DROP TABLE/COLUMN/INDEX/
CONSTRAINT``, ``ALTER TABLE ... RENAME``, ``RENAME TO`` or ``TRUNCATE`` inside
``op.execute(...)``/``op.exec_driver_sql(...)`` -- unless the destructive line (or the line
immediately above it) also carries a real ``# contract: DEC-xxx`` comment TOKEN (via
``tokenize``, never a bare substring match over the whole file -- a docstring or string
literal that happens to contain the same text never excuses anything, and a tag only ever
excuses the one finding it is attached to, never every finding in the file), documenting an
owner-approved breaking change (DEC-075/076, dormant-code cascade: a destructive migration
ships on the single integration branch `next` as soon as it is reviewed, so the static check
runs BEFORE merge, not only at promotion time).

Receiver resolution (DA-15-migr-guard-static blocker 1): the literal name ``"op"`` is never
hardcoded as the only valid receiver. ``from alembic import op as o`` / ``import alembic.op
as x`` are resolved as aliases of ``op`` itself; the target of
``with op.batch_alter_table(...) as batch_op:`` is resolved too -- its ``drop_column``/
``alter_column``/``drop_constraint``/etc. calls are exactly as destructive as the equivalent
top-level ``op.*`` call, the standard Alembic idiom for column drops/renames. Any
``.execute(...)``/``.exec_driver_sql(...)`` call is checked regardless of its receiver --
``op.get_bind().execute(...)``, a batch handle's, or ``conn.exec_driver_sql(...)`` via
``conn = op.get_bind()`` are all routed through the same fail-closed SQL resolution as a
direct ``op.execute(...)`` call: the receiver does not change whether the SQL text itself is
destructive.

Receiver resolution, round 2 (DA-15-migr-guard-static re-check, 15-OSS-migr): a
fully-qualified receiver -- ``import alembic`` then ``alembic.op.drop_table(...)``, or an
alias of the ``alembic`` package itself (``import alembic as a`` -> ``a.op.drop_table(...)``)
-- is walked down to the same ``op``-like identity as a bare ``op``/alias ``ast.Name``
(``_is_op_like_receiver``), never assumed to be a flat name. A call whose CALLEE is itself
obfuscated through ``getattr(op, "drop_table")(...)`` is detected the same way the direct
call would be; if the attribute name passed to ``getattr`` is not a literal string (e.g. a
variable), it is reported as a finding needing a contract tag rather than silently treated
as safe -- the same fail-closed stance as an unresolved ``op.execute(...)`` argument.

Obfuscation round 3 (DA-15-OSS-migr-1, DA review of 15-OSS-migr): three more constructs
were silently invisible (zero findings, not even the fail-closed fallback) and are now
handled:

- ``op.__getattribute__("drop_table")(...)`` -- the dunder equivalent of
  ``getattr(op, "drop_table")(...)``, resolved by ``_dunder_getattribute_call_target`` the
  same way: a literal attribute name is resolved like a direct call, a non-literal one fails
  closed.
- ``operator.methodcaller("drop_table", ...)(op)`` -- the mere CONSTRUCTION of a
  ``methodcaller`` bound to ``operator``/an import alias is flagged unconditionally wherever
  it appears inside ``upgrade()``, regardless of how its result is later called; this repo's
  migrations never legitimately need ``operator.methodcaller``, so there is no additive use
  case to preserve.
- a bare ``exec(...)``/``eval(...)`` call anywhere inside ``upgrade()`` is flagged
  unconditionally -- a migration has no legitimate reason to dynamically execute/evaluate
  code, and these are exactly the primitives obfuscation would reach for once every
  attribute-based trick above is closed.

Self-reported boundary unchanged: a receiver/callee built by STRING CONCATENATION
(``getattr(op, "drop_" + "table")``) or through an intermediate variable bound to the ``op``
module itself (``m = op; m.drop_table(...)``) is still not resolved -- a human reviewer
remains the backstop past this point, same as any other static analysis tool.

Code-owner approval (15-OSS-migr, kept in scope by DEC-127 while the Azure-only parts of
this row are dropped): ``owner_approval_gap()`` checks that, once a migration file carries
a ``# contract: DEC-xxx`` tag, `.github/CODEOWNERS` assigns an owner to the migrations
directory -- the second half of "an owner-approved breaking change": the tag records a
human decision, CODEOWNERS is what actually makes GitHub require a real code owner's review
before the PR can merge (once the matching ruleset option is enabled, 15-OSS-gh). CODEOWNERS
itself is `.github/CODEOWNERS`, a SEPARATE block's deliverable (15-OSS-gh, not yet merged at
the time this guard shipped) -- its absence is reported as PENDING advisory text, never a
hard failure of this tool, the same "no producer yet, stay silent" convention already used by
``deploy/prometheus/alerts/{cert,limiter}.yml``'s DORMANT markers. Once CODEOWNERS exists,
a tagged migration with no rule covering the migrations directory is a real gap and fails.
Coverage is not limited to a pattern naming ``backend/migrations/versions`` exactly -- a
pattern naming a PARENT directory (``backend/migrations/**``, ``backend/migrations/``, or
even ``backend/**``) also counts, since it legitimately covers the ``versions/``
subdirectory too (DA-15-OSS-migr-2, ``_covers_migrations_path``).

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
import io
import re
import tokenize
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
    excused: bool = False

    def __str__(self) -> str:  # pragma: no cover - trivial
        tag = " [excused by a `# contract: DEC-xxx` comment]" if self.excused else ""
        return f"line {self.line}: {self.description}{tag}"


@dataclass
class CheckResult:
    path: Path
    findings: list[Finding] = field(default_factory=list)
    has_contract_tag: bool = False

    @property
    def ok(self) -> bool:
        """Every finding must be individually excused -- a contract tag that excuses one
        finding never covers a different one (DA-15-migr-guard-static blocker 2)."""
        return all(f.excused for f in self.findings)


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


def _alter_column_findings(node: ast.Call) -> list[Finding]:
    findings: list[Finding] = []
    for kw in node.keywords:
        is_false = isinstance(kw.value, ast.Constant) and kw.value.value is False
        is_none = isinstance(kw.value, ast.Constant) and kw.value.value is None
        if kw.arg == "nullable" and is_false:
            findings.append(
                Finding(
                    node.lineno,
                    "op.alter_column(..., nullable=False) narrows an existing column",
                )
            )
        elif kw.arg == "type_":
            findings.append(
                Finding(
                    node.lineno,
                    "op.alter_column(..., type_=...) changes a column's type",
                )
            )
        elif kw.arg == "new_column_name":
            findings.append(
                Finding(
                    node.lineno,
                    "op.alter_column(..., new_column_name=...) renames a column",
                )
            )
        elif kw.arg == "server_default" and is_none:
            findings.append(
                Finding(
                    node.lineno,
                    "op.alter_column(..., server_default=None) drops an existing default"
                    " -- old app code relying on the DB default can start hitting NOT-NULL"
                    " violations",
                )
            )
    return findings


def _collect_op_aliases(tree: ast.Module) -> set[str]:
    """Names bound to the alembic ``op`` module in this file: the literal ``op`` import
    (always included), ``from alembic import op as <alias>``, and ``import alembic.op as
    <alias>``. Anything bound to one of these aliases is treated exactly like a literal
    ``op.*`` call -- the receiver name ``"op"`` is never hardcoded as the only valid one
    (DA-15-migr-guard-static blocker 1)."""
    aliases = {"op"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "alembic":
            for alias in node.names:
                if alias.name == "op" and alias.asname:
                    aliases.add(alias.asname)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "alembic.op" and alias.asname:
                    aliases.add(alias.asname)
    return aliases


def _collect_alembic_module_aliases(tree: ast.Module) -> set[str]:
    """Names bound to the ``alembic`` PACKAGE itself (never the ``op`` submodule): the
    default ``alembic`` (``import alembic`` / ``import alembic.op`` both bind the top-level
    name ``alembic``) plus ``import alembic as <alias>``. Needed to resolve a
    fully-qualified receiver like ``alembic.op.drop_table(...)`` -- DA-15-migr-guard-static
    re-check: a receiver was never required to be a bare ``op``/alias ``ast.Name``; walking
    the attribute chain down to ``<alembic-alias>.op`` closes that gap."""
    aliases = {"alembic"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "alembic" and alias.asname:
                    aliases.add(alias.asname)
    return aliases


def _is_op_like_receiver(node: ast.AST, op_like_names: set[str], module_aliases: set[str]) -> bool:
    """True if ``node`` refers to the alembic ``op`` module either directly (a bare name
    bound to ``op``/one of its aliases, or a batch-operations handle) or through a
    fully-qualified attribute chain (``alembic.op``, or an alias of the ``alembic`` package
    itself) -- DA-15-migr-guard-static re-check: a destructive-call receiver is never
    required to be a flat ``ast.Name``."""
    if isinstance(node, ast.Name):
        return node.id in op_like_names
    if isinstance(node, ast.Attribute) and node.attr == "op" and isinstance(node.value, ast.Name):
        return node.value.id in module_aliases
    return False


def _collect_batch_aliases(
    func: ast.FunctionDef, op_aliases: set[str], module_aliases: set[str]
) -> set[str]:
    """``with op.batch_alter_table(...) as <name>:`` (or the fully-qualified
    ``alembic.op.batch_alter_table(...)``) -- ``<name>`` is a batch-operations handle whose
    ``drop_column``/``alter_column``/``drop_constraint``/etc. calls are exactly as
    destructive as the equivalent top-level ``op.*`` call: the standard Alembic idiom for
    column drops/renames, previously invisible to this guard (DA-15-migr-guard-static
    blocker 1)."""
    aliases: set[str] = set()
    for node in ast.walk(func):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            call = item.context_expr
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "batch_alter_table"
                and _is_op_like_receiver(call.func.value, op_aliases, module_aliases)
                and isinstance(item.optional_vars, ast.Name)
            ):
                aliases.add(item.optional_vars.id)
    return aliases


def _getattr_call_target(node: ast.expr) -> tuple[ast.expr, ast.expr] | None:
    """If ``node`` is a call to the builtin ``getattr(<receiver>, <name>)`` (the 2-arg
    form, no default), return ``(<receiver>, <name>)``; else ``None``. Covers
    ``getattr(op, "drop_table")(...)``-style obfuscated callees (DA-15-migr-guard-static
    re-check) -- the OUTER call's ``.func`` is itself this ``getattr(...)`` call, never a
    plain ``ast.Attribute``, so it was previously invisible to this guard entirely."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) == 2
        and not node.keywords
    ):
        return node.args[0], node.args[1]
    return None


def _dunder_getattribute_call_target(node: ast.expr) -> tuple[ast.expr, ast.expr] | None:
    """If ``node`` is a call to ``<receiver>.__getattribute__(<name>)`` (the dunder
    equivalent of the builtin ``getattr(<receiver>, <name>)``), return
    ``(<receiver>, <name>)``; else ``None``. Covers
    ``op.__getattribute__("drop_table")(...)``-style obfuscated callees (DA-15-OSS-migr-1) --
    exactly as invisible to the plain-``ast.Attribute`` callee check as
    ``getattr(op, "drop_table")(...)`` was before ``_getattr_call_target`` existed."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "__getattribute__"
        and len(node.args) == 1
        and not node.keywords
    ):
        return node.func.value, node.args[0]
    return None


def _collect_operator_aliases(tree: ast.Module) -> set[str]:
    """Names bound to the ``operator`` module (``import operator`` -- always included -- or
    ``import operator as <alias>``), for recognising ``operator.methodcaller(...)``
    (DA-15-OSS-migr-1)."""
    aliases = {"operator"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "operator" and alias.asname:
                    aliases.add(alias.asname)
    return aliases


def _collect_methodcaller_aliases(tree: ast.Module) -> set[str]:
    """Names bound directly to ``operator.methodcaller`` itself via
    ``from operator import methodcaller [as <alias>]`` (DA-15-OSS-migr-1)."""
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "operator":
            for alias in node.names:
                if alias.name == "methodcaller":
                    aliases.add(alias.asname or alias.name)
    return aliases


def _is_methodcaller_construction(
    node: ast.expr, operator_aliases: set[str], methodcaller_aliases: set[str]
) -> bool:
    """True if ``node`` is a call that CONSTRUCTS an ``operator.methodcaller(...)`` bound
    method object -- ``operator.methodcaller("drop_table", ...)`` or a
    ``from operator import methodcaller`` alias called directly. Flagged unconditionally
    wherever it appears in ``upgrade()``: this repo's migrations have no legitimate need for
    it, and the alternative (tracing how its result is later called, possibly stored in a
    variable, possibly applied to ``op`` far away) is exactly the kind of indirection static
    analysis cannot chase reliably (DA-15-OSS-migr-1)."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "methodcaller":
        return isinstance(func.value, ast.Name) and func.value.id in operator_aliases
    if isinstance(func, ast.Name):
        return func.id in methodcaller_aliases
    return False


def _is_exec_or_eval_call(node: ast.expr) -> bool:
    """True if ``node`` is a bare ``exec(...)``/``eval(...)`` call -- the builtin names,
    never shadowed by this guard's own alembic/operator alias tracking. A migration has no
    legitimate reason to dynamically execute/evaluate code; flagged unconditionally
    (DA-15-OSS-migr-1)."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("exec", "eval")
    )


def _contract_tag_lines(source: str) -> set[int]:
    """Line numbers carrying a real ``# contract: DEC-xxx`` comment TOKEN -- via
    ``tokenize``, never a bare substring match over the raw source text, so a docstring or
    any other string literal that happens to contain the same text never counts
    (DA-15-migr-guard-static blocker 2)."""
    lines: set[int] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT and CONTRACT_RE.search(tok.string):
                lines.add(tok.start[0])
    except (
        tokenize.TokenError,
        SyntaxError,
        IndentationError,
    ):  # pragma: no cover - defensive
        pass
    return lines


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
    op_aliases = _collect_op_aliases(tree)
    module_aliases = _collect_alembic_module_aliases(tree)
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
    batch_aliases = _collect_batch_aliases(upgrade_func, op_aliases, module_aliases)
    op_like = op_aliases | batch_aliases
    operator_aliases = _collect_operator_aliases(tree)
    methodcaller_aliases = _collect_methodcaller_aliases(tree)
    findings: list[Finding] = []
    for node in ast.walk(upgrade_func):
        if not isinstance(node, ast.Call):
            continue

        if _is_methodcaller_construction(node, operator_aliases, methodcaller_aliases):
            findings.append(
                Finding(
                    node.lineno,
                    "operator.methodcaller(...) cannot be statically resolved to a safe"
                    " call -- treated as potentially destructive (fail closed)",
                )
            )
            continue
        if _is_exec_or_eval_call(node):
            findings.append(
                Finding(
                    node.lineno,
                    "exec(...)/eval(...) call cannot be statically analyzed -- treated as"
                    " potentially destructive (fail closed)",
                )
            )
            continue

        receiver: ast.expr
        name: str | None
        if isinstance(node.func, ast.Attribute):
            # A direct call, `<receiver>.<name>(...)` -- `<receiver>` may itself be an
            # attribute chain (`alembic.op`), never assumed to be a flat `ast.Name`.
            name = node.func.attr
            receiver = node.func.value
        else:
            getattr_target = _getattr_call_target(node.func) or _dunder_getattribute_call_target(
                node.func
            )
            if getattr_target is None:
                continue
            # An obfuscated callee, `getattr(<receiver>, <name>)(...)` or
            # `<receiver>.__getattribute__(<name>)(...)`.
            receiver, name_node = getattr_target
            if isinstance(name_node, ast.Constant) and isinstance(name_node.value, str):
                name = name_node.value
            else:
                name = None  # a dynamic attribute name -- resolved below, fail closed

        if name in ("execute", "exec_driver_sql"):
            # Checked regardless of receiver: op.execute(...), an alias's, a batch handle's,
            # op.get_bind().execute(...) (receiver is a Call), conn.exec_driver_sql(...) via
            # `conn = op.get_bind()` (receiver is an unresolved Name), or a fully-qualified
            # `alembic.op.execute(...)` -- the receiver does not change whether the SQL text
            # itself is destructive (DA-15-migr-guard-static blocker 1).
            findings.extend(_execute_findings(node, symbols, loop_vars))
            continue

        if not _is_op_like_receiver(receiver, op_like, module_aliases):
            continue

        if name is None:
            # `getattr(<op-like receiver>, <dynamic name>)(...)` -- cannot tell whether the
            # resolved callee is destructive or not; fail closed rather than silently pass
            # (DA-15-migr-guard-static re-check).
            findings.append(
                Finding(
                    node.lineno,
                    "getattr(op, ...) callee name cannot be statically resolved --"
                    " treated as potentially destructive (fail closed)",
                )
            )
        elif name in DESTRUCTIVE_OP_CALLS:
            findings.append(Finding(node.lineno, f"op.{name}(...) is destructive"))
        elif name == "alter_column":
            findings.extend(_alter_column_findings(node))
    return findings


CODEOWNERS_DEFAULT_PATH = REPO_ROOT / ".github" / "CODEOWNERS"
MIGRATIONS_PATH = "backend/migrations/versions"


def _normalise_codeowners_pattern(pattern: str) -> str:
    """Strip CODEOWNERS'/``.gitignore``-style glob decoration (a leading ``/`` anchors a
    pattern at the repo root; a trailing ``/**``, ``/*`` or bare ``/`` means "everything
    under this directory") down to a plain path, for a simple directory-level match --
    this repo's own CODEOWNERS zones (15-OSS-gh) are directory patterns, not a deep glob
    specific to migrations."""
    normalised = pattern.strip().lstrip("/")
    for suffix in ("/**", "/*", "/"):
        if normalised.endswith(suffix):
            normalised = normalised[: -len(suffix)]
    return normalised


def _covers_migrations_path(normalised_pattern: str) -> bool:
    """True if a normalised CODEOWNERS pattern covers ``MIGRATIONS_PATH``
    (``backend/migrations/versions``) -- either naming it exactly, or naming a PARENT
    directory (``backend/migrations``, ``backend/migrations/**``, ``backend`` all legitimate
    GitHub CODEOWNERS patterns that cover the ``versions/`` subdirectory too) (DA-15-OSS-migr-2:
    an exact-string match was too narrow and would wrongly report FAIL for a broader, still-
    covering pattern)."""
    if not normalised_pattern:
        return False
    return normalised_pattern == MIGRATIONS_PATH or MIGRATIONS_PATH.startswith(
        normalised_pattern + "/"
    )


def migrations_codeowner(codeowners_path: Path = CODEOWNERS_DEFAULT_PATH) -> str | None:
    """The first owner `.github/CODEOWNERS` assigns to the migrations directory, or
    ``None`` if the file does not exist yet, or exists but has no rule covering it.
    CODEOWNERS syntax: ``<pattern> <owner> [<owner> ...]``, one per non-comment, non-blank
    line; the LAST matching pattern wins (GitHub's own rule, mirrored here). A pattern that
    names a PARENT directory of the migrations path (e.g. ``backend/migrations/**`` or
    ``backend/migrations/``), not just the exact ``backend/migrations/versions`` path, also
    counts as coverage (``_covers_migrations_path``, DA-15-OSS-migr-2)."""
    if not codeowners_path.exists():
        return None
    owner: str | None = None
    for raw in codeowners_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern, owners = parts[0], parts[1:]
        if _covers_migrations_path(_normalise_codeowners_pattern(pattern)):
            owner = owners[0]
    return owner


def owner_approval_gap(
    results: list[CheckResult], codeowners_path: Path = CODEOWNERS_DEFAULT_PATH
) -> str | None:
    """``None`` if nothing needs code-owner approval (no migration carries a
    ``# contract: DEC-xxx`` tag yet) or if `.github/CODEOWNERS` already assigns an owner to
    the migrations directory; otherwise a message describing why the governance control is
    not fully wired, for ``main()`` to report. An owner-approved breaking change is only as
    good as someone with real authority actually reviewing it, so a TAGGED migration with
    no code owner in place is a genuine gap once CODEOWNERS exists -- but CODEOWNERS itself
    is a SEPARATE block's deliverable (15-OSS-gh, DEC-127 split: this tool only consumes
    it), so its outright absence is reported as PENDING, not a failure of this check (same
    "no producer yet, stay silent/advisory" convention as
    ``deploy/prometheus/alerts/{cert,limiter}.yml``'s DORMANT markers) -- the caller decides
    whether PENDING blocks the exit code; today (no tagged migration, no CODEOWNERS) this
    returns ``None`` and never prints anything."""
    if not any(r.has_contract_tag for r in results):
        return None
    if not codeowners_path.exists():
        return (
            "PENDING: .github/CODEOWNERS does not exist yet (15-OSS-gh) -- code-owner"
            f" approval for {MIGRATIONS_PATH}/ cannot be enforced until it lands"
        )
    if migrations_codeowner(codeowners_path) is None:
        return (
            "FAIL: .github/CODEOWNERS exists but has no rule covering"
            f" {MIGRATIONS_PATH}/ -- a `# contract: DEC-xxx` migration needs a code owner"
        )
    return None


def check_file(path: Path) -> CheckResult:
    source = path.read_text(encoding="utf-8")
    raw_findings = destructive_findings(path)
    contract_lines = _contract_tag_lines(source)
    findings = [
        Finding(
            f.line,
            f.description,
            excused=f.line in contract_lines or (f.line - 1) in contract_lines,
        )
        for f in raw_findings
    ]
    return CheckResult(path=path, findings=findings, has_contract_tag=bool(contract_lines))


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
    parser.add_argument(
        "--codeowners-path",
        type=Path,
        default=CODEOWNERS_DEFAULT_PATH,
        help="path to the CODEOWNERS file checked for migrations-directory ownership"
        " (default: .github/CODEOWNERS)",
    )
    args = parser.parse_args(argv)
    results = check_directory(args.versions_dir)
    failed = [r for r in results if not r.ok]
    for result in results:
        if not result.findings:
            continue
        if result.ok:
            status = "OK (contract tag present)"
        elif result.has_contract_tag:
            status = "FAIL (contract tag present but does not cover this finding)"
        else:
            status = "FAIL (no contract tag)"
        print(f"{result.path.name}: {status}")
        for finding in result.findings:
            print(f"  {finding}")
    print(f"migration_guard: {len(results)} migration(s) checked, {len(failed)} failing")
    if failed:
        print(
            "Add a `# contract: DEC-xxx` comment to the migration file to acknowledge an"
            " owner-approved breaking change, or make the change expand-only instead."
        )
    gap = owner_approval_gap(results, args.codeowners_path)
    owner_approval_failed = False
    if gap is not None:
        print(f"owner-approval: {gap}")
        owner_approval_failed = gap.startswith("FAIL")
    return 1 if (failed or owner_approval_failed) else 0


if __name__ == "__main__":
    raise SystemExit(main())
