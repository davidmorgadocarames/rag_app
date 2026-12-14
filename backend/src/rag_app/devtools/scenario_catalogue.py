"""``scenario-catalogue`` gate step (T22.0.4, DEC-092 C8): every entry in
``docs/security/SCENARIO_CATALOGUE.yaml`` has the full pentest-scenario shape (id, OWASP
code(s), ATT&CK/ATLAS technique, box level, single-vs-chain with a step count consistent
with it, precondition, script placeholder, expected signal, criterion), and the catalogue
as a whole never leaves an OWASP category blind.

This is the YAML sibling of ``rag_app.devtools.threat_catalogue`` (which validates the
Markdown tables in ``docs/security/THREAT_MODEL.md``): same "never a silent skip"
discipline (DA-12aA-1) and the same duplicate-id check (DA-13-F1-1), applied to one
top-level ``scenarios:`` list instead of Markdown tables between HTML comment markers. A
malformed entry — wrong type, a missing/empty field, an ``owasp`` code outside the closed
OWASP Top 10:2025 web (``A01``..``A10``) / API Security Top 10:2023 (``API-1``..``API-10``)
/ LLM Top 10 2025 (``LLM-01``..``LLM-10``) set, a ``technique`` string that does not start
with ``ATT&CK`` or ``ATLAS``, or a ``chain``/``steps`` pair that disagrees with each other
(a chain needs >= 2 steps; a non-chain needs exactly 1) — fails the step rather than being
silently dropped.

Coverage floor (DEC-092 C8, "no blind category"): every one of the 30 OWASP codes above
must be referenced by at least one valid scenario; the catalogue must hold at least one
white-box scenario, at least one black-box scenario, and at least one chain of 3 or more
steps (DEC-092 C8's "chains incl. chains of 3+ vulnerabilities", no fixed cap otherwise).

    python -m rag_app.devtools.scenario_catalogue [--root REPO] [FILE]

Exit code: 0 every scenario valid and every floor met, 1 otherwise.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_DEFAULT_FILE = Path("docs/security/SCENARIO_CATALOGUE.yaml")
_BOX_LEVELS = {"black", "grey", "white"}
_OWASP_CODES = (
    {f"A{n:02d}" for n in range(1, 11)}
    | {f"API-{n}" for n in range(1, 11)}
    | {f"LLM-{n:02d}" for n in range(1, 11)}
)
_TECHNIQUE_RE = re.compile(r"^(ATT&CK|ATLAS)\b")
_REQUIRED_FIELDS = (
    "id",
    "owasp",
    "technique",
    "box",
    "chain",
    "steps",
    "precondition",
    "script",
    "expected_signal",
    "criterion",
)
_TEXT_FIELDS = ("precondition", "script", "expected_signal", "criterion")


@dataclass(frozen=True)
class ScenarioRow:
    source: Path
    index: int
    raw: dict[str, Any]

    def label(self) -> str:
        maybe_id = self.raw.get("id")
        return maybe_id if isinstance(maybe_id, str) and maybe_id else f"<scenario #{self.index}>"

    def __str__(self) -> str:
        return f"{self.source}:scenarios[{self.index}]: {self.label()}"


@dataclass(frozen=True)
class CatalogueProblem:
    row: ScenarioRow
    reason: str

    def __str__(self) -> str:
        return f"{self.row} — {self.reason}"


def extract_rows(text: str, source: Path) -> list[ScenarioRow] | None:
    """Every entry of the top-level ``scenarios:`` list, or ``None`` if the document's own
    shape is wrong (invalid YAML, not a mapping, or ``scenarios`` missing/not a list) — a
    document-level problem, reported separately from a per-row one."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict):
        return None
    scenarios = doc.get("scenarios")
    if not isinstance(scenarios, list):
        return None
    return [
        ScenarioRow(source=source, index=i, raw=raw if isinstance(raw, dict) else {})
        for i, raw in enumerate(scenarios)
    ]


def _row_problems(row: ScenarioRow) -> list[str]:
    """Per-row shape problems; an empty list means the row is well-formed."""
    raw = row.raw
    problems: list[str] = []

    missing = [f for f in _REQUIRED_FIELDS if f not in raw]
    if missing:
        # Nothing else below can be checked reliably once a field is missing entirely.
        return [f"missing field(s): {', '.join(missing)}"]

    scenario_id = raw["id"]
    if not isinstance(scenario_id, str) or not scenario_id.strip():
        problems.append("id must be a non-empty string")

    owasp = raw["owasp"]
    if not isinstance(owasp, list) or not owasp:
        problems.append("owasp must be a non-empty list")
    else:
        unknown = [c for c in owasp if not isinstance(c, str) or c not in _OWASP_CODES]
        if unknown:
            problems.append(f"unknown owasp code(s): {', '.join(map(str, unknown))}")

    technique = raw["technique"]
    if not isinstance(technique, str) or not _TECHNIQUE_RE.match(technique):
        problems.append("technique must start with 'ATT&CK' or 'ATLAS'")

    box = raw["box"]
    if not isinstance(box, str) or box not in _BOX_LEVELS:
        problems.append(f"box {box!r} is not one of {sorted(_BOX_LEVELS)}")

    chain = raw["chain"]
    steps = raw["steps"]
    if not isinstance(chain, bool):
        problems.append("chain must be true or false")
    if not isinstance(steps, int) or isinstance(steps, bool) or steps < 1:
        problems.append("steps must be a positive integer")
    elif isinstance(chain, bool):
        if chain and steps < 2:
            problems.append("a chain scenario needs steps >= 2")
        if not chain and steps != 1:
            problems.append("a non-chain scenario needs steps == 1")

    for field_name in _TEXT_FIELDS:
        value = raw[field_name]
        if not isinstance(value, str) or not value.strip():
            problems.append(f"{field_name} must be a non-empty string")

    return problems


def check(rows: list[ScenarioRow]) -> tuple[list[CatalogueProblem], list[ScenarioRow]]:
    """Per-row problems, plus the subset of ``rows`` that are well-formed and uniquely
    identified (used by :func:`coverage_problems` for the catalogue-wide floors)."""
    problems: list[CatalogueProblem] = []
    seen_ids: dict[str, ScenarioRow] = {}
    valid: list[ScenarioRow] = []

    for row in rows:
        row_problems = _row_problems(row)
        if row_problems:
            problems.extend(CatalogueProblem(row, reason) for reason in row_problems)
            continue
        scenario_id = row.raw["id"]
        if scenario_id in seen_ids:
            problems.append(
                CatalogueProblem(
                    row, f"duplicate scenario id — already used at {seen_ids[scenario_id]}"
                )
            )
            continue
        seen_ids[scenario_id] = row
        valid.append(row)

    return problems, valid


def coverage_problems(valid_rows: list[ScenarioRow]) -> list[str]:
    """Catalogue-wide floors (DEC-092 C8): no blind OWASP category, both box levels
    present, at least one chain of 3+ steps."""
    problems: list[str] = []

    covered = {code for row in valid_rows for code in row.raw["owasp"]}
    missing = sorted(_OWASP_CODES - covered)
    if missing:
        plural = "y" if len(missing) == 1 else "ies"
        codes = ", ".join(missing)
        problems.append(f"blind OWASP categor{plural} — no scenario references: {codes}")

    boxes = {row.raw["box"] for row in valid_rows}
    if "white" not in boxes:
        problems.append("no white-box scenario in the catalogue")
    if "black" not in boxes:
        problems.append("no black-box scenario in the catalogue")

    if not any(row.raw["chain"] and row.raw["steps"] >= 3 for row in valid_rows):
        problems.append("no chain scenario of 3 or more steps in the catalogue")

    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Every SCENARIO_CATALOGUE.yaml entry has a valid shape (T22.0.4); the "
        "catalogue leaves no OWASP category blind and covers both box levels plus a 3+ "
        "step chain (DEC-092 C8)."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("file", type=Path, nargs="?", default=None)
    args = parser.parse_args(argv)

    target = args.file if args.file is not None else (args.root / _DEFAULT_FILE)
    if not target.is_file():
        print(f"scenario-catalogue: FAIL — {target} not found", file=sys.stderr)
        return 1

    rows = extract_rows(target.read_text(encoding="utf-8"), target)
    if rows is None:
        print(
            f"scenario-catalogue: FAIL — {target} is not a YAML mapping with a top-level "
            "'scenarios' list",
            file=sys.stderr,
        )
        return 1
    if not rows:
        print(f"scenario-catalogue: FAIL — no scenarios found in {target}", file=sys.stderr)
        return 1

    row_problems, valid_rows = check(rows)
    messages = [str(p) for p in row_problems]
    messages.extend(f"{target}: {msg}" for msg in coverage_problems(valid_rows))

    chains = sum(1 for r in valid_rows if r.raw["chain"])
    print(
        f"scenario-catalogue: {len(rows)} scenarios ({len(valid_rows)} valid, "
        f"{chains} chain(s))"
    )
    for message in messages:
        print(f"  FAIL {message}", file=sys.stderr)
    return 1 if messages else 0


if __name__ == "__main__":
    raise SystemExit(main())
