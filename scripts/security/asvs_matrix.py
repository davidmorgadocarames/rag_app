#!/usr/bin/env python3
"""Regenerate ``docs/security/ASVS_L2_MATRIX.md`` from the official OWASP ASVS 5.0.0
machine-readable release file plus a hand-maintained mapping (T22.2b.2 leaf-level pass,
block ``22-asvs-leaf``).

Inputs (never hand-edited into the generated Markdown -- edit these instead and re-run):

- ``docs/security/asvs/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json``
  -- the official OWASP/ASVS GitHub release artefact (``v5.0.0_release``), redistributed
  unmodified under its own CC BY-SA 4.0 licence (see ``docs/security/asvs/SOURCE.md``).
- ``docs/security/asvs/mapping.yaml`` -- the hand-maintained SecRAG control evidence for
  every requirement at Level <= 2.

This script is the single source of truth for the generated file's content; it fails loudly
(non-zero exit, no partial write) rather than silently when the two inputs disagree -- an
ASVS requirement ID with no mapping entry, or a mapping entry for an ID the official file does
not contain (an invented ID), are both treated as errors, never dropped silently.

Usage::

    python scripts/security/asvs_matrix.py [--check]

``--check`` (used by a future CI step) regenerates into memory and exits 1 if the committed
file on disk differs, without writing -- so a hand-edit of the generated Markdown that drifts
from its own inputs is caught, not silently kept.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ASVS_DIR = REPO_ROOT / "docs" / "security" / "asvs"
OFFICIAL_FILE = ASVS_DIR / "OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"
MAPPING_FILE = ASVS_DIR / "mapping.yaml"
OUTPUT_FILE = REPO_ROOT / "docs" / "security" / "ASVS_L2_MATRIX.md"

STATUS_VALUES = ("met", "partial", "not met", "untested", "n/a")
APPLIES_VALUES = ("yes", "n/a")

CHAPTER_ORDER = [f"V{i}" for i in range(1, 18)]


def load_official_requirements() -> list[dict[str, Any]]:
    data = json.loads(OFFICIAL_FILE.read_text(encoding="utf-8"))
    reqs = [r for r in data["requirements"] if r["L"] in ("1", "2")]
    reqs.sort(key=lambda r: _sort_key(r["req_id"]))
    return reqs


def _sort_key(req_id: str) -> tuple[int, ...]:
    chapter, *rest = req_id[1:].split(".")
    return (int(chapter), *(int(p) for p in rest))


def load_mapping() -> dict[str, dict[str, Any]]:
    raw = yaml.safe_load(MAPPING_FILE.read_text(encoding="utf-8")) or {}
    return raw


def validate(requirements: list[dict[str, Any]], mapping: dict[str, dict[str, Any]]) -> None:
    official_ids = {r["req_id"] for r in requirements}
    mapped_ids = set(mapping.keys())
    invented = sorted(mapped_ids - official_ids)
    missing = sorted(official_ids - mapped_ids)
    errors = []
    if invented:
        errors.append(f"mapping.yaml has {len(invented)} id(s) not in the official ASVS <=L2 set: {invented}")
    if missing:
        errors.append(f"mapping.yaml is missing {len(missing)} official ASVS <=L2 id(s): {missing}")
    for rid, entry in mapping.items():
        if entry.get("applies") not in APPLIES_VALUES:
            errors.append(f"{rid}: applies must be one of {APPLIES_VALUES}, got {entry.get('applies')!r}")
        if entry.get("status") not in STATUS_VALUES:
            errors.append(f"{rid}: status must be one of {STATUS_VALUES}, got {entry.get('status')!r}")
    if errors:
        raise SystemExit("asvs_matrix.py: validation failed:\n- " + "\n- ".join(errors))


def build_markdown(requirements: list[dict[str, Any]], mapping: dict[str, dict[str, Any]]) -> str:
    by_chapter: "OrderedDict[str, list[dict[str, Any]]]" = OrderedDict()
    chapter_names: dict[str, str] = {}
    for r in requirements:
        by_chapter.setdefault(r["chapter_id"], []).append(r)
        chapter_names[r["chapter_id"]] = r["chapter_name"]

    counts: dict[str, dict[str, int]] = {}
    for cid, reqs in by_chapter.items():
        c = {"met": 0, "partial": 0, "not met": 0, "untested": 0, "n/a": 0}
        for r in reqs:
            c[mapping[r["req_id"]]["status"]] += 1
        counts[cid] = c

    totals = {"met": 0, "partial": 0, "not met": 0, "untested": 0, "n/a": 0}
    for c in counts.values():
        for k in totals:
            totals[k] += c[k]
    total_rows = sum(totals.values())

    lines: list[str] = []
    lines.append("# ASVS 5.0 Level 2 matrix, leaf level (T22.2b.2 / block 22-asvs-leaf)")
    lines.append("")
    lines.append(
        "> **Generated file -- do not hand-edit.** Produced by `scripts/security/asvs_matrix.py` "
        "from the official `docs/security/asvs/OWASP_Application_Security_Verification_Standard_"
        "5.0.0_en.flat.json` release file (OWASP ASVS 5.0.0, `v5.0.0_release`, 2025-05-30, "
        "CC BY-SA 4.0 -- see `docs/security/asvs/SOURCE.md`) and the hand-maintained "
        "`docs/security/asvs/mapping.yaml`. To change a row's content, edit `mapping.yaml` and "
        "re-run the generator; a direct edit here is overwritten on the next run."
    )
    lines.append(">")
    lines.append(
        "> **Attribution.** OWASP Application Security Verification Standard, version 5.0.0, "
        "© The OWASP Foundation, "
        "https://owasp.org/www-project-application-security-verification-standard/ -- "
        "licensed CC BY-SA 4.0; this document is a derivative work under the same licence."
    )
    lines.append(">")
    lines.append(
        "> **Scope: every ASVS Level <= 2 requirement** (`L` in `{1, 2}` in the official file), "
        f"{total_rows} rows across all 17 chapters -- not a chapter/section summary. "
        "Requirement IDs and texts are the official 5.0.0 wording verbatim (paraphrase-free); "
        "no ID is invented."
    )
    lines.append(">")
    lines.append(
        "> **Columns.** ID · Requirement (official text) · Applies (yes / n/a + reason) · "
        "Control (where this is met, partially met, or why it does not apply -- every code "
        "citation verified with `git grep` against this worktree, not memory) · Test (pytest "
        "id, WSTG id, or tool) · Status (`met` / `partial` / `not met` / `untested` / `n/a`) · Note."
    )
    lines.append(">")
    lines.append(
        "> **Status convention** (see `mapping.yaml`'s own header for the full rule): `met` "
        "requires an existing, named automated test that already asserts the property in CI; "
        "`untested` means a real control was identified by reading the code but no round/test "
        "has proven it yet; `not met` is a real gap (listed under \"Gaps\" below, filed as DEBT "
        "proposals); `partial` is a control with a documented limitation; `n/a` always carries "
        "a concrete reason (technology not used, or the owning feature is dormant/unmerged)."
    )
    lines.append("")
    lines.append("## Coverage summary")
    lines.append("")
    lines.append("| Chapter | Rows | Met | Partial | Not met | Untested | N/A |")
    lines.append("|---|---|---|---|---|---|---|")
    for cid in CHAPTER_ORDER:
        if cid not in by_chapter:
            continue
        c = counts[cid]
        rows = len(by_chapter[cid])
        lines.append(
            f"| {cid} {chapter_names[cid]} | {rows} | {c['met']} | {c['partial']} | "
            f"{c['not met']} | {c['untested']} | {c['n/a']} |"
        )
    lines.append(
        f"| **Total** | **{total_rows}** | **{totals['met']}** | **{totals['partial']}** | "
        f"**{totals['not met']}** | **{totals['untested']}** | **{totals['n/a']}** |"
    )
    lines.append("")

    not_met = [r for r in requirements if mapping[r["req_id"]]["status"] == "not met"]
    if not_met:
        lines.append("## Gaps (`not met` -- filed as DEBT proposals, see the block report)")
        lines.append("")
        for r in not_met:
            rid = r["req_id"]
            entry = mapping[rid]
            lines.append(f"- **{rid}** ({r['chapter_id']} {r['section_name']}): {entry['control']}")
            if entry.get("note"):
                lines.append(f"  - {entry['note']}")
        lines.append("")

    lines.append("---")
    lines.append("")

    for cid in CHAPTER_ORDER:
        if cid not in by_chapter:
            continue
        lines.append(f"## {cid} -- {chapter_names[cid]}")
        lines.append("")
        lines.append("| ID | Requirement | Applies | Control | Test | Status | Note |")
        lines.append("|---|---|---|---|---|---|---|")
        for r in by_chapter[cid]:
            rid = r["req_id"]
            entry = mapping[rid]
            req_text = r["req_description"].replace("|", "\\|").replace("\n", " ")
            control = entry["control"].replace("|", "\\|")
            test = entry["test"].replace("|", "\\|")
            note = (entry.get("note") or "-").replace("|", "\\|")
            applies = entry["applies"]
            lines.append(f"| {rid} | {req_text} | {applies} | {control} | {test} | {entry['status']} | {note} |")
        lines.append("")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="exit 1 if the generated file would change")
    args = parser.parse_args(argv)

    requirements = load_official_requirements()
    mapping = load_mapping()
    validate(requirements, mapping)
    markdown = build_markdown(requirements, mapping)

    if args.check:
        current = OUTPUT_FILE.read_text(encoding="utf-8") if OUTPUT_FILE.exists() else ""
        if current != markdown:
            print("asvs_matrix.py --check: docs/security/ASVS_L2_MATRIX.md is stale", file=sys.stderr)
            return 1
        print("asvs_matrix.py --check: up to date")
        return 0

    OUTPUT_FILE.write_text(markdown, encoding="utf-8")
    print(f"wrote {OUTPUT_FILE} ({len(requirements)} requirements)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
