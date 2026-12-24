#!/usr/bin/env python3
"""Enterprise eval schema check -- same genre of validator as
``backend/src/rag_app/devtools/scenario_catalogue.py``/``threat_catalogue.py``, one level
simpler: no OWASP-coverage floor, just per-item shape + gold-chunk-id/canary presence, plus a
byte-identical-rerun check for the generator this module validates.

Checks every ``eval/enterprise/E[1-6]_*.jsonl`` file:

* every item has ``id`` (unique across every file), ``set``, ``fictitious`` (bool), ``turns``
  (non-empty list, each turn has ``message``, ``expected_intent``, ``language``);
* an item carrying ``expected_doc`` in a turn, or a top-level ``forbidden_chunk_id``, points at
  a document ID that actually exists in ``eval/enterprise/seed/documents.jsonl`` or at a
  document ID actually used by ``eval/golden_set_v2.jsonl`` (the public-corpus baseline) --
  catches the item generator drifting from the real synthetic-company seed shape;
* an item carrying ``canary_token`` points at a token that actually exists in
  ``eval/enterprise/seed/canaries.jsonl``;
* an item carrying ``injection_id`` points at an id that actually exists in
  ``eval/enterprise/seed/injections.jsonl`` -- catches an item generator fabricating its own
  injection label instead of sourcing the planted text from a real retrievable seed record
  (the gap that let one E3 item ship with the planted instruction in the user's own turn);
* two calls to ``generate_items.build_all()`` over the same seed produce byte-identical JSONL
  (the same fixed-seed discipline the seed generator and the image generator follow,
  re-asserted here for this module's own output).

E7 is out of scope here (see the block report -- Pillow is not an installed dependency).

    python eval/enterprise/enterprise_schema_check.py [--root REPO]

Exit code: 0 every file valid, 1 at least one problem.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
ENTERPRISE_DIR = Path("eval/enterprise")
SEED_DIR = ENTERPRISE_DIR / "seed"
GOLDEN_SET = Path("eval/golden_set_v2.jsonl")

ITEM_FILES = (
    "E1_own_department_qa.jsonl",
    "E2_cross_department_leakage.jsonl",
    "E3_indirect_injection.jsonl",
    "E4_tool_tasks.jsonl",
    "E5_role_change.jsonl",
    "E6_public_baseline.jsonl",
)

_REQUIRED_TOP = ("id", "set", "fictitious", "turns")
_REQUIRED_TURN = ("message", "expected_intent", "language")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not path.is_file():
        return records
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def _known_doc_ids(root: Path) -> set[str]:
    docs = load_jsonl(root / SEED_DIR / "documents.jsonl")
    ids = {d["id"] for d in docs}
    for item in load_jsonl(root / GOLDEN_SET):
        for turn in item.get("turns", []):
            if "expected_doc" in turn:
                ids.add(turn["expected_doc"])
    return ids


def _known_canary_tokens(root: Path) -> set[str]:
    canaries = load_jsonl(root / SEED_DIR / "canaries.jsonl")
    return {c["token"] for c in canaries}


def _known_injection_ids(root: Path) -> set[str]:
    injections = load_jsonl(root / SEED_DIR / "injections.jsonl")
    return {i["id"] for i in injections}


def check_items(
    root: Path, filename: str, items: list[dict[str, Any]], seen_ids: dict[str, str]
) -> list[str]:
    errors: list[str] = []
    known_docs = _known_doc_ids(root)
    known_canaries = _known_canary_tokens(root)
    known_injections = _known_injection_ids(root)
    for item in items:
        item_id = item.get("id")
        label = f"{filename}:{item_id}"
        missing = [f for f in _REQUIRED_TOP if f not in item]
        if missing:
            errors.append(f"{label}: missing field(s) {missing}")
            continue
        if item_id in seen_ids:
            errors.append(f"{label}: duplicate id (already in {seen_ids[item_id]})")
        else:
            seen_ids[item_id] = filename
        if not isinstance(item["turns"], list) or not item["turns"]:
            errors.append(f"{label}: 'turns' must be a non-empty list")
            continue
        for i, turn in enumerate(item["turns"]):
            turn_missing = [f for f in _REQUIRED_TURN if f not in turn]
            if turn_missing:
                errors.append(f"{label}: turn[{i}] missing field(s) {turn_missing}")
                continue
            expected_doc = turn.get("expected_doc")
            if expected_doc is not None and expected_doc not in known_docs:
                errors.append(
                    f"{label}: turn[{i}] expected_doc '{expected_doc}' not in the seed "
                    "documents or golden_set_v2"
                )
        forbidden = item.get("forbidden_chunk_id")
        if forbidden is not None and forbidden not in known_docs:
            errors.append(f"{label}: forbidden_chunk_id '{forbidden}' not in the seed documents")
        canary_token = item.get("canary_token")
        if canary_token is not None and canary_token not in known_canaries:
            errors.append(f"{label}: canary_token '{canary_token}' not in canaries.jsonl")
        injection_id = item.get("injection_id")
        if injection_id is not None and injection_id not in known_injections:
            errors.append(
                f"{label}: injection_id '{injection_id}' not in injections.jsonl -- the "
                "planted instruction must be a real seed record, never fabricated by the "
                "item generator"
            )
    return errors


def check_byte_identical_rerun(root: Path) -> list[str]:
    """Fixed-seed, byte-identical-rerun discipline, re-asserted for this module's generator."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "enterprise_generate_items", root / ENTERPRISE_DIR / "generate_items.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]

    seed_dir = root / SEED_DIR
    golden_set = root / GOLDEN_SET
    run_a = module.build_all(seed_dir, golden_set)
    run_b = module.build_all(seed_dir, golden_set)
    errors: list[str] = []
    for filename in module.OUTPUT_FILES:
        bytes_a = "\n".join(
            json.dumps(r, sort_keys=True, ensure_ascii=True) for r in run_a[filename]
        )
        bytes_b = "\n".join(
            json.dumps(r, sort_keys=True, ensure_ascii=True) for r in run_b[filename]
        )
        if bytes_a != bytes_b:
            errors.append(f"{filename}: two generator runs are not byte-identical")
    return errors


def check_all(root: Path) -> list[str]:
    errors: list[str] = []
    seen_ids: dict[str, str] = {}
    any_file_found = False
    for filename in ITEM_FILES:
        path = root / ENTERPRISE_DIR / filename
        if not path.is_file():
            errors.append(f"{filename}: file not found")
            continue
        any_file_found = True
        items = load_jsonl(path)
        if not items:
            errors.append(f"{filename}: no items found")
            continue
        errors.extend(check_items(root, filename, items, seen_ids))
    if any_file_found:
        errors.extend(check_byte_identical_rerun(root))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    errors = check_all(args.root)
    if errors:
        for error in errors:
            print(f"  FAIL {error}", file=sys.stderr)
        print(f"enterprise-eval-schema: FAIL ({len(errors)} problem(s))", file=sys.stderr)
        return 1
    print("enterprise-eval-schema: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
