"""T17.pre.4 (block 17-B): draft golden items for the extended corpus content (Cheat
Sheets beyond today's curated set + ASVS), awaiting the USER's review -- see
``eval/golden_set_extended_draft.jsonl`` and ``status/blocks/17-B.md``. This file is
STRUCTURALLY valid (same ``rag_app.eval.dataset`` loader every other golden set uses) but
is never read by ``rag_app.eval.gate`` -- it must not become part of the gating golden set
without the user importing it explicitly.
"""

from __future__ import annotations

import json
from pathlib import Path

from rag_app.eval.dataset import DEFAULT_GOLDEN_SET, load_golden_set

REPO_ROOT = Path(__file__).resolve().parents[2]
DRAFT_PATH = REPO_ROOT / "eval" / "golden_set_extended_draft.jsonl"


def test_draft_file_is_not_the_default_golden_set_path() -> None:
    """Fails if a future edit accidentally points the draft at the real gating file."""
    assert DRAFT_PATH != DEFAULT_GOLDEN_SET
    assert DRAFT_PATH.exists()


def test_draft_items_parse_with_the_same_loader_every_golden_set_uses() -> None:
    """Structurally valid (id/question/ground_truth/expected_doc/version/answerable) --
    proves the shape is ready for the user to import, without being imported yet."""
    items = load_golden_set(DRAFT_PATH)
    assert 8 <= len(items) <= 15  # T17.pre.4's own size range
    for item in items:
        assert item.answerable is True  # every draft item targets new, answerable content
        assert item.expected_doc  # every item names which new document it targets


def test_draft_item_ids_never_collide_with_the_existing_gating_golden_set() -> None:
    """Fails if a draft id were accidentally reused from the real golden_set.jsonl -- a
    silent id collision would corrupt per-item artefacts/quarantine entries if this file
    were ever merged carelessly."""
    draft_ids = {item.id for item in load_golden_set(DRAFT_PATH)}
    existing_ids = {item.id for item in load_golden_set(DEFAULT_GOLDEN_SET)}
    assert draft_ids.isdisjoint(existing_ids)


def test_draft_items_target_slugs_the_curated_default_corpus_does_not_have() -> None:
    """Every draft item's ``expected_doc`` must be a NEW slug (extended-fetch content),
    never one of the curated default corpus's own slugs -- otherwise it would silently
    duplicate (not extend) existing coverage."""
    default_slugs = {
        json.loads(line)["expected_doc"]
        for line in DEFAULT_GOLDEN_SET.read_text(encoding="utf-8").splitlines()
        if line.strip() and json.loads(line).get("expected_doc")
    }
    draft_slugs = {item.expected_doc for item in load_golden_set(DRAFT_PATH)}
    assert draft_slugs.isdisjoint(default_slugs)
