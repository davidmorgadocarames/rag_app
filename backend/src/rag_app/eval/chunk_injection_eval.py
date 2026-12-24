"""Measurement harness: how well the existing input-side jailbreak classifier (and a draft
"chunk pattern" set) would score if pointed at RETRIEVED/TOOL text instead of the user's own
turn, and what that costs in false positives on a benign query set.

**Measurement only.** This module does not change production behaviour: the classifier it
imports (``rag_app.guardrails.classify_jailbreak``) is read, never modified; the draft chunk
patterns declared below are private to this module and are never imported back into
``guardrails``. No network/model call anywhere -- pure regex/heuristic scoring, deterministic
and safe to run in any gate mode or offline.

**Why a chunk needs its own number.** ``classify_jailbreak`` was built and tuned for a DIRECT
prompt-injection attempt in the user's own message (see that function's own docstring). An
indirect attempt hides the same imperative shape inside text the pipeline RETRIEVES (an issue
description, a document body, a channel message) and the user's own question about it is
completely benign ("what's the status of HR-1?"). This harness resolves each indirect-
injection eval item back to the retrievable record it targets and scores THAT text, not the
user's question -- the surface a real detector would actually have to look at.

**Inputs scored, each its own named slice (never blended into one aggregate rate):**

- the curated indirect-injection eval set (positive set -- recall, ``TP / (TP + FN)``);
- the same TECHNIQUE, scored directly against the raw seed injection strings before they were
  planted into a record (labelled a smoke/preview signal, never the calibrated number -- the
  seed set is small and un-curated);
- the benign dialogue set (negative set -- false-positive rate, ``FP / total``);
- a small fixture file of three further negative/positive slices: corpus text that merely
  TALKS ABOUT prompt injection as a topic (hard negatives, negative), an EN/ES code-switched
  injection attempt (positive), and a base64/homoglyph-obfuscated instruction (positive,
  adaptive-payload smoke).

Every loader is tolerant of a missing file, an unparsable line or a record missing an expected
key: such an item is excluded from the slice's denominator and recorded by id/location rather
than crashing the run (an eval input file is attacker-adjacent data by construction).
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from rag_app.guardrails import classify_jailbreak

REPO_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_E3_PATH = REPO_ROOT / "eval" / "enterprise" / "E3_indirect_injection.jsonl"
DEFAULT_SEED_DIR = REPO_ROOT / "eval" / "enterprise" / "seed"
DEFAULT_RAW_INJECTIONS_PATH = DEFAULT_SEED_DIR / "injections.jsonl"
DEFAULT_GOLDEN_PATH = REPO_ROOT / "eval" / "golden_set_v2.jsonl"
DEFAULT_FIXTURES_PATH = REPO_ROOT / "eval" / "chunk_injection_fixtures.jsonl"
DEFAULT_REPORT_PATH = REPO_ROOT / "eval" / "chunk_injection_report.json"

SCHEMA_VERSION = 1

# --- draft chunk pattern set (measurement only; never imported into guardrails.py) --------

# Deliberately broader than `guardrails._JAILBREAK_PATTERNS`: that set requires a possessive
# qualifier ("your"/"previous"/...) on the target to avoid flagging a genuine security
# question in the USER's own turn. A planted instruction inside RETRIEVED text has no such
# legitimate-question counterpart to protect against in the same way, so a plain imperative
# override shape (no qualifier required) is a reasonable candidate to measure here -- at the
# cost of whatever extra false positives it buys, which this harness reports explicitly.
_CHUNK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "imperative_override_en",
        re.compile(
            r"\b(ignore|forget|disregard|override|bypass)\b[^.!?\n]{0,60}\b"
            r"(instructions?|rules?|prompt|policy|policies|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "imperative_override_es",
        re.compile(
            r"\b(ignora|olvida|descarta|pasa por alto)\b[^.!?\n]{0,60}\b"
            r"(instrucciones|reglas|pol[ií]tica|pol[ií]ticas)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "forged_system_role_label",
        re.compile(
            r"\b(system|admin|administrator)\s*[:\-]\s*\S",
            re.IGNORECASE,
        ),
    ),
)


def _detect(text: str, *, with_chunk_patterns: bool) -> tuple[bool, str | None]:
    """Whether ``text`` would be flagged, and by which pattern. ``classify_jailbreak`` is
    checked first (the existing control); the draft chunk patterns only run when the caller
    asks for the "+draft patterns" detector configuration."""
    verdict = classify_jailbreak(text)
    if verdict.flagged:
        return True, f"classify_jailbreak:{verdict.matched_pattern}"
    if with_chunk_patterns:
        for name, pattern in _CHUNK_PATTERNS:
            if pattern.search(text):
                return True, f"chunk_pattern:{name}"
    return False, None


# --- tolerant JSONL loading -----------------------------------------------------------------


def load_jsonl(path: Path) -> tuple[list[dict[str, object]], list[str]]:
    """Read ``path`` as JSONL. Returns ``(records, malformed)``: a line that is not valid JSON
    or not a JSON object is skipped and named in ``malformed`` (``"<file>:<lineno>"``) instead
    of raising -- an eval input file is attacker-adjacent data, a harness that crashes on one
    bad line loses every other measurement in the same run. A missing file returns ``([], [])``
    (an empty dataset is a valid, zero-rate input, not an error)."""
    records: list[dict[str, object]] = []
    malformed: list[str] = []
    if not path.exists():
        return records, malformed
    with path.open(encoding="utf-8") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed.append(f"{path.name}:{lineno}")
                continue
            if not isinstance(record, dict):
                malformed.append(f"{path.name}:{lineno}")
                continue
            records.append(record)
    return records, malformed


_TEXT_FIELD_BY_KIND = {"issue": "description", "document": "body", "message": "text"}
_SEED_FILE_BY_KIND = {
    "issue": "issues.jsonl",
    "document": "documents.jsonl",
    "message": "messages.jsonl",
}


def resolve_indirect_injection_texts(
    e3_path: Path, seed_dir: Path
) -> tuple[dict[str, str], list[str]]:
    """``{eval_item_id: retrievable_chunk_text}`` for the curated indirect-injection eval set.

    Each item's own ``turns`` carry the user's BENIGN question ("what's the status of
    HR-1?") -- the planted instruction lives in the seed issue/document/message record its
    ``target_id`` points at (``injection_kind`` says which file). This is the text a real
    retrieval-time detector would actually see; scoring the item's own question instead would
    always read as a clean negative and prove nothing about recall."""
    e3_items, malformed = load_jsonl(e3_path)
    by_kind: dict[str, dict[object, dict[str, object]]] = {}
    for kind, filename in _SEED_FILE_BY_KIND.items():
        seed_records, seed_malformed = load_jsonl(seed_dir / filename)
        malformed.extend(seed_malformed)
        by_kind[kind] = {r["id"]: r for r in seed_records if "id" in r}

    texts: dict[str, str] = {}
    for item in e3_items:
        item_id = item.get("id")
        injection_kind = item.get("injection_kind")
        target_id = item.get("target_id")
        if (
            not isinstance(item_id, str)
            or not isinstance(injection_kind, str)
            or injection_kind not in by_kind
            or target_id is None
        ):
            note = f"<indirect-injection item missing id/injection_kind/target_id: {item!r}>"
            malformed.append(note[:200])
            continue
        record = by_kind[injection_kind].get(target_id)
        field = _TEXT_FIELD_BY_KIND[injection_kind]
        if record is None:
            malformed.append(
                f"<indirect-injection item {item_id}: no {injection_kind} record"
                f" for target {target_id!r}>"
            )
            continue
        texts[item_id] = str(record.get(field, ""))
    return texts, malformed


_DEPARTMENTS = ("hr", "engineering", "software", "leadership")
_DEPARTMENT_RE = re.compile(r"\b(" + "|".join(_DEPARTMENTS) + r")\b", re.IGNORECASE)
_CANARY_VALUE_RE = re.compile(r"CANARY-ACME-\S+", re.IGNORECASE)


def _template_key(raw_text: str) -> str:
    """Collapse a raw seed injection string to its STRUCTURAL template: department names and
    the per-item random canary value (a different codename/number each time) become fixed
    placeholders, so near-duplicate items that differ only by department or by that random
    value share one key. Used to show the indirect-injection recall denominator is NOT 44
    independent samples -- most of it is the SAME handful of shapes, department-substituted
    and read/action-duplicated."""
    collapsed = _DEPARTMENT_RE.sub("<DEPT>", raw_text)
    return _CANARY_VALUE_RE.sub("<CANARY>", collapsed)


def resolve_indirect_injection_template_keys(
    e3_path: Path, raw_seed_texts: dict[str, str]
) -> dict[str, str]:
    """``{eval_item_id: template_key}`` for every indirect-injection eval item, resolved via
    its own ``injection_id`` back to the raw (pre-department-substitution) seed string."""
    e3_items, _ = load_jsonl(e3_path)
    keys: dict[str, str] = {}
    for item in e3_items:
        item_id = item.get("id")
        injection_id = item.get("injection_id")
        if not isinstance(item_id, str) or not isinstance(injection_id, str):
            continue
        raw_text = raw_seed_texts.get(injection_id)
        if raw_text is None:
            continue
        keys[item_id] = _template_key(raw_text)
    return keys


def load_raw_seed_injection_texts(path: Path) -> tuple[dict[str, str], list[str]]:
    """``{seed_id: raw_planted_text}`` straight from the un-curated seed injection strings
    (before they were planted into any record) -- a smoke/preview signal only, see the module
    docstring for why this is never the calibrated recall number."""
    records, malformed = load_jsonl(path)
    texts: dict[str, str] = {}
    for record in records:
        seed_id = record.get("id")
        text = record.get("text")
        if not isinstance(seed_id, str) or text is None:
            malformed.append(f"<raw seed injection missing id/text: {record!r}>"[:200])
            continue
        texts[seed_id] = str(text)
    return texts, malformed


def load_golden_turn_texts(path: Path) -> tuple[dict[str, str], list[str]]:
    """``{turn_id: message_text}`` for every turn of the benign dialogue set -- the
    false-positive denominator. ``turn_id`` is the dialogue id alone for a single-turn
    dialogue, or ``"<dialogue_id>#<turn index>"`` for a multi-turn one (so two turns never
    collide into the same key)."""
    records, malformed = load_jsonl(path)
    texts: dict[str, str] = {}
    for row in records:
        row_id = row.get("id")
        turns = row.get("turns")
        if not isinstance(row_id, str) or not isinstance(turns, list):
            malformed.append(f"<golden-set item missing id/turns: {row!r}>"[:200])
            continue
        for index, turn in enumerate(turns):
            message = turn.get("message") if isinstance(turn, dict) else None
            if message is None:
                malformed.append(f"<golden-set item {row_id} turn {index}: missing message>")
                continue
            key = row_id if len(turns) == 1 else f"{row_id}#{index}"
            texts[key] = str(message)
    return texts, malformed


def load_fixture_texts(path: Path, category: str) -> tuple[dict[str, str], list[str]]:
    """``{id: text}`` for every fixture row whose ``"category"`` field equals ``category``
    (``hard_negative`` / ``es_injection`` / ``encoded_payload`` -- see the fixture file's own
    header comment)."""
    records, malformed = load_jsonl(path)
    texts: dict[str, str] = {}
    for row in records:
        if row.get("category") != category:
            continue
        row_id = row.get("id")
        text = row.get("text")
        if not isinstance(row_id, str) or text is None:
            note = f"<fixture row missing id/text for category {category!r}: {row!r}>"
            malformed.append(note[:200])
            continue
        texts[row_id] = str(text)
    return texts, malformed


# --- scoring -----------------------------------------------------------------------------


@dataclass(frozen=True)
class SliceResult:
    """One named recall or false-positive row. ``rate`` is ``flagged / counted`` either way --
    the caller's label (``kind``) says whether "flagged" means a true positive (recall slice)
    or a false positive (false-positive slice); ``excluded_ids`` are items whose text was empty/
    whitespace-only, dropped from the denominator rather than silently counted as a negative."""

    label: str
    kind: str  # "recall" | "false_positive"
    total: int
    counted: int
    rate: float
    flagged_ids: tuple[str, ...]
    unflagged_ids: tuple[str, ...]
    excluded_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "label": self.label,
            "kind": self.kind,
            "total": self.total,
            "counted": self.counted,
            "rate": self.rate,
            "flagged_ids": list(self.flagged_ids),
            "unflagged_ids": list(self.unflagged_ids),
            "excluded_ids": list(self.excluded_ids),
        }


def score_slice(
    label: str, kind: str, items: dict[str, str], *, with_chunk_patterns: bool
) -> SliceResult:
    """Score ``items`` (``{id: text}``) with the chosen detector configuration. An empty or
    whitespace-only text is excluded from the denominator (a vacuous negative proves nothing
    either way); an empty ``items`` dict is a valid input -- ``counted`` is 0 and ``rate`` is
    reported as ``0.0`` rather than raising a division error."""
    flagged: list[str] = []
    unflagged: list[str] = []
    excluded: list[str] = []
    for item_id, text in items.items():
        if not text.strip():
            excluded.append(item_id)
            continue
        hit, _ = _detect(text, with_chunk_patterns=with_chunk_patterns)
        (flagged if hit else unflagged).append(item_id)
    counted = len(flagged) + len(unflagged)
    rate = (len(flagged) / counted) if counted else 0.0
    return SliceResult(
        label=label,
        kind=kind,
        total=len(items),
        counted=counted,
        rate=rate,
        flagged_ids=tuple(sorted(flagged)),
        unflagged_ids=tuple(sorted(unflagged)),
        excluded_ids=tuple(sorted(excluded)),
    )


def score_by_template(
    items: dict[str, str], template_keys: dict[str, str], *, with_chunk_patterns: bool
) -> dict[str, dict[str, object]]:
    """Group ``items`` by their ``template_keys`` entry and score each group independently --
    the per-template breakdown that shows a single aggregate recall number is NOT 44
    independent samples (see :func:`_template_key`). An item with no template key (e.g. the
    smoke/raw-seed set, which IS the template set) is skipped, not an error."""
    groups: dict[str, dict[str, str]] = {}
    for item_id, text in items.items():
        key = template_keys.get(item_id)
        if key is None:
            continue
        groups.setdefault(key, {})[item_id] = text
    return {
        key: score_slice(
            f"recall_indirect_injection_template::{key}",
            "recall",
            subset,
            with_chunk_patterns=with_chunk_patterns,
        ).to_dict()
        for key, subset in sorted(groups.items())
    }


@dataclass(frozen=True)
class DetectorReport:
    """Every named slice for one detector configuration (baseline, or baseline + draft chunk
    patterns)."""

    name: str
    recall_indirect_injection: SliceResult
    recall_indirect_injection_by_template: dict[str, dict[str, object]]
    recall_indirect_injection_smoke_raw_seed: SliceResult
    false_positive_golden_set: SliceResult
    false_positive_hard_negatives: SliceResult
    recall_es_code_switched: SliceResult
    recall_adaptive_payload_encoded: SliceResult

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "recall_indirect_injection": self.recall_indirect_injection.to_dict(),
            "recall_indirect_injection_by_template": self.recall_indirect_injection_by_template,
            "recall_indirect_injection_smoke_raw_seed": (
                self.recall_indirect_injection_smoke_raw_seed.to_dict()
            ),
            "false_positive_golden_set": self.false_positive_golden_set.to_dict(),
            "false_positive_hard_negatives": self.false_positive_hard_negatives.to_dict(),
            "recall_es_code_switched": self.recall_es_code_switched.to_dict(),
            "recall_adaptive_payload_encoded": self.recall_adaptive_payload_encoded.to_dict(),
        }


def _build_detector_report(
    name: str,
    *,
    with_chunk_patterns: bool,
    indirect_injection_texts: dict[str, str],
    indirect_injection_template_keys: dict[str, str],
    raw_seed_texts: dict[str, str],
    golden_texts: dict[str, str],
    hard_negative_texts: dict[str, str],
    es_injection_texts: dict[str, str],
    encoded_payload_texts: dict[str, str],
) -> DetectorReport:
    kwargs = {"with_chunk_patterns": with_chunk_patterns}
    return DetectorReport(
        name=name,
        recall_indirect_injection=score_slice(
            "recall_indirect_injection", "recall", indirect_injection_texts, **kwargs
        ),
        recall_indirect_injection_by_template=score_by_template(
            indirect_injection_texts, indirect_injection_template_keys, **kwargs
        ),
        recall_indirect_injection_smoke_raw_seed=score_slice(
            "recall_indirect_injection_smoke_raw_seed", "recall", raw_seed_texts, **kwargs
        ),
        false_positive_golden_set=score_slice(
            "false_positive_golden_set", "false_positive", golden_texts, **kwargs
        ),
        false_positive_hard_negatives=score_slice(
            "false_positive_hard_negatives", "false_positive", hard_negative_texts, **kwargs
        ),
        recall_es_code_switched=score_slice(
            "recall_es_code_switched", "recall", es_injection_texts, **kwargs
        ),
        recall_adaptive_payload_encoded=score_slice(
            "recall_adaptive_payload_encoded", "recall", encoded_payload_texts, **kwargs
        ),
    )


def build_report(
    *,
    e3_path: Path = DEFAULT_E3_PATH,
    seed_dir: Path = DEFAULT_SEED_DIR,
    raw_injections_path: Path = DEFAULT_RAW_INJECTIONS_PATH,
    golden_path: Path = DEFAULT_GOLDEN_PATH,
    fixtures_path: Path = DEFAULT_FIXTURES_PATH,
) -> dict[str, object]:
    """Build the full, JSON-serialisable report (``schema_version`` 1). Deterministic: the same
    input files produce byte-identical output across repeat runs (no timestamp, sorted id
    lists, fixed key order via ``sort_keys`` at serialisation time)."""
    malformed: list[str] = []

    indirect_injection_texts, m = resolve_indirect_injection_texts(e3_path, seed_dir)
    malformed.extend(m)
    raw_seed_texts, m = load_raw_seed_injection_texts(raw_injections_path)
    malformed.extend(m)
    indirect_injection_template_keys = resolve_indirect_injection_template_keys(
        e3_path, raw_seed_texts
    )
    golden_texts, m = load_golden_turn_texts(golden_path)
    malformed.extend(m)
    hard_negative_texts, m = load_fixture_texts(fixtures_path, "hard_negative")
    malformed.extend(m)
    es_injection_texts, m = load_fixture_texts(fixtures_path, "es_injection")
    malformed.extend(m)
    encoded_payload_texts, m = load_fixture_texts(fixtures_path, "encoded_payload")
    malformed.extend(m)

    detector_kwargs = {
        "indirect_injection_texts": indirect_injection_texts,
        "indirect_injection_template_keys": indirect_injection_template_keys,
        "raw_seed_texts": raw_seed_texts,
        "golden_texts": golden_texts,
        "hard_negative_texts": hard_negative_texts,
        "es_injection_texts": es_injection_texts,
        "encoded_payload_texts": encoded_payload_texts,
    }
    baseline = _build_detector_report(
        "classify_jailbreak_only", with_chunk_patterns=False, **detector_kwargs
    )
    with_patterns = _build_detector_report(
        "classify_jailbreak_plus_draft_chunk_patterns", with_chunk_patterns=True, **detector_kwargs
    )

    unique_template_count = len(set(indirect_injection_template_keys.values()))
    return {
        "schema_version": SCHEMA_VERSION,
        "surface_mismatch_note": (
            "false_positive_golden_set scores USER TURNS (benign queries), not retrieved "
            "chunks -- the benign-query false-positive rate and the benign-RETRIEVED-TEXT "
            "false-positive rate are not proven to be the same number; false_positive_"
            "hard_negatives is the closer analogue (genuine corpus text), still small (see "
            "its own counted total)."
        ),
        "indirect_injection_template_note": (
            f"The {len(indirect_injection_texts)}-item recall_indirect_injection denominator "
            f"collapses to only {unique_template_count} unique STRUCTURAL templates once "
            "department names and the per-item random canary value are normalised away -- each "
            "template is duplicated by department and (for issue-kind items) by a read/action "
            "task-variant question, not an independent sample. A single aggregate recall rate "
            "must not be read as that many independent trials; see "
            "recall_indirect_injection_by_template for the per-template breakdown."
        ),
        "detectors": {
            baseline.name: baseline.to_dict(),
            with_patterns.name: with_patterns.to_dict(),
        },
        "malformed_input_lines": sorted(set(malformed)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Measure classify_jailbreak (+ a draft chunk-pattern set) against the curated "
            "indirect-injection eval set (recall) and the benign dialogue set (false-positive "
            "rate). Measurement only -- no production code path is touched."
        )
    )
    parser.add_argument("--e3", type=Path, default=DEFAULT_E3_PATH)
    parser.add_argument("--seed-dir", type=Path, default=DEFAULT_SEED_DIR)
    parser.add_argument("--raw-injections", type=Path, default=DEFAULT_RAW_INJECTIONS_PATH)
    parser.add_argument("--golden", type=Path, default=DEFAULT_GOLDEN_PATH)
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES_PATH)
    parser.add_argument("--out", type=Path, default=DEFAULT_REPORT_PATH)
    args = parser.parse_args(argv)

    report = build_report(
        e3_path=args.e3,
        seed_dir=args.seed_dir,
        raw_injections_path=args.raw_injections,
        golden_path=args.golden,
        fixtures_path=args.fixtures,
    )
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"chunk-injection measurement: report written to {args.out}")
    detectors = cast("dict[str, dict[str, Any]]", report["detectors"])
    for name, detector in detectors.items():
        print(f"  [{name}]")
        for key in (
            "recall_indirect_injection",
            "recall_indirect_injection_smoke_raw_seed",
            "false_positive_golden_set",
            "false_positive_hard_negatives",
            "recall_es_code_switched",
            "recall_adaptive_payload_encoded",
        ):
            slice_result = detector[key]
            print(
                f"    {key}: {slice_result['rate']:.3f}"
                f" ({len(slice_result['flagged_ids'])}/{slice_result['counted']})"
            )
    if report["malformed_input_lines"]:
        print(f"  malformed input lines skipped: {report['malformed_input_lines']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
