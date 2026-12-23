"""``schema-check`` gate step: the tracked evaluation data files are well-formed.

Checks, without any stack:

- ``eval/golden_set.jsonl`` — one JSON object per line with exactly the keys the loader and the
  runner use (plus the OPTIONAL ``required_facts`` key, T15.17.7, block exam-v2-facts: a list
  of non-empty strings naming codes/terms a correct answer must contain, absent on most rows;
  the OPTIONAL ``expected_abstention_reason`` key, T15.19.3, block abstain-contract: one of
  ``rag_app.abstention.ABSTENTION_REASONS``, only on a negative item; and the OPTIONAL
  ``prepared_reply`` key, T15.19.3 fix round 3/DEC-144: ``{"answer": "...", "groundedness":
  "..."}`` — a PREPARED, fault-injected model reply only valid on a negative item whose
  ``expected_abstention_reason`` is ``unsupported_claim``/``contradictory_evidence``, the two
  codes a real local model cannot be reliably steered into on its own, see
  ``rag_app.eval.runner._PreparedReplyChat``); unique ids; answerable items name an
  ``expected_doc``, negative ones do not;
- ``eval/judge_labels.jsonl`` — the judge-validation labels (keys, unique ids, known buckets);
- ``eval/thresholds.json`` / ``eval/baseline_metrics.json`` — every gated metric present, a
  number in [0, 1];
- ``eval/judge_validation.json`` — ``cohen_kappa`` and ``threshold`` numbers.
- ``backend/eval/code_golden_set.json`` (T20.0.2/T20.0.3, block 20-A): the Phase-20 code-fix
  golden set — a single JSON object with ``items``, each one of the exact keys below, a known
  ``category``/``language``/``cwe`` shape, unique id, and a non-empty snippet/fix/explanation/
  source/licence.

When the (git-ignored) corpus ``data/chunks/chunks.jsonl`` exists, every ``expected_doc`` must
be a document of it; otherwise that cross-check is reported as skipped.

    python -m rag_app.devtools.schema_check [--root REPO]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from rag_app.abstention import ABSTENTION_REASONS

METRICS = ("retrieval_recall", "citation_validity", "correctness", "correct_abstention")
# T20.0.2 (block 20-A): the 8 code-fix categories, exactly as named in the phase 20 task list.
CODE_GOLDEN_CATEGORIES = {
    "sql_injection",
    "os_command_injection",
    "xss",
    "path_traversal",
    "insecure_deserialization",
    "weak_crypto",
    "hardcoded_secrets",
    "broken_access_control",
}
CODE_GOLDEN_LANGUAGES = {"python", "javascript"}
# "tsx" added for DA-20-A-1: 2 items (xss-js-02, bac-js-05) are JSX components with TS type
# annotations -- real JSX, not valid under plain "ts" (ts.createSourceFile fails to parse them
# with ScriptKind.TS). No item in the golden set needs plain "jsx" (JSX without TS types).
CODE_GOLDEN_DIALECTS = {"js", "ts", "tsx"}
CODE_GOLDEN_KEYS = {
    "id",
    "language",
    "dialect",
    "category",
    "cwe",
    "vulnerable_snippet",
    "reference_fix",
    "explanation",
    "source",
    "licence",
}
GOLDEN_KEYS = {"id", "question", "ground_truth", "expected_doc", "version", "answerable"}
# T15.17.7 (exam-v2-facts): OPTIONAL -- most rows have no `required_facts` key at all; only
# the items whose correct answer names a stable, unambiguous code/term set it.
# T15.19.3 (abstain-contract): OPTIONAL -- `expected_abstention_reason`, only on the negative
# items this block's own exam check (`rag_app.eval.deterministic.check_abstention_reason`)
# names a reason for.
# T15.19.3 fix round 3 (DEC-144): OPTIONAL -- `prepared_reply`, only on the two negative items
# whose `expected_abstention_reason` is `unsupported_claim`/`contradictory_evidence`.
# T-corpus-eval-process (DEC-151 Q4): OPTIONAL -- `expected_docs`, only on an answerable item
# with SEVERAL valid supporting documents (e.g. `sqli-prevent`'s own Cheat Sheet or the
# dedicated Query Parameterization one, both correct in a 172-document corpus).
GOLDEN_OPTIONAL_KEYS = {
    "required_facts",
    "expected_abstention_reason",
    "prepared_reply",
    "expected_docs",
}
_PREPARED_REPLY_REASONS = {"unsupported_claim", "contradictory_evidence"}
LABEL_KEYS = {"id", "bucket", "question", "reference", "candidate", "label"}
LABEL_BUCKETS = {"found", "edge", "abstain"}


def _jsonl(path: Path, errors: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{path.name}:{number}: invalid JSON ({exc.msg})")
            continue
        if not isinstance(row, dict):
            errors.append(f"{path.name}:{number}: not a JSON object")
            continue
        row["_line"] = number
        rows.append(row)
    return rows


def _unique_ids(name: str, rows: list[dict[str, Any]], errors: list[str]) -> None:
    seen: set[str] = set()
    for row in rows:
        ident = row.get("id")
        if not isinstance(ident, str) or not ident:
            errors.append(f"{name}:{row['_line']}: id must be a non-empty string")
        elif ident in seen:
            errors.append(f"{name}:{row['_line']}: duplicate id {ident!r}")
        else:
            seen.add(ident)


def check_golden(path: Path, corpus_docs: set[str] | None, errors: list[str]) -> int:
    rows = _jsonl(path, errors)
    if not rows:
        errors.append(f"{path.name}: empty")
    _unique_ids(path.name, rows, errors)
    for row in rows:
        where = f"{path.name}:{row['_line']}"
        keys = set(row) - {"_line"}
        missing = GOLDEN_KEYS - keys
        extra = keys - GOLDEN_KEYS - GOLDEN_OPTIONAL_KEYS
        if missing or extra:
            errors.append(
                f"{where}: keys differ (missing {sorted(missing)}, extra {sorted(extra)})"
            )
            continue
        for key in ("question", "ground_truth"):
            if not isinstance(row[key], str) or not row[key].strip():
                errors.append(f"{where}: {key} must be a non-empty string")
        if not isinstance(row["answerable"], bool):
            errors.append(f"{where}: answerable must be true/false")
        doc = row["expected_doc"]
        if row["answerable"] is True and not (isinstance(doc, str) and doc):
            errors.append(f"{where}: answerable item needs expected_doc")
        if row["answerable"] is False and doc is not None:
            errors.append(f"{where}: negative item must have expected_doc null")
        if isinstance(doc, str) and corpus_docs is not None and doc not in corpus_docs:
            errors.append(f"{where}: expected_doc {doc!r} is not a document of the corpus")
        if row["version"] is not None and not isinstance(row["version"], str):
            errors.append(f"{where}: version must be a string or null")
        if "expected_docs" in row:
            docs = row["expected_docs"]
            if not isinstance(docs, list) or not all(isinstance(d, str) and d for d in docs):
                errors.append(f"{where}: expected_docs must be a list of non-empty strings")
            elif row["answerable"] is not True:
                errors.append(f"{where}: expected_docs only applies to an answerable item")
            elif corpus_docs is not None and not any(d in corpus_docs for d in docs):
                # Same "ANY, not ALL" rule as rag_app.eval.metrics._recall_hit: expected_docs
                # can legitimately span several corpus versions (e.g. sqli-prevent's second
                # entry is v2-only) -- a doc this version simply does not have yet is not an
                # error, only every listed doc being absent from THIS corpus is.
                errors.append(f"{where}: none of expected_docs {docs} is a document of the corpus")
        if "required_facts" in row:
            facts = row["required_facts"]
            if not isinstance(facts, list) or not all(
                isinstance(fact, str) and fact for fact in facts
            ):
                errors.append(f"{where}: required_facts must be a list of non-empty strings")
        if "expected_abstention_reason" in row:
            reason = row["expected_abstention_reason"]
            if reason not in ABSTENTION_REASONS:
                errors.append(
                    f"{where}: expected_abstention_reason must be one of "
                    f"{sorted(ABSTENTION_REASONS)}"
                )
            if row["answerable"] is not False:
                errors.append(
                    f"{where}: expected_abstention_reason only applies to a negative item"
                )
        if "prepared_reply" in row:
            prepared = row["prepared_reply"]
            reason = row.get("expected_abstention_reason")
            if reason not in _PREPARED_REPLY_REASONS:
                errors.append(
                    f"{where}: prepared_reply only applies when expected_abstention_reason is "
                    f"one of {sorted(_PREPARED_REPLY_REASONS)}"
                )
            if not isinstance(prepared, dict) or not (set(prepared) <= {"answer", "groundedness"}):
                errors.append(
                    f"{where}: prepared_reply must be an object with only 'answer' and "
                    "optional 'groundedness' keys"
                )
            else:
                if not isinstance(prepared.get("answer"), str) or not prepared["answer"].strip():
                    errors.append(f"{where}: prepared_reply.answer must be a non-empty string")
                if "groundedness" in prepared and prepared["groundedness"] not in (
                    "GROUNDED",
                    "NOT_GROUNDED",
                ):
                    errors.append(
                        f"{where}: prepared_reply.groundedness must be 'GROUNDED' or "
                        "'NOT_GROUNDED'"
                    )
    return len(rows)


def check_labels(path: Path, errors: list[str]) -> int:
    rows = _jsonl(path, errors)
    _unique_ids(path.name, rows, errors)
    for row in rows:
        where = f"{path.name}:{row['_line']}"
        keys = set(row) - {"_line"}
        if keys != LABEL_KEYS:
            errors.append(f"{where}: keys differ from {sorted(LABEL_KEYS)}")
            continue
        if row["bucket"] not in LABEL_BUCKETS:
            errors.append(f"{where}: bucket must be one of {sorted(LABEL_BUCKETS)}")
        for key in ("question", "reference", "candidate", "label"):
            if not isinstance(row[key], str) or not row[key].strip():
                errors.append(f"{where}: {key} must be a non-empty string")
    return len(rows)


def _is_unit(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and 0 <= value <= 1


def check_metrics(path: Path, errors: list[str]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{path.name}: invalid JSON ({exc.msg})")
        return
    for key in METRICS:
        if not _is_unit(data.get(key)):
            errors.append(f"{path.name}: {key} must be a number in [0, 1]")


def check_judge_validation(path: Path, errors: list[str]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{path.name}: invalid JSON ({exc.msg})")
        return
    for key in ("cohen_kappa", "threshold"):
        value = data.get(key)
        if not isinstance(value, int | float) or isinstance(value, bool):
            errors.append(f"{path.name}: {key} must be a number")


def check_code_golden(path: Path, errors: list[str]) -> int:
    if not path.is_file():
        # Same convention as the corpus cross-check: a tmp_path test fixture that only
        # copies `eval/` (not `backend/eval/`) is not exercising this file at all, so its
        # absence there is not an error -- the real repo root always has it once T20.0.3
        # lands.
        return 0
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"{path.name}: invalid JSON ({exc.msg})")
        return 0
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        errors.append(f"{path.name}: must be an object with an 'items' array")
        return 0
    items = data["items"]
    seen: set[str] = set()
    for index, row in enumerate(items):
        where = f"{path.name}:items[{index}]"
        if not isinstance(row, dict):
            errors.append(f"{where}: not a JSON object")
            continue
        keys = set(row)
        missing = CODE_GOLDEN_KEYS - keys
        extra = keys - CODE_GOLDEN_KEYS
        if missing or extra:
            errors.append(
                f"{where}: keys differ (missing {sorted(missing)}, extra {sorted(extra)})"
            )
            continue
        ident = row["id"]
        if not isinstance(ident, str) or not ident:
            errors.append(f"{where}: id must be a non-empty string")
        elif ident in seen:
            errors.append(f"{where}: duplicate id {ident!r}")
        else:
            seen.add(ident)
        if row["language"] not in CODE_GOLDEN_LANGUAGES:
            errors.append(f"{where}: language must be one of {sorted(CODE_GOLDEN_LANGUAGES)}")
        dialect = row["dialect"]
        if row.get("language") == "javascript":
            if dialect not in CODE_GOLDEN_DIALECTS:
                errors.append(f"{where}: dialect must be one of {sorted(CODE_GOLDEN_DIALECTS)}")
        elif dialect is not None:
            errors.append(f"{where}: dialect must be null for a non-javascript item")
        if row["category"] not in CODE_GOLDEN_CATEGORIES:
            errors.append(f"{where}: category must be one of {sorted(CODE_GOLDEN_CATEGORIES)}")
        cwe = row["cwe"]
        if not isinstance(cwe, str) or not cwe.startswith("CWE-"):
            errors.append(f"{where}: cwe must be a string starting with 'CWE-'")
        for key in (
            "vulnerable_snippet",
            "reference_fix",
            "explanation",
            "source",
            "licence",
        ):
            if not isinstance(row[key], str) or not row[key].strip():
                errors.append(f"{where}: {key} must be a non-empty string")
    return len(items)


def corpus_documents(chunks: Path) -> set[str] | None:
    if not chunks.is_file():
        return None
    docs: set[str] = set()
    for line in chunks.read_text(encoding="utf-8").splitlines():
        if line.strip():
            docs.add(str(json.loads(line)["doc_slug"]))
    return docs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate the evaluation data files.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--chunks", type=Path, help="corpus chunks (default: <root>/data/chunks/chunks.jsonl)"
    )
    args = parser.parse_args(argv)
    eval_dir = args.root / "eval"
    errors: list[str] = []

    docs = corpus_documents(args.chunks or args.root / "data" / "chunks" / "chunks.jsonl")
    n_golden = check_golden(eval_dir / "golden_set.jsonl", docs, errors)
    n_labels = check_labels(eval_dir / "judge_labels.jsonl", errors)
    check_metrics(eval_dir / "thresholds.json", errors)
    check_metrics(eval_dir / "baseline_metrics.json", errors)
    check_judge_validation(eval_dir / "judge_validation.json", errors)
    n_code_golden = check_code_golden(
        args.root / "backend" / "eval" / "code_golden_set.json", errors
    )

    corpus = "skipped (no data/chunks/chunks.jsonl)" if docs is None else f"{len(docs)} documents"
    print(
        f"schema-check: golden set {n_golden} items, judge labels {n_labels}, corpus {corpus}, "
        f"code golden set {n_code_golden} items"
    )
    for error in errors:
        print(f"  FAIL {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
