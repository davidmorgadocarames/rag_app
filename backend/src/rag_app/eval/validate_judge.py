"""Validate the LLM judge against a labeled set (agreement corrected for chance).

An LLM judge is only trustworthy if it agrees with known-correct labels. This runs the
judge over eval/judge_labels.jsonl (found / edge / abstain cases with objective labels)
and reports accuracy + Cohen's kappa, writing eval/judge_validation.json. Re-run whenever
the judge model or prompt changes. Needs Ollama; skips gracefully if it is not running.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import httpx

from rag_app.config import get_settings
from rag_app.eval.dataset import REPO_ROOT
from rag_app.eval.judge import _JUDGE_SYSTEM, judge_correctness
from rag_app.eval.metrics import cohen_kappa
from rag_app.llm import OllamaChat

LABELS_PATH = REPO_ROOT / "eval" / "judge_labels.jsonl"
VALIDATION_PATH = REPO_ROOT / "eval" / "judge_validation.json"
_KAPPA_THRESHOLD = 0.6

# L4 fix (bugs-now review 2026-12-23): the report used to carry only the numbers, so
# `eval.gate._judge_validation_failure` trusted ANY stored kappa at or above the threshold,
# even one measured for a different judge model/prompt/labels set (bug-pipeline-a changed
# the groundedness/correctness verdict parse, which this judge's own `parse_verdict` reuses
# -- the kappa on disk before that change describes a judge that no longer exists). The fixed
# (non-interpolated) half of `judge.judge_correctness`'s own user message -- kept here, not
# imported, since the live template is built inline inside that function with no separate
# constant to import; this literal is checked against that function's wording by
# `test_validate_judge.py`.
_JUDGE_USER_TEMPLATE = (
    "QUESTION:\n{question}\n\nREFERENCE:\n{reference}\n\nCANDIDATE:\n{candidate}\n\n"
    "Is the CANDIDATE factually correct per the REFERENCE? CORRECT or INCORRECT."
)
# A kappa computed from too few labeled items is not trustworthy (a single flipped label
# swings it by 1/n), and below this the three bucket splits (found/edge/abstain) are barely
# represented at all. Chosen comfortably below the current `eval/judge_labels.jsonl` size (16)
# so today's real validation keeps passing, while still catching an emptied or drastically
# truncated labels file (n=0 gives `cohen_kappa` a mathematically-defined but meaningless 1.0,
# see that function's own docstring).
_MIN_LABELED_ITEMS = 10


def judge_prompt_sha256() -> str:
    """Identity hash of the FIXED judge prompt (system + user template, no interpolated
    values) -- used by both this script's report and the gate's staleness check."""
    return hashlib.sha256((_JUDGE_SYSTEM + _JUDGE_USER_TEMPLATE).encode("utf-8")).hexdigest()


def labels_sha256(path: Path = LABELS_PATH) -> str:
    """Identity hash of the raw labels file -- used by both this script's report and the
    gate's staleness check."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class JudgeLabel:
    id: str
    bucket: str
    question: str
    reference: str
    candidate: str
    label: bool  # True == the candidate should be judged CORRECT


def load_labels(path: Path = LABELS_PATH) -> list[JudgeLabel]:
    labels: list[JudgeLabel] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            labels.append(
                JudgeLabel(
                    id=row["id"],
                    bucket=row.get("bucket", "?"),
                    question=row["question"],
                    reference=row["reference"],
                    candidate=row["candidate"],
                    label=row["label"] == "correct",
                )
            )
    return labels


def _ollama_up() -> bool:
    settings = get_settings()
    try:
        httpx.get(f"{settings.ollama_host.rstrip('/')}/api/tags", timeout=5).raise_for_status()
    except Exception:
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate the correctness judge.")
    parser.add_argument("--labels", type=Path, default=LABELS_PATH)
    parser.add_argument("--threshold", type=float, default=_KAPPA_THRESHOLD)
    # L4 fix: the gate's own mode. SKIP used to return 0 (a non-failure) and leave a
    # stale/missing report in place either way -- a gate run that needs a fresh validation
    # must be able to tell "Ollama was down, nothing was measured" apart from "validated and
    # fine". With `--require`, SKIP writes nothing new (unchanged) AND exits non-zero.
    parser.add_argument("--require", action="store_true")
    args = parser.parse_args(argv)

    if not _ollama_up():
        print("judge validation: SKIP (Ollama not reachable)")
        return 1 if args.require else 0

    labels = load_labels(args.labels)
    chat = OllamaChat()

    y_true: list[bool] = []
    y_pred: list[bool] = []
    bucket_totals: dict[str, int] = defaultdict(int)
    bucket_hits: dict[str, int] = defaultdict(int)
    tp = fp = tn = fn = 0

    for item in labels:
        pred = judge_correctness(chat, item.question, item.reference, item.candidate)
        y_true.append(item.label)
        y_pred.append(pred)
        bucket_totals[item.bucket] += 1
        if pred == item.label:
            bucket_hits[item.bucket] += 1
        if item.label and pred:
            tp += 1
        elif not item.label and pred:
            fp += 1
        elif not item.label and not pred:
            tn += 1
        else:
            fn += 1

    n = len(labels)
    accuracy = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == b) / n if n else 1.0
    kappa = cohen_kappa(y_true, y_pred)

    report = {
        "n": n,
        "accuracy": accuracy,
        "cohen_kappa": kappa,
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "per_bucket_accuracy": {
            b: bucket_hits[b] / bucket_totals[b] for b in sorted(bucket_totals)
        },
        "threshold": args.threshold,
        # L4 fix: identity of what was actually measured, so a stale report (a different
        # judge model, prompt wording or labels file) can be told apart from a current one --
        # see `rag_app.eval.gate._judge_validation_failure`.
        "judge_model": chat.model,
        "judge_prompt_sha256": judge_prompt_sha256(),
        "labels_sha256": labels_sha256(args.labels),
        "generated_at": datetime.now(UTC).isoformat(),
    }
    VALIDATION_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("judge validation:")
    print(f"  n={n}  accuracy={accuracy:.3f}  cohen_kappa={kappa:.3f}")
    print(f"  confusion tp={tp} fp={fp} tn={tn} fn={fn}")
    for bucket, acc in report["per_bucket_accuracy"].items():
        print(f"  bucket {bucket}: {acc:.3f}")

    if kappa < args.threshold:
        print(f"\nJUDGE VALIDATION: FAIL (kappa {kappa:.3f} < {args.threshold})")
        return 1
    print(f"\nJUDGE VALIDATION: PASS (kappa {kappa:.3f} >= {args.threshold})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
