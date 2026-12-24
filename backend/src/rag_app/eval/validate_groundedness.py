"""Validate the groundedness/sufficiency verifier against a labeled set.

``check_groundedness`` (``rag_app.generation``) is the pipeline's own verifier -- it decides
whether a real user ever sees an answer abstained for ``unsupported_claim``/
``contradictory_evidence``/``below_threshold``. This runs it over
``eval/groundedness_labels.jsonl`` (grounded/subtly-ungrounded/contradicting/rank-claim
items, EN+ES, plus a dedicated sufficiency subset -- see the ADR) and writes
``eval/groundedness_validation.json``: accuracy, Cohen's kappa for the binary ``grounded``
axis, a SEPARATE multi-class kappa for the 3-way ``sufficiency`` axis, per-bucket accuracy,
and provenance (model name/digest, prompt hash, labels-file hash) so a report can never be
mistaken for one produced by a different judge or prompt (the same style of provenance
``validate_judge.py`` separately gained for the correctness judge).

Unlike ``validate_judge.py`` (its SKIP-rc-0 behaviour on a down Ollama is a separate, known
defect -- see the ADR), this module NEVER returns rc 0 without having actually run: Ollama
unreachable is reported clearly and exits non-zero, and a stale ``groundedness_validation.json``
is never left looking like a fresh PASS.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import httpx

from rag_app.config import get_settings
from rag_app.eval.dataset import REPO_ROOT
from rag_app.eval.exam_env import ExamEnvError, load_exam_env
from rag_app.eval.metrics import cohen_kappa
from rag_app.generation import _GROUNDEDNESS_SYSTEM, GroundednessVerdict, check_groundedness
from rag_app.llm import OllamaChat
from rag_app.retrieval import RetrievedChunk

LABELS_PATH = REPO_ROOT / "eval" / "groundedness_labels.jsonl"
VALIDATION_PATH = REPO_ROOT / "eval" / "groundedness_validation.json"
_KAPPA_THRESHOLD = 0.6
# Below this many items the kappa number is not worth reporting as a pass/fail gate at all
# (the ADR's "exam-v2-quality decision" section explains why a 3-class kappa on a handful of
# items is noisy by construction) -- a guard that silently "passed" on, say, 2 items would be
# worse than no guard.
_MIN_N = 20
_MIN_SUFFICIENCY_N = 5

Sufficiency = Literal["sufficient", "partial", "insufficient"]


@dataclass(frozen=True)
class GroundednessLabel:
    id: str
    question: str
    chunks: tuple[RetrievedChunk, ...]
    answer: str
    label_grounded: bool
    label_sufficiency: Sufficiency | None
    bucket: str
    lang: str


def load_labels(path: Path = LABELS_PATH) -> list[GroundednessLabel]:
    labels: list[GroundednessLabel] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            chunks = tuple(
                RetrievedChunk(
                    chunk_uid=f"{row['id']}-{i}",
                    heading=c["heading"],
                    text=c["text"],
                    version=c.get("version", "current"),
                    effective_date=c.get("effective_date"),
                    score=1.0,
                )
                for i, c in enumerate(row["chunks"])
            )
            labels.append(
                GroundednessLabel(
                    id=row["id"],
                    question=row["question"],
                    chunks=chunks,
                    answer=row["answer"],
                    label_grounded=row["label_grounded"],
                    label_sufficiency=row.get("label_sufficiency"),
                    bucket=row.get("bucket", "?"),
                    lang=row.get("lang", "?"),
                )
            )
    return labels


def multiclass_kappa(y_true: list[str], y_pred: list[str], labels: list[str]) -> float:
    """Cohen's kappa for a 3+-class label (sufficiency: sufficient/partial/insufficient).

    Not in ``rag_app.eval.metrics`` -- that module's ``cohen_kappa`` is binary-only and is
    out of this block's touches (see the ADR). Same maths as the binary case, generalised:
    observed agreement minus chance agreement (each class's marginal probability under
    ``y_true`` times its marginal probability under ``y_pred``, summed over every class),
    over one minus chance agreement. Returns 1.0 for ``n == 0`` (vacuous, matches
    ``cohen_kappa``'s own documented convention) and 1.0 when chance agreement is already
    total (no class has any variance to measure beyond)."""
    n = len(y_true)
    if n == 0:
        return 1.0
    observed = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == b) / n
    expected = 0.0
    for label in labels:
        p_true = sum(1 for a in y_true if a == label) / n
        p_pred = sum(1 for b in y_pred if b == label) / n
        expected += p_true * p_pred
    if expected >= 1.0:
        return 1.0
    return (observed - expected) / (1.0 - expected)


def _ollama_up() -> bool:
    settings = get_settings()
    try:
        httpx.get(f"{settings.ollama_host.rstrip('/')}/api/tags", timeout=5).raise_for_status()
    except Exception:
        return False
    return True


def _provenance() -> dict[str, str]:
    """Model name/digest (from ``eval/exam_env.toml``) + prompt/labels hashes -- a report is
    only trustworthy if it is read alongside the judge build/prompt it actually scored (same
    fields ``validate_judge.py`` is separately gaining for the correctness judge)."""
    try:
        exam_env = load_exam_env()
        model_name, model_digest = exam_env.model_name, exam_env.model_digest
    except ExamEnvError:
        model_name, model_digest = "unknown", "unknown"
    prompt_hash = hashlib.sha256(_GROUNDEDNESS_SYSTEM.encode("utf-8")).hexdigest()
    labels_hash = hashlib.sha256(LABELS_PATH.read_bytes()).hexdigest()
    return {
        "model_name": model_name,
        "model_digest": model_digest,
        "groundedness_prompt_sha256": prompt_hash,
        "labels_file_sha256": labels_hash,
    }


def run_validation(
    labels: list[GroundednessLabel], chat: object, threshold: float = _KAPPA_THRESHOLD
) -> dict[str, object]:
    """Run ``check_groundedness`` over every label and build the report dict (no file I/O,
    no process exit -- :func:`main` wraps this with the CLI/exit-code contract so tests can
    call this directly with a fake chat)."""
    grounded_true: list[bool] = []
    grounded_pred: list[bool] = []
    suff_true: list[str] = []
    suff_pred: list[str] = []
    bucket_totals: dict[str, int] = defaultdict(int)
    bucket_hits: dict[str, int] = defaultdict(int)

    for item in labels:
        verdict: GroundednessVerdict = check_groundedness(
            chat, item.question, item.answer, list(item.chunks)
        )
        grounded_true.append(item.label_grounded)
        grounded_pred.append(verdict.grounded)
        bucket_totals[item.bucket] += 1
        if verdict.grounded == item.label_grounded:
            bucket_hits[item.bucket] += 1
        if item.label_sufficiency is not None:
            suff_true.append(item.label_sufficiency)
            suff_pred.append(verdict.sufficiency)

    n = len(labels)
    accuracy = (
        sum(1 for a, b in zip(grounded_true, grounded_pred, strict=True) if a == b) / n
        if n
        else 1.0
    )
    grounded_kappa = cohen_kappa(grounded_true, grounded_pred)
    n_sufficiency = len(suff_true)
    sufficiency_kappa = multiclass_kappa(
        suff_true, suff_pred, ["sufficient", "partial", "insufficient"]
    )
    confusion = {
        "tp": sum(1 for a, b in zip(grounded_true, grounded_pred, strict=True) if a and b),
        "fp": sum(1 for a, b in zip(grounded_true, grounded_pred, strict=True) if not a and b),
        "tn": sum(1 for a, b in zip(grounded_true, grounded_pred, strict=True) if not a and not b),
        "fn": sum(1 for a, b in zip(grounded_true, grounded_pred, strict=True) if a and not b),
    }
    sufficiency_confusion: dict[str, dict[str, int]] = {
        true_label: {
            pred_label: sum(
                1
                for a, b in zip(suff_true, suff_pred, strict=True)
                if a == true_label and b == pred_label
            )
            for pred_label in ("sufficient", "partial", "insufficient")
        }
        for true_label in ("sufficient", "partial", "insufficient")
    }

    report: dict[str, object] = {
        "n": n,
        "accuracy": accuracy,
        "grounded_kappa": grounded_kappa,
        "n_sufficiency": n_sufficiency,
        "sufficiency_kappa": sufficiency_kappa,
        "confusion": confusion,
        "sufficiency_confusion": sufficiency_confusion,
        "per_bucket_accuracy": {
            b: bucket_hits[b] / bucket_totals[b] for b in sorted(bucket_totals)
        },
        "threshold": threshold,
    }
    report.update(_provenance())
    return report


def _passes(report: dict[str, object], threshold: float) -> bool:
    n = int(report["n"])  # type: ignore[arg-type]
    n_sufficiency = int(report["n_sufficiency"])  # type: ignore[arg-type]
    if n < _MIN_N:
        return False
    if n_sufficiency < _MIN_SUFFICIENCY_N:
        return False
    if float(report["grounded_kappa"]) < threshold:  # type: ignore[arg-type]
        return False
    if float(report["sufficiency_kappa"]) < threshold:  # type: ignore[arg-type]
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate the groundedness/sufficiency verifier.")
    parser.add_argument("--labels", type=Path, default=LABELS_PATH)
    parser.add_argument("--threshold", type=float, default=_KAPPA_THRESHOLD)
    args = parser.parse_args(argv)

    if not _ollama_up():
        print("groundedness validation: NOT RUN (Ollama not reachable)")
        return 1

    labels = load_labels(args.labels)
    chat = OllamaChat()
    report = run_validation(labels, chat, args.threshold)
    VALIDATION_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("groundedness validation:")
    print(f"  n={report['n']}  accuracy={report['accuracy']:.3f}")
    print(f"  grounded_kappa={report['grounded_kappa']:.3f}")
    print(f"  n_sufficiency={report['n_sufficiency']}")
    print(f"  sufficiency_kappa={report['sufficiency_kappa']:.3f}")
    for bucket, acc in report["per_bucket_accuracy"].items():  # type: ignore[union-attr]
        print(f"  bucket {bucket}: {acc:.3f}")

    if _passes(report, args.threshold):
        print(
            f"\nGROUNDEDNESS VALIDATION: PASS (grounded_kappa {report['grounded_kappa']:.3f}, "
            f"sufficiency_kappa {report['sufficiency_kappa']:.3f} >= {args.threshold})"
        )
        return 0
    print(
        f"\nGROUNDEDNESS VALIDATION: FAIL (n={report['n']} >= {_MIN_N}? "
        f"n_sufficiency={report['n_sufficiency']} >= {_MIN_SUFFICIENCY_N}? "
        f"grounded_kappa={report['grounded_kappa']:.3f} >= {args.threshold}? "
        f"sufficiency_kappa={report['sufficiency_kappa']:.3f} >= {args.threshold}?)"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
