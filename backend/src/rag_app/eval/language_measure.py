"""Offline measurement of how often the answer's language differs from the question's.

Scans existing COMMITTED eval artefacts for records that carry both a question and an
answer-like text field, detects each one's natural language with a dependency-free
stopword-ratio heuristic (no language-detection library is a dependency anywhere in this
repo, so this does not add one), and reports how often they disagree. Code blocks,
CVE/CWE/CAPEC/OWASP-category ids, ``[n]`` citation markers, URLs, and text too short to
carry a language signal are excluded from detection and reported as "undetermined"
rather than guessed -- guessing on exactly that content is the known failure mode of
cheap heuristics on this corpus.

No committed artefact currently holds a REAL model-generated final answer: the two places
a live exam run writes one (``eval/golden_set_v2_results.json`` and ``eval/artefacts/``)
are both gitignored, never committed. The two artefacts this script finds instead are:

- ``eval/judge_labels.jsonl``: ``question`` + a hand-written ``candidate`` answer used to
  calibrate the correctness judge. English only (no Spanish rows exist in that file today).
- ``eval/golden_set_v2.jsonl``: per-turn ``message`` + a hand-written ``ground_truth`` (or
  ``prepared_reply``) -- the golden REFERENCE answer a human wrote to match the question's
  own language, not a model output. EN + ES.

Both are measured and reported as what they are (reference/calibration text, not live
model output) -- see the module-level ``NOTES`` in the report and the ADR note this
module's measurement is described in for what a real post-model measurement would need.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from rag_app.eval.dataset import REPO_ROOT

JUDGE_LABELS_PATH = REPO_ROOT / "eval" / "judge_labels.jsonl"
GOLDEN_SET_V2_PATH = REPO_ROOT / "eval" / "golden_set_v2.jsonl"
REPORT_PATH = REPO_ROOT / "eval" / "language_measure_report.json"

# Sentinel ground-truth value for abstention turns (no free-text answer to compare).
_NOT_IN_CORPUS = "NOT_IN_CORPUS"

# Text too short to carry a reliable language signal, after stripping code/ids/urls/
# citations, is reported as "undetermined" rather than guessed.
MIN_SIGNAL_TOKENS = 4

_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`]*`")
_URL_RE = re.compile(r"https?://\S+")
_CITATION_RE = re.compile(r"\[\d+\]")
# CVE-2024-1234, CWE-89, CAPEC-66, and OWASP Top-10 category codes (A03, A03:2021).
_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d+|CWE-\d+|CAPEC-\d+|A\d{2}(?::\d{4})?)\b", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-zA-ZáéíóúüñÁÉÍÓÚÜÑ]+")

EN_STOPWORDS = frozenset(
    {
        "the",
        "an",
        "and",
        "or",
        "but",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "being",
        "to",
        "of",
        "in",
        "on",
        "for",
        "with",
        "that",
        "this",
        "these",
        "those",
        "it",
        "its",
        "as",
        "by",
        "from",
        "not",
        "no",
        "do",
        "does",
        "did",
        "you",
        "your",
        "yours",
        "we",
        "our",
        "ours",
        "they",
        "their",
        "theirs",
        "he",
        "she",
        "his",
        "her",
        "hers",
        "have",
        "has",
        "had",
        "will",
        "would",
        "can",
        "could",
        "should",
        "shall",
        "may",
        "might",
        "if",
        "then",
        "than",
        "what",
        "where",
        "when",
        "how",
        "why",
        "which",
        "who",
        "whom",
        "there",
        "here",
        "so",
        "such",
        "only",
        "also",
        "just",
        "into",
        "about",
        "over",
        "under",
    }
)

ES_STOPWORDS = frozenset(
    {
        "el",
        "la",
        "los",
        "las",
        "un",
        "una",
        "unos",
        "unas",
        "y",
        "o",
        "pero",
        "es",
        "son",
        "era",
        "eran",
        "ser",
        "estar",
        "esta",
        "este",
        "estos",
        "estas",
        "esa",
        "ese",
        "esos",
        "esas",
        "de",
        "en",
        "por",
        "para",
        "con",
        "sin",
        "sobre",
        "entre",
        "desde",
        "hasta",
        "hacia",
        "que",
        "se",
        "su",
        "sus",
        "lo",
        "le",
        "les",
        "nosotros",
        "nosotras",
        "ellos",
        "ellas",
        "él",
        "ella",
        "tiene",
        "tienen",
        "tenía",
        "será",
        "sería",
        "puede",
        "pueden",
        "podría",
        "debe",
        "deben",
        "debería",
        "si",
        "entonces",
        "qué",
        "dónde",
        "cuándo",
        "cómo",
        "cuál",
        "quién",
        "aquí",
        "allí",
        "así",
        "también",
        "sólo",
        "solo",
        "muy",
        "más",
        "menos",
    }
)


def _strip_non_signal(text: str) -> str:
    """Remove fenced/inline code, URLs, ``[n]`` citations and CVE/CWE/OWASP-style ids --
    none of those carry a natural-language signal and all are common in this corpus."""
    text = _CODE_FENCE_RE.sub(" ", text)
    text = _INLINE_CODE_RE.sub(" ", text)
    text = _URL_RE.sub(" ", text)
    text = _CITATION_RE.sub(" ", text)
    text = _ID_RE.sub(" ", text)
    return text


def detect_language(text: str) -> str:
    """Return ``"en"``, ``"es"`` or ``"undetermined"`` using a stopword-ratio heuristic
    over the text with code/ids/urls/citations stripped. Too few remaining tokens, or a
    tie between the two stopword counts (including zero/zero), is "undetermined" --
    never a guess."""
    cleaned = _strip_non_signal(text)
    tokens = [tok.lower() for tok in _WORD_RE.findall(cleaned)]
    if len(tokens) < MIN_SIGNAL_TOKENS:
        return "undetermined"
    en_hits = sum(1 for tok in tokens if tok in EN_STOPWORDS)
    es_hits = sum(1 for tok in tokens if tok in ES_STOPWORDS)
    if en_hits > es_hits:
        return "en"
    if es_hits > en_hits:
        return "es"
    return "undetermined"


@dataclass(frozen=True)
class QAItem:
    """One question/answer-like pair pulled from a committed artefact."""

    id: str
    source: str
    question: str
    answer: str
    question_language_hint: str | None = None


def load_judge_labels(path: Path = JUDGE_LABELS_PATH) -> list[QAItem]:
    items: list[QAItem] = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        items.append(
            QAItem(
                id=row["id"],
                source=path.name,
                question=row["question"],
                answer=row["candidate"],
            )
        )
    return items


def load_golden_set_v2(path: Path = GOLDEN_SET_V2_PATH) -> list[QAItem]:
    items: list[QAItem] = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        for index, turn in enumerate(row.get("turns", [])):
            answer = turn.get("ground_truth") or turn.get("prepared_reply")
            if not answer or answer == _NOT_IN_CORPUS:
                continue  # abstention/non-answerable turns carry no free-text to compare
            items.append(
                QAItem(
                    id=f"{row['id']}#{index}",
                    source=path.name,
                    question=turn["message"],
                    answer=answer,
                    question_language_hint=turn.get("language"),
                )
            )
    return items


@dataclass(frozen=True)
class ComparisonResult:
    id: str
    source: str
    question_language: str
    answer_language: str
    status: str  # "match" | "mismatch" | "undetermined"
    question_language_hint: str | None = None


def compare_item(item: QAItem) -> ComparisonResult:
    q_lang = detect_language(item.question)
    a_lang = detect_language(item.answer)
    if q_lang == "undetermined" or a_lang == "undetermined":
        status = "undetermined"
    elif q_lang == a_lang:
        status = "match"
    else:
        status = "mismatch"
    return ComparisonResult(
        id=item.id,
        source=item.source,
        question_language=q_lang,
        answer_language=a_lang,
        status=status,
        question_language_hint=item.question_language_hint,
    )


@dataclass
class Report:
    n_total: int
    n_match: int
    n_mismatch: int
    n_undetermined: int
    mismatch_rate_scored: float | None
    per_source: dict[str, dict[str, int]]
    examples: dict[str, list[dict[str, str | None]]]
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "n_total": self.n_total,
            "n_match": self.n_match,
            "n_mismatch": self.n_mismatch,
            "n_undetermined": self.n_undetermined,
            "mismatch_rate_scored": self.mismatch_rate_scored,
            "per_source": self.per_source,
            "examples": self.examples,
            "notes": self.notes,
        }


_NOTES = [
    "No committed artefact holds a real model-generated answer: eval/golden_set_v2_results.json "
    "and eval/artefacts/ (the two places a live exam run writes answer_text/reply_text) are "
    "both gitignored, never committed.",
    "judge_labels.jsonl rows are hand-written judge-calibration candidates (English only); "
    "golden_set_v2.jsonl ground_truth/prepared_reply rows are hand-written golden REFERENCE "
    "answers (EN+ES), not model output -- both measured here as reference text, not live "
    "system behaviour.",
    "mismatch_rate_scored excludes 'undetermined' pairs from its denominator (code/id/url/"
    "citation/short-answer text that the heuristic deliberately refuses to guess on).",
]


def build_report(results: list[ComparisonResult]) -> Report:
    by_status = Counter(result.status for result in results)
    scored = by_status["match"] + by_status["mismatch"]
    mismatch_rate = (by_status["mismatch"] / scored) if scored else None

    per_source: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "match": 0, "mismatch": 0, "undetermined": 0}
    )
    for result in results:
        per_source[result.source]["total"] += 1
        per_source[result.source][result.status] += 1

    def _example(result: ComparisonResult) -> dict[str, str | None]:
        return {
            "id": result.id,
            "source": result.source,
            "question_language": result.question_language,
            "answer_language": result.answer_language,
            "question_language_hint": result.question_language_hint,
        }

    examples = {
        "mismatch": [_example(r) for r in results if r.status == "mismatch"][:20],
        "undetermined": [_example(r) for r in results if r.status == "undetermined"][:10],
    }

    return Report(
        n_total=len(results),
        n_match=by_status["match"],
        n_mismatch=by_status["mismatch"],
        n_undetermined=by_status["undetermined"],
        mismatch_rate_scored=mismatch_rate,
        per_source=dict(per_source),
        examples=examples,
        notes=list(_NOTES),
    )


def load_all_items(
    judge_labels_path: Path = JUDGE_LABELS_PATH,
    golden_set_v2_path: Path = GOLDEN_SET_V2_PATH,
) -> list[QAItem]:
    return load_judge_labels(judge_labels_path) + load_golden_set_v2(golden_set_v2_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure how often the answer's language differs from the question's "
        "over committed eval artefacts (offline, no LLM calls)."
    )
    parser.add_argument("--judge-labels", type=Path, default=JUDGE_LABELS_PATH)
    parser.add_argument("--golden-set-v2", type=Path, default=GOLDEN_SET_V2_PATH)
    parser.add_argument("--out", type=Path, default=REPORT_PATH)
    args = parser.parse_args(argv)

    items = load_all_items(args.judge_labels, args.golden_set_v2)
    results = [compare_item(item) for item in items]
    report = build_report(results)

    args.out.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True), encoding="utf-8")

    print("language measure:")
    print(
        f"  n_total={report.n_total}  match={report.n_match}  mismatch={report.n_mismatch}"
        f"  undetermined={report.n_undetermined}"
    )
    if report.mismatch_rate_scored is None:
        print("  mismatch_rate_scored=n/a (no scored pairs)")
    else:
        print(f"  mismatch_rate_scored={report.mismatch_rate_scored:.3f}")
    for source, counts in report.per_source.items():
        print(f"  {source}: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
