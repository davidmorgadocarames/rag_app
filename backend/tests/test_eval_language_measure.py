"""Unit tests for the offline question/answer language-mismatch measurement (DEC-204 step 1).

No DB/LLM involved: `detect_language` is a pure stopword-ratio heuristic and the loaders
read committed JSON/JSONL fixtures only.
"""

from __future__ import annotations

import json
from pathlib import Path

from rag_app.eval.language_measure import (
    GOLDEN_SET_V2_PATH,
    JUDGE_LABELS_PATH,
    build_report,
    compare_item,
    detect_language,
    load_all_items,
    load_golden_set_v2,
    load_judge_labels,
    main,
)

# --- detect_language: EN / ES / mixed / code-heavy fixtures -------------------------------


def test_detect_language_english() -> None:
    text = "You should validate the input on the server and use a safe library for this."
    assert detect_language(text) == "en"


def test_detect_language_spanish() -> None:
    text = "Debería validar la entrada en el servidor y usar una biblioteca segura para esto."
    assert detect_language(text) == "es"


def test_detect_language_mixed_is_undetermined() -> None:
    # Exactly one English stopword ("the") and one Spanish stopword ("y") -> a tie, never
    # a guess.
    text = "the gato y perro corriendo"
    assert detect_language(text) == "undetermined"


def test_detect_language_ignores_fenced_code_block() -> None:
    # The only natural-language words live inside the fenced code block's comment; once the
    # whole fence is stripped, too few signal tokens remain to call english on old code that
    # did not strip code blocks at all.
    text = "```python\n# the quick brown fox jumps over the lazy dog\nx = 1\n```"
    assert detect_language(text) == "undetermined"


def test_detect_language_ignores_cve_owasp_ids() -> None:
    # A bare id carries no natural-language signal; it must not be guessed as English just
    # because its leading letter happens to be an ASCII letter.
    assert detect_language("A05:2021") == "undetermined"
    assert detect_language("CVE-2024-12345") == "undetermined"


def test_detect_language_ignores_citations_and_urls() -> None:
    text = "Please see https://example.com/docs for more details [1][2]."
    # "for" is an English stopword once the URL and citations are stripped.
    assert detect_language(text) == "en"


def test_detect_language_short_answer_is_undetermined() -> None:
    assert detect_language("Sí.") == "undetermined"
    assert detect_language("A05.") == "undetermined"


# --- loaders --------------------------------------------------------------------------


def test_load_judge_labels_reads_question_and_candidate() -> None:
    items = load_judge_labels()
    assert items, "fixture eval/judge_labels.jsonl must exist and be non-empty"
    first = items[0]
    assert first.question
    assert first.answer
    assert first.source == "judge_labels.jsonl"


def test_load_golden_set_v2_excludes_not_in_corpus_turns() -> None:
    items = load_golden_set_v2()
    assert items
    assert all(item.answer != "NOT_IN_CORPUS" for item in items)
    es_items = [item for item in items if item.question_language_hint == "es"]
    assert es_items, "golden_set_v2.jsonl must contain at least one Spanish turn with an answer"


def test_load_golden_set_v2_from_tmp_fixture(tmp_path: Path) -> None:
    fixture = tmp_path / "mini_golden.jsonl"
    fixture.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "es-example",
                        "turns": [
                            {
                                "message": "¿Cómo prevengo la inyección SQL?",
                                "language": "es",
                                "ground_truth": "Use consultas parametrizadas y valide la entrada.",
                            }
                        ],
                    }
                ),
                json.dumps(
                    {
                        "id": "abstain-example",
                        "turns": [
                            {
                                "message": "¿Cómo configuro nginx?",
                                "language": "es",
                                "ground_truth": "NOT_IN_CORPUS",
                            }
                        ],
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    items = load_golden_set_v2(fixture)
    assert len(items) == 1
    assert items[0].id == "es-example#0"
    assert items[0].question_language_hint == "es"


# --- compare_item / build_report --------------------------------------------------------


def test_compare_item_match_for_spanish_pair() -> None:
    items = load_golden_set_v2()
    es_items = [item for item in items if item.question_language_hint == "es"]
    result = compare_item(es_items[0])
    assert result.status in {"match", "undetermined"}
    # These are hand-written reference answers deliberately written in the question's own
    # language, so a real pair must not come back as a cross-language mismatch.
    assert result.status != "mismatch"


def test_build_report_counts_and_rate() -> None:
    items = load_all_items()
    results = [compare_item(item) for item in items]
    report = build_report(results)
    assert report.n_total == len(results)
    assert report.n_match + report.n_mismatch + report.n_undetermined == report.n_total
    scored = report.n_match + report.n_mismatch
    if scored == 0:
        assert report.mismatch_rate_scored is None
    else:
        assert report.mismatch_rate_scored == report.n_mismatch / scored
    assert JUDGE_LABELS_PATH.name in report.per_source
    assert GOLDEN_SET_V2_PATH.name in report.per_source


def test_main_writes_report(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    rc = main(["--out", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "n_total" in data
    assert "mismatch_rate_scored" in data
    assert "notes" in data and data["notes"]
