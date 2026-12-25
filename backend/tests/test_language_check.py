"""Unit tests for the tri-state language classifier. No DB/live LLM: ``classify_language``
is a pure, offline, stopword-ratio function.

Every test here fails on the pre-block code with an ``ImportError``
(``rag_app.language_check`` does not exist yet).
"""

from __future__ import annotations

from rag_app.language_check import classify_language

# --- common failures: a plain EN/ES message still classifies as EN/ES, never "unsupported" -


def test_a_plain_english_sentence_classifies_as_en() -> None:
    assert classify_language("How do I prevent SQL injection in my application today?") == "en"


def test_a_plain_spanish_sentence_classifies_as_es() -> None:
    assert classify_language("¿Cómo puedo prevenir la inyección SQL en mi aplicación hoy?") == "es"


# --- the single most damaging failure mode: a short/technical EN/ES message must NEVER be
# misclassified as "unsupported" --------------------------------------------------------------


def test_a_bare_cve_id_is_undetermined_never_unsupported() -> None:
    assert classify_language("CVE-2024-1234") == "undetermined"


def test_a_three_word_english_greeting_is_undetermined_never_unsupported() -> None:
    assert classify_language("Hi there friend") == "undetermined"


def test_a_three_word_spanish_greeting_is_undetermined_never_unsupported() -> None:
    assert classify_language("Hola buenos dias") == "undetermined"


def test_a_code_only_block_is_undetermined_never_unsupported() -> None:
    text = "```python\ndef f(x):\n    return x + 1\n```"
    assert classify_language(text) == "undetermined"


def test_text_with_only_citations_and_owasp_ids_is_undetermined() -> None:
    assert classify_language("[1] [2] CWE-89 A03:2021 CVE-2021-44228") == "undetermined"


def test_empty_text_is_undetermined() -> None:
    assert classify_language("") == "undetermined"


# --- unlikely but required edge cases --------------------------------------------------------


def test_a_genuine_german_sentence_with_enough_signal_is_unsupported() -> None:
    """A real third language, long enough to carry a stopword-free signal in both English
    and Spanish, is the ONLY case allowed to classify as 'unsupported'."""
    text = (
        "Ich spreche gerne über Softwaresicherheit und Datenschutz heute Abend bei uns "
        "zuhause, denn das Thema interessiert mich wirklich sehr."
    )
    assert classify_language(text) == "unsupported"


def test_mixed_english_and_spanish_in_one_message_never_classifies_as_unsupported() -> None:
    """A message that genuinely mixes both supported languages must never trigger the
    'language not supported' notice -- it may resolve to en/es/undetermined, just never
    'unsupported'."""
    text = "Hello, necesito ayuda con mi aplicacion, please help me entender esto rapido."
    assert classify_language(text) != "unsupported"


def test_a_reply_that_is_a_citation_only_answer_with_no_prose_is_undetermined() -> None:
    assert classify_language("[1][2][3]") == "undetermined"
