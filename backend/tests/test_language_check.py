"""Unit tests for the tri-state language classifier. No DB/live LLM: ``classify_language``
is a pure, offline, stopword-ratio + positive-evidence function.
"""

from __future__ import annotations

from rag_app.eval.dataset import load_dialogues, load_golden_set
from rag_app.language_check import classify_language

# --- common failures: a plain EN/ES message still classifies as EN/ES -----------------------


def test_a_plain_english_sentence_classifies_as_en() -> None:
    assert classify_language("How do I prevent SQL injection in my application today?") == "en"


def test_a_plain_spanish_sentence_classifies_as_es() -> None:
    assert classify_language("¿Cómo puedo prevenir la inyección SQL en mi aplicación hoy?") == "es"


# --- the single most damaging failure mode: a stopword-poor technical EN/ES question must --
# NEVER be misclassified as "unsupported" (absence of a stopword is not positive evidence) --


def test_a_golden_set_chitchat_item_is_never_unsupported() -> None:
    """Fails on the old (absence-of-stopwords) rule: 'Tell me a joke' -- eval/golden_set_v2's
    own `chat-en-5` -- has zero English stopwords and was wrongly classified 'unsupported'."""
    assert classify_language("Tell me a joke") != "unsupported"


def test_realistic_technical_security_queries_are_never_unsupported() -> None:
    queries = [
        "OWASP Top 10 2021 injection mitigations",
        "SQLi XSS CSRF differences",
        "nmap -sV scan flags",
        "SSRF CSRF XXE RCE LFI RFI definitions",
        "docker kubectl helm terraform ansible pipeline security",
        "buffer overflow stack canary ASLR DEP NX bit mitigation bypass",
        "JWT HMAC RSA signature verification bypass",
        "CORS preflight OPTIONS misconfiguration",
        "TLS 1.2 vs 1.3 cipher suite downgrade",
        "IDOR BOLA API endpoint fuzzing",
        "mTLS client cert pinning bypass",
        "GraphQL introspection query depth limit",
        "Kubernetes RBAC privilege escalation CVE",
        "npm supply chain typosquatting attack",
        "OAuth2 PKCE authorization code interception",
        "SAST DAST SCA pipeline integration",
        "WAF bypass encoding obfuscation payload",
        "container escape runc CVE-2024-21626",
        "Redis unauthenticated RCE exploit",
        "DNS rebinding SSRF cloud metadata",
    ]
    fails = [q for q in queries if classify_language(q) == "unsupported"]
    assert fails == [], f"wrongly classified unsupported: {fails}"


def test_every_golden_set_v1_question_is_never_unsupported() -> None:
    fails = [
        item.id for item in load_golden_set() if classify_language(item.question) == "unsupported"
    ]
    assert fails == []


def test_every_golden_set_v2_turn_message_is_never_unsupported() -> None:
    fails = []
    for dialogue in load_dialogues():
        for index, turn in enumerate(dialogue.turns):
            if classify_language(turn.message) == "unsupported":
                fails.append(f"{dialogue.id}#{index}")
    assert fails == []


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


def test_a_bare_url_is_undetermined() -> None:
    assert classify_language("https://example.com/path?x=1") == "undetermined"


def test_empty_text_is_undetermined() -> None:
    assert classify_language("") == "undetermined"


# --- unlikely but required edge cases: positive evidence of a genuine other language -------


def test_a_russian_cyrillic_sentence_is_unsupported() -> None:
    assert classify_language("Как защитить приложение от SQL-инъекций?") == "unsupported"


def test_a_chinese_sentence_is_unsupported() -> None:
    assert classify_language("我们应该如何防止SQL注入攻击？") == "unsupported"


def test_an_arabic_sentence_is_unsupported() -> None:
    assert classify_language("كيف يمكنني منع حقن SQL في تطبيقي؟") == "unsupported"


def test_a_french_sentence_with_enough_signal_is_unsupported() -> None:
    text = (
        "Bonjour, je voudrais savoir comment prévenir une injection SQL dans mon "
        "application aujourd'hui, merci beaucoup."
    )
    assert classify_language(text) == "unsupported"


def test_a_german_sentence_with_enough_signal_is_unsupported() -> None:
    text = (
        "Ich spreche gerne über Softwaresicherheit und Datenschutz heute Abend bei uns "
        "zuhause, denn das Thema interessiert mich wirklich sehr."
    )
    assert classify_language(text) == "unsupported"


def test_an_italian_sentence_with_enough_signal_is_unsupported() -> None:
    text = "Vorrei sapere come prevenire oggi gli attacchi informatici, grazie mille, per favore."
    assert classify_language(text) == "unsupported"


def test_a_portuguese_sentence_with_one_incidental_es_overlap_is_still_unsupported() -> None:
    """Tolerates at most one shared English/Spanish-looking word (here Portuguese "de") --
    `eval.language_measure.detect_language`'s own binary tie-break would otherwise call this
    'es' on that single word alone."""
    text = "Ola, gostaria muito de saber como evitar ataques nesse sistema hoje, muito obrigado."
    assert classify_language(text) == "unsupported"


def test_mixed_english_and_spanish_in_one_message_never_classifies_as_unsupported() -> None:
    text = "Hello, necesito ayuda con mi aplicacion, please help me entender esto rapido."
    assert classify_language(text) != "unsupported"


def test_a_single_foreign_word_alone_is_not_enough_evidence() -> None:
    """A single French/German/etc. word (e.g. quoted, borrowed) is not, by itself, several
    distinct hits -- the minimum-hits bar must not be satisfied by one word."""
    assert classify_language("bonjour") != "unsupported"


# --- code/URLs/paths are stripped before BOTH the script and the stopword checks ------------


def test_a_code_block_with_cyrillic_identifiers_in_an_english_question_is_not_unsupported() -> None:
    """A code identifier inside a fenced block carries no language signal about the
    surrounding English prose -- the whole block is stripped before the non-Latin-script
    check runs, so it must never trigger the notice on its own."""
    text = (
        "```python\n"
        "def функция():\n"
        "    pass\n"
        "```\n"
        "How do I prevent SQL injection in my application today?"
    )
    assert classify_language(text) != "unsupported"


def test_a_url_with_a_cjk_path_segment_is_not_unsupported() -> None:
    """A URL's path segment can legitimately contain non-Latin characters (a localised
    site) -- the whole URL is stripped before the script check runs."""
    text = (
        "Check this out: https://example.com/文档/测试/路径 for more detail on this "
        "topic please."
    )
    assert classify_language(text) != "unsupported"


def test_a_real_russian_sentence_plus_a_code_block_is_still_unsupported() -> None:
    """Stripping the code block must never hide GENUINE foreign-language prose sitting
    right next to it."""
    text = "Как защитить приложение от SQL-инъекций?\n```python\ndef f():\n    pass\n```"
    assert classify_language(text) == "unsupported"
