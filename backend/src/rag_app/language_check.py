"""Tri-state language classification for a raw query / a final reply. Re-uses
`rag_app.eval.language_measure`'s offline, dependency-free stopword-ratio heuristic
(`detect_language`/`_strip_non_signal`) -- see that module's own docstring for why no
language-detection library is a dependency anywhere in this repo; this does not add one
either.

A short/technical English or Spanish security question is naturally stopword-poor
(acronyms, tool names, CVE-style ids, imperative noun-phrases: "OWASP Top 10 2021 injection
mitigations", "nmap -sV scan flags"). The ABSENCE of an English or Spanish stopword is
therefore never, by itself, evidence that a message is written in some OTHER language --
re-verified directly against a real golden-set chitchat item ("Tell me a joke") and a sample
of realistic technical queries, both of which carry zero English/Spanish stopwords while
still being perfectly ordinary English.

``classify_language`` only ever returns ``"unsupported"`` on POSITIVE evidence of a specific
other language:

1. **A non-Latin script dominates the letters** (Cyrillic, CJK/Hiragana/Katakana/Hangul,
   Arabic, Hebrew, Devanagari, Greek) -- English/Spanish text typed on a Latin keyboard never
   contains more than a stray character of any of these.
2. **Enough distinctive function words from one specific other Latin-script language**
   (French/German/Italian/Portuguese, each its own small curated word list) are present, with
   at most one incidental English/Spanish stopword overlap (a single shared preposition like
   Portuguese "de"/French "la" is tolerated; several would mean the text is more plausibly
   English/Spanish, or genuinely mixed, than a clean foreign sentence).

Everything else -- including a message with zero English/Spanish stopwords and no positive
foreign-language evidence either -- stays ``"undetermined"``, the same "never guess" result
`eval.language_measure` already returns, and reaches the normal pipeline unchanged."""

from __future__ import annotations

from typing import Literal

from rag_app.eval.language_measure import (
    _WORD_RE,
    EN_STOPWORDS,
    ES_STOPWORDS,
    _strip_non_signal,
    detect_language,
)

LanguageClass = Literal["en", "es", "undetermined", "unsupported"]

# Cyrillic, CJK (Han + Hiragana/Katakana + Hangul), Arabic, Hebrew, Devanagari, Greek.
_NON_LATIN_SCRIPT_RANGES: tuple[tuple[int, int], ...] = (
    (0x0400, 0x04FF),  # Cyrillic
    (0x4E00, 0x9FFF),  # CJK Unified Ideographs
    (0x3040, 0x30FF),  # Hiragana + Katakana
    (0xAC00, 0xD7A3),  # Hangul syllables
    (0x0600, 0x06FF),  # Arabic
    (0x0750, 0x077F),  # Arabic Supplement
    (0x0590, 0x05FF),  # Hebrew
    (0x0900, 0x097F),  # Devanagari
    (0x0370, 0x03FF),  # Greek
)
# A single stray non-Latin character (a pasted symbol, an emoji-adjacent glyph) is not
# treated as evidence; this many distinct letters only ever occurs by someone actually
# writing in that script.
_MIN_NON_LATIN_LETTERS = 3


def _count_non_latin_script_letters(text: str) -> int:
    count = 0
    for ch in text:
        if not ch.isalpha():
            continue
        cp = ord(ch)
        if any(lo <= cp <= hi for lo, hi in _NON_LATIN_SCRIPT_RANGES):
            count += 1
    return count


# Small, curated function-word lists for a few common other Latin-script languages --
# distinctive, high-frequency words, not an exhaustive dictionary. Overlap with the EN/ES
# stopword lists is tolerated (the "at most one shared hit" rule below handles it); these
# lists are deliberately NOT cross-checked against EN_STOPWORDS/ES_STOPWORDS for that reason.
FR_WORDS = frozenset(
    {
        "bonjour",
        "salut",
        "merci",
        "je",
        "tu",
        "il",
        "elle",
        "nous",
        "vous",
        "ils",
        "elles",
        "et",
        "ou",
        "mais",
        "donc",
        "avec",
        "sans",
        "dans",
        "chez",
        "depuis",
        "pendant",
        "avant",
        "aujourd",
        "hui",
        "maintenant",
        "toujours",
        "jamais",
        "encore",
        "deja",
        "déjà",
        "où",
        "quand",
        "comment",
        "pourquoi",
        "mon",
        "ton",
        "son",
        "notre",
        "votre",
        "leur",
        "cette",
        "cet",
        "ces",
        "etre",
        "être",
        "avoir",
        "tres",
        "très",
        "aussi",
        "beaucoup",
        "voudrais",
    }
)
DE_WORDS = frozenset(
    {
        "ich",
        "du",
        "er",
        "sie",
        "wir",
        "ihr",
        "und",
        "oder",
        "aber",
        "auch",
        "sehr",
        "nicht",
        "kein",
        "bei",
        "fur",
        "für",
        "von",
        "nach",
        "uber",
        "über",
        "unter",
        "innerhalb",
        "ausserhalb",
        "außerhalb",
        "bitte",
        "danke",
        "heute",
        "morgen",
        "gestern",
        "jetzt",
        "dann",
        "wenn",
        "denn",
        "also",
        "noch",
        "schon",
        "nur",
        "immer",
        "nie",
        "hier",
        "dort",
        "wie",
        "wer",
        "wo",
        "wann",
        "warum",
        "mein",
        "dein",
        "wirklich",
        "gerne",
        "zuhause",
        "uns",
        "mich",
        "dich",
        "das",
        "kann",
    }
)
IT_WORDS = frozenset(
    {
        "ciao",
        "buongiorno",
        "grazie",
        "vorrei",
        "sapere",
        "come",
        "posso",
        "prevenire",
        "oggi",
        "domani",
        "ieri",
        "mille",
        "favore",
        "perche",
        "perché",
        "adesso",
        "ora",
        "quindi",
        "dunque",
        "inoltre",
        "comunque",
        "purtroppo",
        "finalmente",
        "gli",
        "questo",
        "questa",
        "questi",
        "queste",
        "molto",
        "troppo",
        "gia",
        "già",
        "ancora",
        "mai",
        "sempre",
        "qui",
        "qua",
        "sono",
    }
)
PT_WORDS = frozenset(
    {
        "ola",
        "olá",
        "obrigado",
        "obrigada",
        "gostaria",
        "muito",
        "saber",
        "como",
        "evitar",
        "na",
        "minha",
        "meu",
        "hoje",
        "amanha",
        "amanhã",
        "ontem",
        "agora",
        "sempre",
        "nunca",
        "tambem",
        "também",
        "pouco",
        "ja",
        "já",
        "ainda",
        "entao",
        "então",
        "aqui",
        "ali",
        "nao",
        "não",
        "sim",
        "voce",
        "você",
        "nos",
        "nós",
        "eles",
        "elas",
        "isso",
        "isto",
        "favor",
    }
)

_OTHER_LATIN_LANGUAGES: tuple[frozenset[str], ...] = (FR_WORDS, DE_WORDS, IT_WORDS, PT_WORDS)
# Several distinct hits in ONE language's list -- a single incidental word is not enough.
_FOREIGN_MIN_HITS = 3
# At most one shared English/Spanish stopword tolerated (e.g. Portuguese "de", French "la") --
# several would mean the text is more plausibly English/Spanish (or genuinely mixed) than a
# clean foreign sentence.
_EN_ES_NOISE_MAX = 1


def classify_language(text: str) -> LanguageClass:
    """Return ``"unsupported"`` on positive evidence of a specific other language (checked
    FIRST -- see the module docstring; a single incidental English/Spanish-looking word, e.g.
    Portuguese "de"/French "la", must never make a genuinely foreign sentence pass as
    English/Spanish just because :func:`eval.language_measure.detect_language`'s own binary
    tie-break happens to lean that way on one shared word). Otherwise falls through to that
    same binary call unchanged (``"en"``/``"es"``/``"undetermined"``) -- a stopword-poor but
    otherwise ordinary English/Spanish message (a short/technical security question) never
    reaches the positive-evidence bar above and stays whatever that call already says.

    Both the non-Latin-script check AND the stopword checks run on ``text`` with code/URLs/
    ids already stripped (:func:`eval.language_measure._strip_non_signal`) -- a code block,
    inline code or a URL/path can legitimately contain non-Latin characters (an identifier
    name, a localised path segment) that carry no language signal about the surrounding
    English/Spanish prose at all; counting them as positive evidence would fire a needless
    notice on an otherwise ordinary EN/ES question."""
    cleaned = _strip_non_signal(text)
    if _count_non_latin_script_letters(cleaned) >= _MIN_NON_LATIN_LETTERS:
        return "unsupported"
    tokens = [tok.lower() for tok in _WORD_RE.findall(cleaned)]
    en_es_hits = sum(1 for tok in tokens if tok in EN_STOPWORDS or tok in ES_STOPWORDS)
    if en_es_hits <= _EN_ES_NOISE_MAX:
        for words in _OTHER_LATIN_LANGUAGES:
            if sum(1 for tok in tokens if tok in words) >= _FOREIGN_MIN_HITS:
                return "unsupported"
    result = detect_language(text)
    if result == "en":
        return "en"
    if result == "es":
        return "es"
    return "undetermined"
