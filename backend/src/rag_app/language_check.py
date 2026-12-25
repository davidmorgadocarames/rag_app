"""Tri-state language classification for a raw query / a final reply. Re-uses
`rag_app.eval.language_measure`'s offline, dependency-free stopword-ratio heuristic
(`detect_language`/`_strip_non_signal`) -- see that module's own docstring for why no
language-detection library is a dependency anywhere in this repo; this does not add one
either.

`eval.language_measure.detect_language` is binary (``"en"``/``"es"``/``"undetermined"``):
"undetermined" covers BOTH "too few tokens to carry a signal" (a bare CVE id, a 3-word
greeting, a reply that is 100% code/citations) AND "a genuine EN/ES tie" (e.g. mixed-language
text), which is exactly right for a measurement script that must never guess. An explicit
notice for a message written in a language that is neither English nor Spanish needs a
NARROWER signal than that: only text with ENOUGH tokens to carry a language signal, and
ZERO hits in EITHER stopword set, may ever be called ``"unsupported"``. This module adds
exactly that one extra distinction, nothing else.

**Self-reported boundary, deliberate:** the bar is intentionally stronger than a simple
tie-break -- "has signal AND zero EN AND zero ES stopword hits" -- so a short/technical
English or Spanish message (a bare CVE id, a lone greeting) stays ``"undetermined"``, never
``"unsupported"``: a false "language not supported" notice on legitimate EN/ES security text
is the single most damaging failure mode a check like this one can have. A genuine third
language with real stopword overlap with English or Spanish (e.g. French "de"/"la", which
are also Spanish words) can still under-classify as ``"undetermined"`` rather than
``"unsupported"`` -- the same conservative, never-guess discipline `eval.language_measure`
already documents for its own binary result."""

from __future__ import annotations

from typing import Literal

from rag_app.eval.language_measure import (
    _WORD_RE,
    EN_STOPWORDS,
    ES_STOPWORDS,
    MIN_SIGNAL_TOKENS,
    _strip_non_signal,
    detect_language,
)

LanguageClass = Literal["en", "es", "undetermined", "unsupported"]


def classify_language(text: str) -> LanguageClass:
    """Return ``"en"``/``"es"`` (:func:`eval.language_measure.detect_language`'s own call,
    re-used unchanged), ``"unsupported"`` (enough signal tokens, zero EN and zero ES
    stopword hits -- the ONLY case the "language not supported" notice may fire on), or
    ``"undetermined"`` (too few tokens after stripping code/urls/citations/ids, or a
    genuine EN/ES tie such as mixed-language text -- never guessed either way)."""
    result = detect_language(text)
    if result == "en":
        return "en"
    if result == "es":
        return "es"
    cleaned = _strip_non_signal(text)
    tokens = [tok.lower() for tok in _WORD_RE.findall(cleaned)]
    if len(tokens) < MIN_SIGNAL_TOKENS:
        return "undetermined"
    en_hits = sum(1 for tok in tokens if tok in EN_STOPWORDS)
    es_hits = sum(1 for tok in tokens if tok in ES_STOPWORDS)
    if en_hits == 0 and es_hits == 0:
        return "unsupported"
    return "undetermined"  # a genuine EN/ES tie with signal (e.g. mixed-language text)
