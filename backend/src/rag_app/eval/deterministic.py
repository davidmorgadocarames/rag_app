"""Deterministic, rule-based exam checks (T15.17.3, closes DEBT-066).

Three pure-Python checks (plus a fourth added for T15.19.3, see below), each a function of
the item/turn's OWN already-computed fields
(never an extra LLM call): they block the gate on their own and can never be quarantined
(DEC-090 D1 is for judged items only -- see ``rag_app.eval.gate.NEVER_QUARANTINABLE_METRICS``,
which names these checks explicitly). A given answer therefore triggers (or does not
trigger) the SAME verdict on every run, independent of any LLM sampling variance -- a bare
``"[1]"`` answer fails on every single run, 3/3 (T15.17.3's own Done-when), because nothing
here calls an LLM at all.

1. **citation-only-or-empty** -- reuses ``rag_app.generation.is_citation_only_or_empty``, the
   SAME rule the F70 retry/abstain guard already applies at generation time. Checking it
   again here, independently, in the gate, is the actual fix for DEBT-066 (a judge once
   scored a bare ``"[1]"`` answer CORRECT): even if a future regression in the generation
   pipeline's own retry/abstain logic let one through, this check still blocks the gate --
   it does not trust the pipeline's own abstention decision.
2. **citation-invalid** -- a cited ``[n]`` outside the retrieved context's own range. A judge
   grading "is this faithful/correct" never notices a citation that points nowhere; this is
   a plain range check, no judgement involved.
3. **missing-required-fact** -- an item's own fixture MAY name verbatim strings (e.g. an
   OWASP code like ``"A01"``) that MUST appear in a non-abstained answer. The match is
   normalised (case-fold + strip diacritics + collapse whitespace) on BOTH sides (T15.17.7,
   exam-v2-facts) -- robust to how the SAME fact happens to be rendered (casing, an accented
   neighbour elsewhere in the sentence, incidental double spaces) but never to a genuinely
   MISSING fact: a deterministic check must never itself need fuzzy/LLM matching, only a
   normalised exact substring one. ``required_facts`` defaults to ``()`` -- a genuine no-op on
   any fixture row that does not set the key. Wired into the real
   ``eval/golden_set.jsonl``/``eval/golden_set_v2.jsonl`` for the answerable items where a
   fact is unambiguous and stable (T15.17.7); every other item is deliberately left unset
   where wording legitimately varies (see the ADR).

   **Negation fix.** A plain substring match alone is negation-blind -- a
   required fact ``"use X"`` is still a literal, contiguous substring of an answer that
   actually says the opposite ("do **not** use X"), so the original check incorrectly
   reported the fact as present. :func:`check_required_facts` now rejects a match whose
   occurrence has a negation marker (EN ``not``/``no``/``never``/``cannot``/``without``/an
   ``n't`` contraction, ES ``nunca``/``jamas``/``tampoco``/``ni``) anywhere in the SAME clause
   up to a few words before it (:func:`_same_clause_window` -- a short word window, not a
   fixed character count, so a filler/modal word in between, e.g. "do not actually use X" or
   "no debe usar X", does not defeat detection) -- UNLESS every occurrence of the fact in the
   answer is like that, in which case the fact is reported missing. A fact that already
   contains its own negation (e.g. a required fact that is itself a negative statement,
   ``"do not use eval()"``) is unaffected: the window checked is only the text strictly BEFORE
   the fact's own matched span, never inside it. Two constructions that contain a negation
   marker but are not themselves a negation are detected as fixed exceptions rather than
   flipped: double negation ("not uncommon to use X", "no es raro usar X") and the
   "not only X but also Y" / "no solo X sino tambien Y" correlative.
4. **abstention-reason** (T15.19.3, block abstain-contract, DEC-092/118) -- an item/turn's own
   fixture MAY name an ``expected_abstention_reason`` (one of
   ``rag_app.abstention.ABSTENTION_REASONS``): the pipeline's observed ``(abstained, reason)``
   must match it exactly, and an abstention with NO code at all
   (:func:`rag_app.abstention.check_abstention_contract`) is always a failure here, never
   silently accepted just because the answer happens to be abstained. A no-op when the
   fixture sets no expectation (every pre-existing item).
"""

from __future__ import annotations

import re
import unicodedata

from rag_app.abstention import check_abstention_contract
from rag_app.generation import is_citation_only_or_empty

_BRACKET_RE = re.compile(r"\[([^\]]*\d[^\]]*)\]")
_DIGITS_RE = re.compile(r"\d+")
_WHITESPACE_RE = re.compile(r"\s+")

# A negation marker found in the same CLAUSE as a matched fact's own span, up to this many
# WORDS before it, flips an otherwise-literal substring match -- "do not use X" negates a
# required fact "use X" even though "use X" is still a contiguous substring, and so does
# "do not actually use X" (one filler word in between) or "no debe usar X" (a modal in
# between). Word-based (not a fixed character count) so 1-2 filler/modal words between the
# marker and the fact no longer defeat detection, and bounded to the CURRENT clause only --
# scanning backward stops at a clause-boundary character ('.', ';', ':') or at a clause-level
# conjunction ('but'/'pero'/'sino') so an unrelated negation several clauses earlier in a long
# answer is never mistaken for negating THIS occurrence. EN+ES markers (an accented ES marker
# is already accent-stripped by `_normalize_for_fact_match` before this ever runs).
_NEGATION_WINDOW_WORDS = 6
# A comma is also a clause boundary -- "Without further ado, use X." must not let the leading
# "without" reach across the comma to negate "use X" in the next clause.
_CLAUSE_BOUNDARY_CHARS = frozenset(".;:,")
_CLAUSE_CONJUNCTIONS = frozenset({"but", "pero", "sino"})
_NEGATION_MARKER_RE = re.compile(
    r"\b(not|no|never|cannot|without|sin|nunca|jamas|tampoco|ni|\w+n't)\b"
)
# Deliberate exceptions where a negation marker is present but the sentence as a whole is NOT
# a negation -- detected as fixed phrases rather than general morphology/NLP, matching this
# module's own "plain-Python check, no fuzzy/LLM matching" rule (see the module docstring):
# - double negation ("not uncommon to use X", "no es raro usar X" -- both mean the opposite is
#   common/expected);
# - the "not only X but also Y" / "no solo X sino tambien Y" correlative (the fact is still
#   being asserted, just not EXCLUSIVELY);
# - set phrases built on "without"/"sin" or "never"/"no"/"nunca" that are not actually negating
#   the fact that follows them ("without further ado, use X", "sin duda, usa X", "never forget
#   to use X", "no olvides usar X") -- these still fire the marker regex above when the comma
#   boundary above does not apply (e.g. no comma at all), so they are matched explicitly.
_DOUBLE_NEGATION_RE = re.compile(r"\bnot\s+un\w+\b|\bno\s+es\s+(raro|infrecuente|inusual)\b")
_CORRELATIVE_RE = re.compile(r"\bnot\s+only\b|\bno\s+solo\b")
_IDIOM_NOT_NEGATION_RE = re.compile(
    r"\bwithout\s+(further\s+ado|doubt|question|fail)\b"
    r"|\bsin\s+(duda|falta)\b"
    r"|\bnever\s+forget\b"
    r"|\b(no|nunca)\s+olvides\b"
)


def _normalize_for_fact_match(text: str) -> str:
    """Case/diacritic/whitespace-insensitive form used by :func:`check_required_facts` for
    BOTH the answer text and each required fact -- NFKD-decompose, drop combining marks
    (accents), casefold, and collapse any run of whitespace to a single space. Two strings
    that normalise to the same value are the SAME fact as far as this check is concerned; two
    that do not are genuinely different, so a truly missing fact still fails."""
    decomposed = unicodedata.normalize("NFKD", text)
    without_marks = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return _WHITESPACE_RE.sub(" ", without_marks.casefold()).strip()


def check_citation_validity(answer_text: str, n_chunks: int) -> bool:
    """True when every ``[n]`` marker in ``answer_text`` is within ``1..n_chunks`` -- no
    hallucinated citation number (the rank-claim/F70 guards in ``generation.py`` check WHAT
    is said; this checks WHICH source is named). ``n_chunks == 0`` with no markers at all is
    vacuously valid (a chit-chat/clarifying/off-topic reply never cites anything)."""
    markers = {
        int(digits)
        for group in _BRACKET_RE.findall(answer_text)
        for digits in _DIGITS_RE.findall(group)
    }
    return all(1 <= marker <= n_chunks for marker in markers)


def _same_clause_window(normalized_answer: str, match_start: int) -> str:
    """The last :data:`_NEGATION_WINDOW_WORDS` words of the SAME clause immediately before
    ``match_start`` -- scanning backward token by token, stopping (without including the
    stopping token) at a clause-boundary character or a clause-level conjunction. Returns the
    words in their original order, space-joined."""
    words: list[str] = []
    for token in reversed(normalized_answer[:match_start].split()):
        if any(ch in _CLAUSE_BOUNDARY_CHARS for ch in token):
            break
        if token in _CLAUSE_CONJUNCTIONS:
            break
        words.append(token)
        if len(words) == _NEGATION_WINDOW_WORDS:
            break
    words.reverse()
    return " ".join(words)


def _is_negated_occurrence(normalized_answer: str, match_start: int) -> bool:
    """True when the same-clause window immediately before ``match_start`` (see
    :func:`_same_clause_window`) contains a negation marker -- see
    :func:`check_required_facts`'s own docstring addition on the negation fix -- UNLESS that
    window is actually a double negation, a "not only ... but also" correlative, or a fixed
    idiom built on a negation marker that is not itself negating the fact (see
    :data:`_DOUBLE_NEGATION_RE`/:data:`_CORRELATIVE_RE`/:data:`_IDIOM_NOT_NEGATION_RE`)."""
    window = _same_clause_window(normalized_answer, match_start)
    if (
        _DOUBLE_NEGATION_RE.search(window)
        or _CORRELATIVE_RE.search(window)
        or _IDIOM_NOT_NEGATION_RE.search(window)
    ):
        return False
    return bool(_NEGATION_MARKER_RE.search(window))


def check_required_facts(answer_text: str, required_facts: tuple[str, ...]) -> list[str]:
    """Required facts/codes named by the item's own fixture that must appear in a
    non-abstained answer, matched after normalising both sides (case/diacritics/whitespace --
    see :func:`_normalize_for_fact_match`). Returns the missing ones, in their ORIGINAL form
    (empty list = all present).

    A fact is only counted present if at least one of its (possibly
    several) occurrences in the answer is NOT immediately preceded by a negation marker --
    see :func:`_is_negated_occurrence`. A fact every occurrence of which is negated (e.g. the
    only mention of "use parameterized queries" in the answer is "do not use parameterized
    queries") is reported missing, exactly like a fact that never appears at all."""
    normalized_answer = _normalize_for_fact_match(answer_text)
    missing: list[str] = []
    for fact in required_facts:
        normalized_fact = _normalize_for_fact_match(fact)
        if not normalized_fact:
            continue
        occurrences = [
            match.start() for match in re.finditer(re.escape(normalized_fact), normalized_answer)
        ]
        if not occurrences:
            missing.append(fact)
            continue
        if all(_is_negated_occurrence(normalized_answer, start) for start in occurrences):
            missing.append(fact)
    return missing


def check_item(
    answer_text: str,
    *,
    abstained: bool,
    n_chunks: int,
    required_facts: tuple[str, ...] = (),
) -> list[str]:
    """All P3 checks for one answer. Empty list = PASS. Never run on a genuine abstention (an
    abstention makes no claim at all, so there is nothing to check -- same rule
    ``rag_app.eval.runner.evaluate``/``evaluate_dialogues`` already apply when they skip the
    correctness judge on an abstained answer)."""
    if abstained:
        return []
    failures: list[str] = []
    if is_citation_only_or_empty(answer_text):
        failures.append("citation-only-or-empty: answer has no real body")
    if not check_citation_validity(answer_text, n_chunks):
        failures.append("citation-invalid: a cited [n] is outside the retrieved context")
    missing = check_required_facts(answer_text, required_facts)
    if missing:
        failures.append(f"missing-required-fact: {missing}")
    return failures


def check_abstention_reason(
    *, abstained: bool, reason: str | None, expected_reason: str | None
) -> list[str]:
    """T15.19.3: when the item/turn's own fixture names ``expected_reason``, the pipeline's
    observed ``(abstained, reason)`` must match it exactly. ``expected_reason is None`` (every
    item without an expectation) is a vacuous no-op, same convention as
    :func:`check_required_facts`'s empty tuple -- unlike :func:`check_item`, this check is NOT
    skipped on an abstained answer: an abstention is exactly the thing it is checking."""
    if expected_reason is None:
        return []
    if not abstained:
        return [f"abstention-reason-missing: expected {expected_reason!r} but did not abstain"]
    if not check_abstention_contract(abstained, reason):
        return [
            "abstention-reason-missing: abstained with no valid reason code "
            f"(expected {expected_reason!r})"
        ]
    if reason != expected_reason:
        return [f"abstention-reason-mismatch: expected {expected_reason!r}, got {reason!r}"]
    return []
