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


def check_required_facts(answer_text: str, required_facts: tuple[str, ...]) -> list[str]:
    """Required facts/codes named by the item's own fixture that must appear in a
    non-abstained answer, matched after normalising both sides (case/diacritics/whitespace --
    see :func:`_normalize_for_fact_match`). Returns the missing ones, in their ORIGINAL form
    (empty list = all present)."""
    normalized_answer = _normalize_for_fact_match(answer_text)
    return [
        fact for fact in required_facts if _normalize_for_fact_match(fact) not in normalized_answer
    ]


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
