"""Deterministic, rule-based exam checks (T15.17.3, closes DEBT-066).

Three pure-Python checks, each a function of the item/turn's OWN already-computed fields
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
   OWASP code like ``"A01:2021"``) that MUST appear in a non-abstained answer. Case-sensitive
   substring match, by design (a deterministic check must never itself need fuzzy/LLM
   matching). ``required_facts`` defaults to ``()`` -- infrastructure-ready, not yet wired
   into ``eval/golden_set.jsonl``/``eval/golden_set_v2.jsonl`` (those two files are outside
   this block's declared ``touches``; see the ADR's "Self-reported boundaries" and this
   block's report for the follow-up).
"""

from __future__ import annotations

import re

from rag_app.generation import is_citation_only_or_empty

_BRACKET_RE = re.compile(r"\[([^\]]*\d[^\]]*)\]")
_DIGITS_RE = re.compile(r"\d+")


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
    """Required facts/codes named by the item's own fixture that must appear VERBATIM in a
    non-abstained answer. Returns the missing ones (empty list = all present)."""
    return [fact for fact in required_facts if fact not in answer_text]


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
