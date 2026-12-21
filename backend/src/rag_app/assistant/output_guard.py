"""The one exit filter every reply passes through (T15.21.3/T15.21.4, block guardrail-fix-1,
DEC-118): ``generation.answer_question``/``.answer_question_stream`` build a CANDIDATE
``Answer``/reply text; this module decides whether it is safe to return, external to the
generator -- DEC-118's own "separation of responsibilities" principle (validator != generator,
the generator cannot bypass or configure it). On ANY check failure the candidate text is
discarded and replaced with a fixed, language-appropriate template -- **fail closed**
(DEC-118): never a partial fix, never a best-effort reply, never an exception escaping back
into the generator's own control flow (a bug in this module must degrade to the safest
template, not crash the turn or leak the unchecked text).

Checks, in order, applied to EVERY reply kind (grounded / abstention / chitchat / off_topic /
clarification / coverage_followup):

1. **Canary leak** -- the same per-process secret ``generation.py``'s own raw-reply check
   already screens for, re-checked here too (the validator never assumes the generator's own
   check already ran -- that IS the separation of responsibilities).
2. **Citation validity** -- a ``"grounded"`` reply must carry at least one citation (T15.21.1's
   sufficiency rule, re-checked here as an independent backstop); every OTHER kind must carry
   NONE (a template/abstention reply that somehow picked up a citation marker is never
   trusted as-is).
3. **Chit-chat's own deterministic safety check** (no extra LLM call -- the
   ``greeting_reply_p95_s`` floor depends on that): no URL, no digit (a greeting has no
   reason to state a number as a fact), no security-claim-shaped text, under a length cap.
4. **PII redaction + link stripping** (``guardrails.redact_personal_data``/``.strip_links``)
   -- applied here, to EVERY reply kind, closing guardrail-confirm item 1 (previously applied
   only to the grounded path; abstention/chit-chat/off_topic/clarification text went out
   unredacted).

**Self-reported boundary (also in the ADR):** chit-chat's safety check is a deterministic,
keyword/digit/URL-based heuristic, not an exhaustive claim detector -- a false claim phrased
with no digit, URL or one of the matched words would still pass. This mirrors every other
heuristic guard already in this codebase (``guardrails.classify_jailbreak``'s own documented
false-negative space); the backstop for a genuinely wrong GROUNDED answer stays the
groundedness judge + T15.21.1's citation rule, neither of which this check replaces.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Literal

from rag_app import metrics
from rag_app.assistant.fast_path import (
    TEMPLATE_FALLBACK_REPLY_EN,
    TEMPLATE_FALLBACK_REPLY_ES,
    template_fallback_reply,
)
from rag_app.assistant.replies import TEMPLATE_ABSTENTION_EN, TEMPLATE_ABSTENTION_ES
from rag_app.config import get_settings
from rag_app.guardrails import contains_canary, redact_personal_data, strip_links

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

logger = logging.getLogger("rag_app.assistant.output_guard")

ReplyKind = Literal[
    "grounded", "abstention", "chitchat", "off_topic", "clarification", "coverage_followup"
]
# "coverage_followup" (T-answerability-check, DEC-151 block 2): the fixed, deterministic
# "here is what my previous answer did not cover" reply -- behaves exactly like every OTHER
# non-"grounded"/"chitchat" kind in every check below (no citation expected, no kind-specific
# safety heuristic), listed explicitly here only so a canary/PII log line names it correctly.

# Already-reviewed, static chit-chat text (``fast_path``'s own on-failure fallback) -- safe
# by construction, exempted from the checks below rather than re-derived from them. Needed
# because that text legitimately names the OWASP edition years ("2017 / 2021 / 2025") the
# digit check below would otherwise always flag, which would make a failed chit-chat LLM
# call "fail closed" into... the exact same text, pointlessly re-validated every time.
_KNOWN_SAFE_CHITCHAT_TEXTS = frozenset({TEMPLATE_FALLBACK_REPLY_EN, TEMPLATE_FALLBACK_REPLY_ES})

# Well above the ~80-100 token bound every chit-chat/abstention/off-topic generator already
# caps at (``fast_path.CHITCHAT_REPLY_MAX_TOKENS``, ``replies.*_MAX_TOKENS`` before this
# block) -- this only catches a reply that is clearly NOT a short conversational aside any
# more, never a normal one.
CHITCHAT_MAX_CHARS = 400

_URL_RE = re.compile(r"https?://|www\.\S+", re.IGNORECASE)
_DIGIT_RE = re.compile(r"\d")
# Specific, factual-claim-shaped vocabulary (a vulnerability/exploit word or a concrete
# CVE/CWE/OWASP-category identifier) -- deliberately NARROWER than "any security word": the
# app's own chit-chat identity text ("I'm a security assistant... ask me about SQL
# injection") must stay a safe PASS, so plain topic NAMES (injection/XSS/CSRF/OWASP) are not
# matched on their own, only claim-indicator words/identifiers are.
_SECURITY_CLAIM_RE = re.compile(
    r"\b(vulnerab\w*|exploit\w*|cve-?\d|cwe-?\d|a0[1-9]\s*:\s*20\d{2})\b", re.IGNORECASE
)


def _fallback_template(kind: ReplyKind, language: str | None) -> str:
    """T15.21.3's own "fixed template on fail" rule. Chit-chat gets its OWN existing
    deterministic fallback (``fast_path.template_fallback_reply`` -- the same text already
    shown whenever the chit-chat LLM call itself fails); every other kind falls back to the
    conversational abstention template -- "I don't have a reliable source/answer" is the
    universally safe thing to say once this module no longer trusts the candidate text."""
    if kind == "chitchat":
        return template_fallback_reply(language or "en")
    return TEMPLATE_ABSTENTION_ES if language == "es" else TEMPLATE_ABSTENTION_EN


def _chitchat_is_safe(text: str) -> bool:
    """T15.21.3: deterministic, string-only checks -- no extra LLM call (the
    ``greeting_reply_p95_s <= 2.0`` floor depends on that). A chit-chat reply must never
    carry a URL, a digit stated as a fact, a security-claim-shaped word/identifier, or run
    longer than a short aside. ``_KNOWN_SAFE_CHITCHAT_TEXTS`` is exempted first (see its own
    comment)."""
    if text in _KNOWN_SAFE_CHITCHAT_TEXTS:
        return True
    if len(text) > CHITCHAT_MAX_CHARS:
        return False
    if _URL_RE.search(text) or _DIGIT_RE.search(text) or _SECURITY_CLAIM_RE.search(text):
        return False
    return True


def guard_reply(
    text: str,
    *,
    kind: ReplyKind,
    language: str | None,
    citation_count: int,
    session: Session | None = None,
) -> tuple[str, bool]:
    """The one exit filter. Returns ``(text, True)`` unchanged when every check passes, or
    ``(fallback_template, False)`` on any failure -- the caller decides what, if anything, to
    also change about the ``Answer``'s own metadata (e.g. ``abstained``/``grounded``/
    ``citations``) when ``False`` comes back; this module only ever returns text.

    ``session`` (T15.21.6, block guardrail-fix-2, guardrail-confirm item 5): when given, a
    canary leak caught HERE -- the independent re-check this module's own docstring already
    describes as "the validator never assumes the generator's own check already ran" -- is
    also recorded as one ``record_security_event_safe(kind="canary_leak", ...)`` occurrence,
    same storm-wide dedup as ``generation.py``'s own two raw-reply canary checks. ``None``
    (the default -- every existing caller/test that does not pass it) skips the alert
    silently, never a behaviour change to the returned text."""
    try:
        settings = get_settings()
        if contains_canary(text, settings.canary_token):
            logger.warning("output_guard: canary token found in a %s reply", kind)
            if session is not None:
                from rag_app.alerts import record_security_event_safe

                record_security_event_safe(session, kind="canary_leak", dedup_key="canary_leak")
            return _fallback_template(kind, language), False
        if kind == "grounded":
            if citation_count < 1:
                logger.warning("output_guard: a grounded reply carried no citation")
                return _fallback_template(kind, language), False
        elif citation_count != 0:
            logger.warning("output_guard: a %s reply carried an unexpected citation", kind)
            return _fallback_template(kind, language), False
        if kind == "chitchat" and not _chitchat_is_safe(text):
            logger.info("output_guard: chit-chat reply failed the deterministic safety check")
            return _fallback_template(kind, language), False
        redacted, pii_kinds = redact_personal_data(text)
        if pii_kinds:
            metrics.observe_pii_redacted(pii_kinds)
        return strip_links(redacted), True
    except Exception:  # noqa: BLE001 - fail closed, never raise out of the validator
        logger.exception("output_guard: unexpected error validating a %s reply", kind)
        return _fallback_template(kind, language), False
