"""Conversational replies for non-security intents (T14.3.1/T14.3.3/T14.3.4, block 14-D1;
rewritten by T15.21.2, block guardrail-fix-1, DEC-118): a clarifying question for
``ambiguous``, a polite redirect for ``off_topic``, and the conversational abstention that
replaces the literal ``generation._ABSTENTION_TEXT`` as the PRIMARY abstention path for every
conversational caller. None of these ever retrieve or cite -- that path stays reserved for
``security``/``followup`` (and, as a conservative fallback, a router error), unchanged by
this block.

**T15.21.2 (DEC-118, external-guardrail principle):** every reply here is now a FIXED,
deterministic, bilingual template -- never LLM-phrased, and never an extra LLM call. DEC-118
states plainly: an important behaviour (what the assistant may truthfully claim) must be
code OUTSIDE the generator, never left to a model's prompt-following alone, however well a
prompt has worked so far. ``clarifying_reply`` no longer echoes the router's own
``clarification`` free text either -- the router's ``"ambiguous"`` VERDICT (the
classification decision itself) is unchanged and still gates this branch, but the WORDS
shown to the user are now a fixed question with options computed in code (a static example
list, never retrieved -- the router's ``"ambiguous"`` verdict fires BEFORE any retrieval
runs, so there is nothing indexed to compute real suggestions from at that point).
``generate_abstention_reply``'s ``related_topics`` (the headings of chunks retrieval
actually found but did not ground an answer in) is still code-computed from real retrieval,
unchanged in spirit from before this block -- only the base sentence around it is no longer
LLM-phrased.

Every reply returned here still passes through ``assistant.output_guard.guard_reply``
(T15.21.3/T15.21.4) before it reaches the user -- this module only builds the candidate
text, it does not decide whether it is safe to show.

**DEC-143 secondary finding (block router-topic-fix), fixed here.** ``CLARIFYING_REPLY_EN/
ES`` and ``TEMPLATE_OFFTOPIC_EN/ES`` used to name a REAL corpus topic verbatim ("SQL
injection"/"inyección SQL", "broken access control"/"control de acceso") as a worked
example. That text is not an LLM prompt, but it IS fed back into
``assistant.memory.summarize_turn`` as the just-answered turn's "answer" (every caller --
``api.conversations._update_conversation_summary`` and ``eval.runner.evaluate_dialogues`` --
updates memory after an ``ambiguous``/``off_topic`` turn too, same as any other). Live-
reproduced (``scripts/eval/router_stability.py --dialogue-id dlg-followup-3-back-es``): an
off-topic turn's fixed redirect, naming "inyección SQL" as an example, made the SUMMARY
itself pick up "inyección SQL" as a new entity while the real topic ("control de acceso
roto") faded out of ``topics`` -- by the final follow-up turn, the DEC-143 router guard
(``router._correct_ungrounded_followup_topic``) found "SQL" genuinely grounded in that
(already corrupted) summary and did not fire; not a guard bug, a contamination one layer
upstream, caused by the exact SAME "a fixed example happens to name a real corpus topic"
pattern DEC-143 fixed in the router's own few-shots. Fixed by rewording all 4 templates to
describe the SAME kind of help (a vulnerability class, how to prevent it, how a ranking
changed between editions) without naming one verbatim -- still a genuinely useful example to
a human reader, but nothing a summarizer can mistake for real conversation content.

**DEC-148 = B (block chitchat-jokes):** a joke request is friendly chitchat (router.py's own
``_ROUTER_SYSTEM`` now says so), but it is never answered by the LLM -- same DEC-118
principle as every other reply in this module: the app picks ONE of :data:`JOKE_REPLIES`
(:func:`joke_reply`), never a model. :func:`is_joke_request` is the deterministic, code-level
detector :func:`rag_app.assistant.fast_path.generate_chitchat_reply` checks BEFORE making any
LLM call, so a joke request never reaches the model at all. The 3 jokes are fixed, short,
security-themed, bilingual-app-neutral ENGLISH text (the project's reply-authoring language,
per the user's own DEC-148 instruction) regardless of the detected conversation language --
deliberately not translated, unlike every other reply here, because there is nothing to
localise: a joke chosen from a short, curated, pre-approved set is either one of these three
exact strings or it is not one of them at all (the point of the golden-set check in
``eval/golden_set_v2.jsonl``'s ``chat-en-5`` item)."""

from __future__ import annotations

import random
import re
from collections.abc import Sequence

# --- T15.21.2: clarifying question for `ambiguous` (fixed question, code-computed options) -

CLARIFYING_REPLY_EN = (
    "Could you say a bit more about what you'd like help with? For example: a specific "
    "vulnerability class, how to prevent it, or how a topic's ranking changed between "
    "OWASP editions."
)
CLARIFYING_REPLY_ES = (
    "¿Podrías explicar un poco más qué necesitas? Por ejemplo: una clase de vulnerabilidad "
    "concreta, cómo prevenirla, o cómo cambió el puesto de un tema entre ediciones de OWASP."
)


def clarifying_reply(language: str) -> str:
    """T15.21.2 (DEC-118): a FIXED clarifying question -- never the router's own
    ``RouterOutput.clarification`` text. A static, code-defined example description, not
    retrieved and not LLM-authored: the router's ``"ambiguous"`` verdict fires before any
    retrieval runs, so there is no real per-query suggestion to compute here.

    **DEC-143 secondary finding (block router-topic-fix):** deliberately names NO specific
    real corpus topic (the pre-fix wording said "SQL injection"/"broken access control")
    -- see this module's own docstring for why: this text is fed back into
    ``assistant.memory.summarize_turn`` as the turn's "answer", and a named real topic there
    was mistaken for genuine conversation content, corrupting memory for a LATER turn's
    follow-up resolution."""
    return CLARIFYING_REPLY_ES if language == "es" else CLARIFYING_REPLY_EN


# --- T15.21.2: polite redirect for `off_topic` (fixed template, no LLM call) ---------------

TEMPLATE_OFFTOPIC_EN = (
    "That's outside what I can help with — I'm a security assistant grounded in the OWASP "
    "corpus. Ask me about a web application security topic, such as a specific "
    "vulnerability or how to defend against it."
)
TEMPLATE_OFFTOPIC_ES = (
    "Eso queda fuera de lo que puedo ayudar — soy un asistente de seguridad basado en el "
    "corpus de OWASP. Pregúntame sobre un tema de seguridad de aplicaciones web, como una "
    "vulnerabilidad concreta o cómo defenderte de ella."
)


def generate_offtopic_reply(language: str) -> str:
    """T15.21.2 (DEC-118): a FIXED, bilingual redirect -- no LLM call at all any more (it
    used to be LLM-phrased with this same text only as the on-failure fallback; now it is
    the only text, every time, for every ``off_topic`` turn).

    **DEC-143 secondary finding (block router-topic-fix):** see :func:`clarifying_reply`'s
    own docstring -- same reason this template no longer names a specific real corpus
    topic."""
    return TEMPLATE_OFFTOPIC_ES if language == "es" else TEMPLATE_OFFTOPIC_EN


# --- DEC-148 (block chitchat-jokes): a joke request is chitchat, answered by the app's own --
# fixed pick, never the LLM -------------------------------------------------------------------

JOKE_REPLIES: tuple[str, str, str] = (
    "Why do security engineers make terrible comedians? Every punchline gets flagged as an "
    "unvalidated input.",
    "I tried to tell a joke about injection attacks, but it kept escaping the delivery.",
    "My password manager told me a joke once. I still haven't cracked it.",
)

_JOKE_REQUEST_RE = re.compile(r"\bjokes?\b|\bchistes?\b", re.IGNORECASE)


def is_joke_request(query: str) -> bool:
    """``True`` when ``query`` asks for a joke, in English ("joke"/"jokes") or Spanish
    ("chiste"/"chistes") -- a deterministic, language-agnostic detector, checked by
    :func:`rag_app.assistant.fast_path.generate_chitchat_reply` BEFORE any LLM call (DEC-148).
    Deliberately narrow (only the explicit word, never generic "something funny"/"make me
    laugh" small talk): widening it further is a product decision for a later block, not
    assumed here."""
    return bool(_JOKE_REQUEST_RE.search(query))


def joke_reply() -> str:
    """ONE of the 3 fixed :data:`JOKE_REPLIES`, picked by the app -- never generated or
    phrased by an LLM (DEC-148, same external-guardrail principle as DEC-118). Which of the
    3 is returned is not meant to be predictable call to call (``random.choice``); every
    golden-set/test check on this function's output is on MEMBERSHIP in ``JOKE_REPLIES``,
    never on a specific one of them."""
    return random.choice(JOKE_REPLIES)


# --- T15.21.2/T15.21.1: conversational abstention (fixed template + code-computed topics) --

TEMPLATE_ABSTENTION_EN = (
    "I don't have a reliable source for that in the corpus. Try rephrasing your question, "
    "or ask about a related security topic."
)
TEMPLATE_ABSTENTION_ES = (
    "No tengo una fuente fiable para eso en el corpus. Intenta reformular tu pregunta, o "
    "pregúntame sobre un tema de seguridad relacionado."
)

_RELATED_TOPICS_SUFFIX_EN = " You could also ask me about: {topics}."
_RELATED_TOPICS_SUFFIX_ES = " También puedes preguntarme sobre: {topics}."

# DA-guardrail-fix-1-3 (fix round 1): a retrieved chunk's own heading reaches this template
# verbatim -- unlike every other reply kind, whose text goes through
# ``output_guard.guard_reply``'s PII/link checks, this string is trusted corpus metadata, not
# LLM text. It is still user-facing, so it gets its own small deterministic floor: strip
# control characters (incl. a bare ``\n``/``\r``) and bidi-override/zero-width characters (a
# heading crafted to visually spoof text direction or hide characters), collapse whitespace,
# cap length, and drop a topic outright if it contains a URL (a heading has no legitimate
# reason to carry one -- never partially stripped). Bounded today by the corpus being
# curated/manifest-checked at index time (guardrail-confirm item 7); this is a second,
# independent floor, not a replacement for that.
_TOPIC_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_TOPIC_BIDI_ZERO_WIDTH_RE = re.compile("[​-‏‪-‮⁦-⁩﻿]")
_TOPIC_URL_RE = re.compile(r"https?://|www\.\S+", re.IGNORECASE)
_TOPIC_MAX_CHARS = 80


def _strip_control_bidi_zero_width(text: str) -> str:
    """Control-char strip (incl. a bare ``\\n``/``\\r``) + bidi-override/zero-width strip +
    whitespace collapse -- the common part of the floor :func:`_sanitize_related_topic`
    applies, factored out so :func:`_sanitize_uncovered_phrase` (fix round 1,
    DA-answerability-check-1) can reuse it verbatim instead of duplicating the two regexes."""
    cleaned = _TOPIC_CONTROL_CHARS_RE.sub(" ", text)
    cleaned = _TOPIC_BIDI_ZERO_WIDTH_RE.sub("", cleaned)
    return " ".join(cleaned.split())


def _sanitize_related_topic(topic: str) -> str:
    """One related-topic heading, sanitised for this template -- see the module-level
    comment above for why. Returns ``""`` (dropped by the caller) when the topic contains a
    URL or is empty/whitespace-only after cleaning."""
    cleaned = _strip_control_bidi_zero_width(topic)
    if not cleaned or _TOPIC_URL_RE.search(cleaned):
        return ""
    return cleaned[:_TOPIC_MAX_CHARS]


def generate_abstention_reply(language: str, *, related_topics: Sequence[str] = ()) -> str:
    """T15.21.2 (DEC-118): the conversational abstention -- a FIXED, bilingual template, no
    LLM call at all any more (the project plan's 14.3 "an honest 'I don't know'" framing is
    unchanged; only the wording source changed, from an LLM phrasing of it to a literal
    sentence). ``related_topics`` (T14.3.4's own rule, unchanged): the headings of chunks
    retrieval actually found but did not ground an answer in -- real, code-computed from
    this turn's own retrieval, never invented -- appended, sanitised (see
    ``_sanitize_related_topic``), when non-empty, omitted entirely otherwise (no LLM involved
    in deciding whether/how to mention them either)."""
    template = TEMPLATE_ABSTENTION_ES if language == "es" else TEMPLATE_ABSTENTION_EN
    sanitized = [t for t in (_sanitize_related_topic(topic) for topic in related_topics) if t]
    if not sanitized:
        return template
    suffix = _RELATED_TOPICS_SUFFIX_ES if language == "es" else _RELATED_TOPICS_SUFFIX_EN
    return template + suffix.format(topics=", ".join(sanitized))


# --- T-answerability-check (DEC-151 block 2): partial coverage (DEC-094) + the "what is left
# to explain?" follow-up -- both FIXED, deterministic templates (same DEC-118 principle: an
# important behaviour is code outside the generator, never prompt-only), never an extra LLM
# call. The SAME marker pair is used to BUILD the partial-coverage sentence appended to a
# turn's own answer text (``partial_coverage_note``) and to EXTRACT it back out of
# ``last_turn`` on a later turn (``extract_uncovered_note``) -- the "existing mechanism" the
# follow-up reuses is ``assistant.memory``'s own ``last_turn`` (the previous Q+A pair, already
# read by ``understand()``/threaded into every conversational entry point since block
# 14-C1): the uncovered statement is part of the visible answer text, so it is already
# carried forward with no new persistence. ----------------------------------------------------

_UNCOVERED_MARKER_EN = "Not covered by the corpus:"
_UNCOVERED_MARKER_ES = "No cubierto por el corpus:"

# DA-answerability-check-1 (fix round 1, medium): unlike ``related_topics`` above (trusted
# corpus chunk headings), ``uncovered`` is LLM free text from the groundedness/sufficiency
# verifier call -- the SAME call that also reads the untrusted QUESTION (wrapped, but wrapping
# reduces rather than eliminates prompt-injection risk). It used to reach this template with
# none of the control/bidi/zero-width/length floor `_sanitize_related_topic` already applies
# to a lower-risk field. `GROUNDEDNESS_MAX_TOKENS=48` bounds the worst case to a short string
# and the module-level `guard_reply` every reply kind goes through still strips URLs/PII
# afterwards, so this was never an open exploit -- but it is a free-text surface that
# deserves the same floor, not a weaker one. No URL check here (unlike topics): `guard_reply`
# already strips URLs from the WHOLE answer text this note is appended to, so duplicating
# that check would be dead code, not extra safety.
_UNCOVERED_MAX_CHARS = 160


def _sanitize_uncovered_phrase(uncovered: str) -> str:
    """``uncovered`` sanitised with the same control/bidi/zero-width/length floor
    :func:`_sanitize_related_topic` applies to chunk headings -- see the comment above."""
    cleaned = _strip_control_bidi_zero_width(uncovered)
    return cleaned[:_UNCOVERED_MAX_CHARS]


def partial_coverage_note(language: str, uncovered: str) -> str:
    """The sentence appended to a PARTIAL-coverage answer's own text (DEC-094: "answer the
    covered part... state clearly what is not covered"). ``uncovered`` is the verifier's own
    short phrase (``generation.GroundednessVerdict.uncovered``) -- real, code-computed from
    this turn's own verification call, never invented here, sanitised before use (see
    ``_sanitize_uncovered_phrase``'s own comment)."""
    marker = _UNCOVERED_MARKER_ES if language == "es" else _UNCOVERED_MARKER_EN
    # Never falls back to the RAW, unsanitised phrase (that would defeat the point of the
    # floor): the only fallback is a generic, still-honest placeholder for the vanishingly
    # unlikely case where the whole phrase was control/bidi/zero-width characters.
    fallback = "algunos detalles" if language == "es" else "some details"
    cleaned = _sanitize_uncovered_phrase(uncovered) or fallback
    return f"{marker} {cleaned}."


_UNCOVERED_EXTRACT_RE = re.compile(
    rf"(?:{re.escape(_UNCOVERED_MARKER_EN)}|{re.escape(_UNCOVERED_MARKER_ES)})\s*(.+?)\.?\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def extract_uncovered_note(last_turn: str) -> str | None:
    """The uncovered phrase a PREVIOUS turn's own :func:`partial_coverage_note` line carries
    inside ``last_turn`` (``assistant.memory.format_last_turn``'s ``"User: ...\\nAssistant:
    ..."`` text -- the answer half, verbatim), or ``None`` when the previous turn carried no
    such line (it was not a partial-coverage answer). Matched on the LAST such line in the
    text (``re.MULTILINE`` + a non-greedy capture anchored to end-of-line) so a question that
    happens to echo the marker text is never mistaken for the real, trailing one the answer
    itself appended."""
    matches = list(_UNCOVERED_EXTRACT_RE.finditer(last_turn))
    if not matches:
        return None
    text = matches[-1].group(1).strip()
    return text or None


# L1 fix (bugs-now review 2026-12-23): these two patterns used `.search`, so a real NEW
# question that merely contains one of these phrasings anywhere -- e.g. "What's missing in
# my CSP header to stop XSS?" -- was swallowed into this fixed reply with no retrieval at
# all. Anchored to the WHOLE (stripped) message now, the same discipline
# `rag_app.assistant.fast_path.match_fast_path` already uses for greetings: an optional short
# polite lead-in, the fixed phrasing itself (the EN "left ... to explain/cover" idiom keeps
# its own optional tail, already part of that one fixed phrase, not a loophole for extra
# text), then only trailing punctuation/whitespace (plus a leading "¿"/"¡" for Spanish).
_COVERAGE_FOLLOWUP_MAX_LEN = 80
_COVERAGE_FOLLOWUP_LEAD_IN = (
    r"(?:(?:ok|okay|please|so|well|hey|hi|vale|bueno|oye|por favor)[\s,.!]*)?"
)
_COVERAGE_FOLLOWUP_RE_EN = re.compile(
    r"\s*" + _COVERAGE_FOLLOWUP_LEAD_IN + r"(?:what(?:'s| is| was) (?:left|not covered|missing)"
    r"(?: (?:for (?:you|me) )?to (?:explain|cover))?"
    r"|what (?:else )?(?:is|was) (?:not covered|missing)"
    r"|what did(?:n'?t) (?:you|it) cover"
    r"|what did (?:you|it) not cover)"
    r"[\s?!.,]*",
    re.IGNORECASE,
)
_COVERAGE_FOLLOWUP_RE_ES = re.compile(
    r"\s*"
    + _COVERAGE_FOLLOWUP_LEAD_IN
    + r"[¿¡]?\s*"
    + r"(?:qu[ée] (?:falta|queda) por (?:explicar|cubrir)"
    r"|qu[ée] no (?:cubriste|cubri[oó]|se cubri[oó])"
    r"|qu[ée] (?:te )?falta (?:por )?(?:cubrir|explicar))"
    r"[\s?!.,¿¡]*",
    re.IGNORECASE,
)


def match_coverage_followup_language(query: str) -> str | None:
    """``"en"``/``"es"`` when ``query`` is one of a SMALL, deliberately narrow set of fixed
    "what did you not cover?" phrasings (same narrowness discipline as
    :func:`is_joke_request` -- widening it to free-form paraphrases is a product decision for
    a later block, not assumed here), else ``None``. Deliberately independent of the LLM
    router: this is a meta-question about the ASSISTANT's OWN PREVIOUS REPLY, not a security
    question a retrieval pass could ever answer, so it is resolved the same way the chit-chat
    fast path is -- before any model call. L1 fix: the WHOLE (stripped) message must match --
    a short length cap is checked first (independent of the regex engine) so a long, unrelated
    message can never be mistaken for this fixed phrasing."""
    q = query.strip()
    if not q or len(q) > _COVERAGE_FOLLOWUP_MAX_LEN:
        return None
    if _COVERAGE_FOLLOWUP_RE_EN.fullmatch(q):
        return "en"
    if _COVERAGE_FOLLOWUP_RE_ES.fullmatch(q):
        return "es"
    return None


_COVERAGE_FOLLOWUP_REPLY_EN = "Here is what my previous answer did not cover: {uncovered}."
_COVERAGE_FOLLOWUP_REPLY_ES = "Esto es lo que mi respuesta anterior no cubrió: {uncovered}."


def coverage_followup_reply(language: str, uncovered: str) -> str:
    """The FIXED reply to a matched coverage-followup question -- lists the uncovered part
    ``extract_uncovered_note`` found in the previous turn, never retrieval/an LLM call."""
    template = _COVERAGE_FOLLOWUP_REPLY_ES if language == "es" else _COVERAGE_FOLLOWUP_REPLY_EN
    return template.format(uncovered=uncovered)
