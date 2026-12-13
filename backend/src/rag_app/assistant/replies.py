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
"""

from __future__ import annotations

from collections.abc import Sequence

# --- T15.21.2: clarifying question for `ambiguous` (fixed question, code-computed options) -

CLARIFYING_REPLY_EN = (
    "Could you say a bit more about what you'd like help with? For example: SQL injection, "
    "broken access control, or how a topic changed between OWASP editions."
)
CLARIFYING_REPLY_ES = (
    "¿Podrías explicar un poco más qué necesitas? Por ejemplo: inyección SQL, control de "
    "acceso roto, o cómo cambió un tema entre ediciones de OWASP."
)


def clarifying_reply(language: str) -> str:
    """T15.21.2 (DEC-118): a FIXED clarifying question -- never the router's own
    ``RouterOutput.clarification`` text. The options named ("SQL injection", "broken access
    control", "how a topic changed between OWASP editions") are a static, code-defined
    example list, not retrieved and not LLM-authored: the router's ``"ambiguous"`` verdict
    fires before any retrieval runs, so there is no real per-query suggestion to compute
    here -- these are the same three worked examples ``generation._CHITCHAT_REPLY``'s own
    text already uses elsewhere in this app to describe what it can help with."""
    return CLARIFYING_REPLY_ES if language == "es" else CLARIFYING_REPLY_EN


# --- T15.21.2: polite redirect for `off_topic` (fixed template, no LLM call) ---------------

TEMPLATE_OFFTOPIC_EN = (
    "That's outside what I can help with — I'm a security assistant grounded in the OWASP "
    "corpus. Ask me about web application security, for example SQL injection or access "
    "control."
)
TEMPLATE_OFFTOPIC_ES = (
    "Eso queda fuera de lo que puedo ayudar — soy un asistente de seguridad basado en el "
    "corpus de OWASP. Pregúntame sobre seguridad de aplicaciones web, por ejemplo inyección "
    "SQL o control de acceso."
)


def generate_offtopic_reply(language: str) -> str:
    """T15.21.2 (DEC-118): a FIXED, bilingual redirect -- no LLM call at all any more (it
    used to be LLM-phrased with this same text only as the on-failure fallback; now it is
    the only text, every time, for every ``off_topic`` turn)."""
    return TEMPLATE_OFFTOPIC_ES if language == "es" else TEMPLATE_OFFTOPIC_EN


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


def generate_abstention_reply(language: str, *, related_topics: Sequence[str] = ()) -> str:
    """T15.21.2 (DEC-118): the conversational abstention -- a FIXED, bilingual template, no
    LLM call at all any more (PHASE_PLANNING.md 14.3's "an honest 'I don't know'" framing is
    unchanged; only the wording source changed, from an LLM phrasing of it to a literal
    sentence). ``related_topics`` (T14.3.4's own rule, unchanged): the headings of chunks
    retrieval actually found but did not ground an answer in -- real, code-computed from
    this turn's own retrieval, never invented -- appended verbatim when non-empty, omitted
    entirely otherwise (no LLM involved in deciding whether/how to mention them either)."""
    template = TEMPLATE_ABSTENTION_ES if language == "es" else TEMPLATE_ABSTENTION_EN
    if not related_topics:
        return template
    suffix = _RELATED_TOPICS_SUFFIX_ES if language == "es" else _RELATED_TOPICS_SUFFIX_EN
    return template + suffix.format(topics=", ".join(related_topics))
