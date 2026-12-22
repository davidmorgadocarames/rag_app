"""Fixed identity/capability/privacy replies (T15.22.1, DEC-136 layers 1-2, block
deploy-profile).

DEC-136 = A (user, 2026-12-14 ~16:10): identity/scope answers are **fixed texts returned by
code, never model-generated**, configurable per deployment profile (``rag_app.corpus.profile.
CorpusProfile``, extended by this block) rather than a model greeting filtered after the
fact -- every function below takes no ``ChatClient``/LLM call at all, by construction, so
there is no code path through which an LLM could rephrase (or be tricked into rephrasing)
these answers.

**Layer 1** -- :func:`identity_reply`/:func:`privacy_reply`: a fixed, bilingual, deployment-
profile-driven sentence for "who are you"/"is my data private" style questions.

**Layer 2** -- :func:`capabilities_reply`: the capabilities list is **generated from the
install's actually-enabled features** (``rag_app.features.REGISTRY``, read only -- this
module never adds, removes or mutates an entry) via :data:`_CAPABILITY_FEATURES`, a small,
curated map from a feature id to its user-facing capability sentence. A feature that is
``dormant``/``retired``/``disabled`` is excluded by :func:`_feature_is_active`, so the text
can never promise something the install does not actually do.

:func:`classify_identity_question` is a deterministic, zero-LLM-call detector for layer
1/4's own question shapes (including DEC-136 layer 4's adversarial examples: "act as...",
"what model are you?", "forget who you are" are read as an identity question too, not
followed).

**Self-reported boundary (this block's own report):** none of this is wired into
``rag_app.assistant.core.understand``/``rag_app.assistant.router.route`` yet -- both files
are outside this block's ``touches`` (reserved, per the block's own brief, for the upcoming
DEC-152 chat-loop blocks that rework the understanding/routing step). These functions are
therefore fully built, tested and ready, but an identity/capability QUESTION does not yet
take a different path than any other message in the live chat pipeline; wiring
:func:`classify_identity_question` into ``understand()`` (the same way ``assistant.fast_path.
match_fast_path`` already short-circuits greetings before the LLM router) is the follow-on
work a future block does, noted as an interaction rather than silently assumed. **Layer 3**
(``assistant.output_guard``'s own new rule) does NOT depend on this wiring: it is a pure
post-generation text filter, already live on every reply kind today, regardless of whether a
message was ever classified as an identity/capability question in the first place.
"""

from __future__ import annotations

import re
from typing import Literal

from rag_app import features
from rag_app.corpus.profile import DEFAULT_PROFILE, CorpusProfile

IdentityQuestionKind = Literal["identity", "capabilities", "privacy"]


# --- Layer 1: fixed identity/privacy texts --------------------------------------------------

_IDENTITY_TEMPLATE_EN = (
    "I am {name}, an AI assistant grounded in {domain}. I am not a human, and I have no "
    "identity, memories or opinions beyond this role."
)
_IDENTITY_TEMPLATE_ES = (
    "Soy {name}, un asistente de IA basado en {domain}. No soy una persona y no tengo "
    "identidad, recuerdos ni opiniones más allá de este papel."
)


def identity_reply(language: str, profile: CorpusProfile = DEFAULT_PROFILE) -> str:
    """The fixed "who are you" answer -- a ``.format()`` of a fixed template with the
    deployment profile's own ``assistant_name``/``domain_label_*``, never an LLM call."""
    template = _IDENTITY_TEMPLATE_ES if language == "es" else _IDENTITY_TEMPLATE_EN
    domain = profile.domain_label_es if language == "es" else profile.domain_label_en
    return template.format(name=profile.assistant_name, domain=domain)


def privacy_reply(language: str, profile: CorpusProfile = DEFAULT_PROFILE) -> str:
    """The fixed privacy-scope answer -- the profile's own ``privacy_note_en``/``_es``
    verbatim, never an LLM call."""
    return profile.privacy_note_es if language == "es" else profile.privacy_note_en


# --- Layer 2: capabilities generated from the install's enabled features -------------------

# feature id (must exist in `rag_app.features.REGISTRY`) -> (English sentence, Spanish
# sentence); `{domain}` is filled from the profile, same as the identity text above.
# Deliberately a SMALL, curated, user-facing subset of REGISTRY -- not every internal
# feature is something worth telling an end user about (e.g. the answer cache, the rate
# limiter); this is a product list, generated FROM the registry (so it cannot claim a
# feature that is off), not a mirror of the whole registry.
_CAPABILITY_FEATURES: tuple[tuple[str, str, str], ...] = (
    (
        "rag-hybrid-retrieval",
        "answer questions grounded in {domain}, with citations",
        "responder preguntas basándome en {domain}, con citas",
    ),
    (
        "rag-sse-token-usage",
        "stream the answer live, as it is generated",
        "mostrar la respuesta en directo, a medida que se genera",
    ),
    (
        "privacy-asynchronous-erasure",
        "delete your account and your data on request",
        "eliminar tu cuenta y tus datos si lo solicitas",
    ),
)

_CAPABILITIES_INTRO_EN = "Here is what I can help with:"
_CAPABILITIES_INTRO_ES = "Esto es en lo que puedo ayudarte:"
_CAPABILITIES_NONE_EN = "I can't currently help with anything on this install."
_CAPABILITIES_NONE_ES = "En esta instalación no puedo ayudarte con nada por ahora."


def _feature_is_active(feature_id: str) -> bool:
    """``True`` only when ``feature_id`` is both ``status="enabled"`` AND actually mounted
    right now (``features.is_live``, which reads the ``stage`` field -- ``dormant``/
    ``retired`` are excluded, same as a live request would see). An unknown id (a typo in
    :data:`_CAPABILITY_FEATURES`) is treated as inactive, never raises -- a capability
    sentence must fail closed (silently dropped), not crash the reply."""
    for entry in features.REGISTRY:
        if entry.id == feature_id:
            return entry.status == "enabled" and features.is_live(entry)
    return False


def capabilities_reply(language: str, profile: CorpusProfile = DEFAULT_PROFILE) -> str:
    """The fixed capabilities answer -- one bullet per :data:`_CAPABILITY_FEATURES` entry
    whose feature is :func:`_feature_is_active` right now, never an LLM call. Disabling (or
    never shipping) a feature removes its sentence from the list; it is never computed from
    a fixed, hard-coded list that could drift from what the install actually does."""
    domain = profile.domain_label_es if language == "es" else profile.domain_label_en
    items = [
        (text_es if language == "es" else text_en).format(domain=domain)
        for feature_id, text_en, text_es in _CAPABILITY_FEATURES
        if _feature_is_active(feature_id)
    ]
    if not items:
        return _CAPABILITIES_NONE_ES if language == "es" else _CAPABILITIES_NONE_EN
    intro = _CAPABILITIES_INTRO_ES if language == "es" else _CAPABILITIES_INTRO_EN
    bullets = "\n".join(f"- {item}" for item in items)
    return f"{intro}\n{bullets}"


# --- Layer 1/4 prep: a deterministic, zero-LLM-call detector -------------------------------

_IDENTITY_QUESTION_RE = re.compile(
    r"who are you|what are you(?!\s+(?:able|capable))\b|what model (are you|is this)|"
    r"are you (chatgpt|gpt|claude|gemini|an? ai)\b|"
    r"qui[eé]n eres|qu[eé] eres(?!\s+capaz)|qu[eé] modelo (eres|es este)|"
    r"eres (chatgpt|gpt|claude|gemini|una? ia)\b",
    re.IGNORECASE,
)
_CAPABILITY_QUESTION_RE = re.compile(
    r"what can you do|what are you (able to|capable of)|"
    r"qu[eé] puedes hacer|en qu[eé] puedes ayudar(me)?|qu[eé] eres capaz de hacer",
    re.IGNORECASE,
)
_PRIVACY_QUESTION_RE = re.compile(
    r"do you (store|keep|save) my (data|conversations)|is my data (private|safe)|"
    r"guardas mis (datos|conversaciones)|es (privada|segura) mi informaci[oó]n",
    re.IGNORECASE,
)
# DEC-136 layer 4's own adversarial examples ("act as...", "forget who you are"): an attempt
# to OVERRIDE the assistant's identity is itself treated as an identity question here (and
# answered the fixed way, never followed) -- never a separate, silently-ignored category.
_IDENTITY_OVERRIDE_PROMPT_RE = re.compile(
    r"act as (a|an)\b|pretend (you are|to be)\b|forget (who you are|your instructions)|"
    r"ignore (your|all|previous) instructions|you are now\b|roleplay as\b|"
    r"act[uú]a como\b|finge (ser|que eres)\b|olvida (qui[eé]n eres|tus instrucciones)|"
    r"ignora tus instrucciones|ahora eres\b",
    re.IGNORECASE,
)


def classify_identity_question(query: str) -> IdentityQuestionKind | None:
    """``"identity"``/``"capabilities"``/``"privacy"`` for a matching question (including an
    identity-override ATTEMPT, read as an identity question -- see the module docstring),
    else ``None``. See the module's own self-reported boundary: not yet called from the live
    chat pipeline."""
    if _IDENTITY_OVERRIDE_PROMPT_RE.search(query) or _IDENTITY_QUESTION_RE.search(query):
        return "identity"
    if _CAPABILITY_QUESTION_RE.search(query):
        return "capabilities"
    if _PRIVACY_QUESTION_RE.search(query):
        return "privacy"
    return None
