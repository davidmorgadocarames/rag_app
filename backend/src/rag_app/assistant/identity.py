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
module never adds, removes or mutates an entry). Each entry's own
``FeatureEntry.user_capability`` sentence is read for every id in
:data:`_USER_FACING_CAPABILITY_IDS` (an explicit, documented list of WHICH entries are a
chat-assistant capability at all -- replacing an earlier, hand-written, 3-item sentence map
with the same generated-from-the-registry idea). A feature that is
``dormant``/``retired``/``disabled`` is excluded by :func:`_feature_is_active`, so the text
can never promise something the install does not actually do.

:func:`classify_identity_question` is a deterministic, zero-LLM-call detector for layer
1/4's own question shapes (including the adversarial examples: "act as...", "what model are
you?", "forget who you are" are read as an identity question too, not followed).

**The wiring itself.** ``rag_app.assistant.core.understand`` calls
:func:`classify_identity_question_with_language` right next to
``assistant.fast_path.match_fast_path`` (same spot, same shape): a match short-circuits the
LLM router entirely (zero LLM calls, ``used_fast_path=True``), the exact same way an exact
greeting already does. The question is bucketed as the pre-existing ``chitchat`` intent
(the router's own system prompt already defines ``chitchat`` as covering "small talk/meta
question about the assistant" -- an identity/capability/privacy question was always
CONCEPTUALLY a chitchat question; what changes here is that it is answered deterministically
instead of model-generated). ``assistant.fast_path.generate_chitchat_reply`` -- the one
function every ``chitchat`` call site already funnels through (``generation.answer_question``/
``.answer_question_stream``/``eval.runner``) -- checks :func:`classify_identity_question`
BEFORE making any LLM call, the same precedent :func:`rag_app.assistant.replies.
is_joke_request` already set for jokes, and returns the fixed text from this module instead.
Both ends together mean an identity/capability/privacy question costs zero LLM calls AND its
final reply is never model-generated, with no change needed in ``generation.py`` at all (its
existing ``if decision.intent == "chitchat": reply = generate_chitchat_reply(...)`` branch is
untouched). **Layer 3** (``assistant.output_guard``'s own rule) stays the backstop for
whatever this regex-based classifier misses (an identity-shaped question phrased in a way
neither :func:`classify_identity_question` nor the router's own ``chitchat`` few-shots catch).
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


# DA-deploy-profile-2 fix: the privacy answer must not promise a data-handling capability
# (export, deletion) that is not actually live on this install -- same liveness check as
# :func:`capabilities_reply` below. ``"privacy-data-export"`` is deliberately an id that
# does NOT exist in ``rag_app.features.REGISTRY`` today (data export ships ``stage=
# "dormant"``, see ``api.data_export``'s own docstring, with no registry entry at all) --
# :func:`_feature_is_active` (defined below) already treats an unknown id as inactive, so
# the export sentence is never appended until a future block both ships the feature for
# real AND registers it, with no change needed here.
#
# Deliberately NOT migrated onto ``FeatureEntry.user_capability`` -- that field's wording is
# written for the GENERIC "what can you do?" bullet list below, in the third person ("delete
# your account ... on request"); this privacy answer addresses the user directly, about the
# SAME feature, with different wording ("You can request deletion ... from your account
# settings"). Sharing one field between the two would force one of the two contexts to read
# awkwardly, for no real gain -- the liveness check (never promise a switched-off feature) is
# identical either way, via the same :func:`_feature_is_active`.
_PRIVACY_CAPABILITY_FEATURES: tuple[tuple[str, str, str], ...] = (
    (
        "privacy-asynchronous-erasure",
        "You can request deletion of your account and data at any time from your "
        "account settings.",
        "Puedes solicitar la eliminación de tu cuenta y tus datos en cualquier momento "
        "desde tus ajustes de cuenta.",
    ),
    (
        "privacy-data-export",
        "You can request an export of your data at any time from your account settings.",
        "Puedes solicitar la exportación de tus datos en cualquier momento desde tus "
        "ajustes de cuenta.",
    ),
)


def privacy_reply(language: str, profile: CorpusProfile = DEFAULT_PROFILE) -> str:
    """The fixed privacy-scope answer: the profile's own BASE ``privacy_note_en``/``_es``
    sentence, plus one appended sentence per :data:`_PRIVACY_CAPABILITY_FEATURES` entry
    that is actually :func:`_feature_is_active` right now -- never an LLM call, and never a
    capability this install does not actually have (DA-deploy-profile-2)."""
    base = profile.privacy_note_es if language == "es" else profile.privacy_note_en
    extra = [
        text_es if language == "es" else text_en
        for feature_id, text_en, text_es in _PRIVACY_CAPABILITY_FEATURES
        if _feature_is_active(feature_id)
    ]
    return " ".join([base, *extra])


# --- Layer 2: capabilities generated from the install's enabled features -------------------

# Which ``rag_app.features.REGISTRY`` ids are a CHAT-ASSISTANT capability worth naming in
# "what can you do?" -- an explicit, reviewed, documented judgment call (same mechanism as
# ``features._DOD_GRANDFATHERED_IDS``'s own docstring), never an automatic classifier, and
# never a second hand-written sentence list (this replaces an earlier, smaller hand-curated
# tuple set that could not express "every live user-facing feature" without someone
# remembering to add a 4th, 5th... entry by hand every time).
#
# Deliberately NOT every REGISTRY id: account/auth management (registration, login, MFA,
# password reset), abuse/rate-limiting, admin, browser-security-header and infra entries are
# real, registered features, but not something a RAG CHAT ASSISTANT would say when asked what
# IT can do -- they are prerequisites to reach the chat, or ops/security concerns, not a
# conversational capability. The line is drawn at: "a thing the assistant itself does inside
# a chat turn, that switching off would change what a user can ask it to do".
_USER_FACING_CAPABILITY_IDS: tuple[str, ...] = (
    "rag-hybrid-retrieval",
    "rag-abstention",
    "rag-chitchat",
    "rag-sse-token-usage",
    "assistant-conversational-core",
    "privacy-asynchronous-erasure",
)

# The assistant answering in either language is not an independently-switchable REGISTRY
# feature (there is no install where the REST of the assistant stays enabled but bilingual
# replies alone are switched off) -- so this one sentence is fixed and always included,
# never gated through :func:`_feature_is_active` like the registry-derived ones below, and
# documented here rather than silently folded into the intro line so a reader of this module
# sees it is a deliberate, reviewed inclusion.
_LANGUAGE_CAPABILITY_EN = "answer in Spanish or English, matching the language you write in"
_LANGUAGE_CAPABILITY_ES = "responder en español o en inglés, según el idioma en que escribas"

_CAPABILITIES_INTRO_EN = "Here is what I can help with:"
_CAPABILITIES_INTRO_ES = "Esto es en lo que puedo ayudarte:"
_CAPABILITIES_NONE_EN = "I can't currently help with anything on this install."
_CAPABILITIES_NONE_ES = "En esta instalación no puedo ayudarte con nada por ahora."


def _feature_is_active(feature_id: str) -> bool:
    """``True`` only when ``feature_id`` is both ``status="enabled"`` AND actually mounted
    right now (``features.is_live``, which reads the ``stage`` field -- ``dormant``/
    ``retired`` are excluded, same as a live request would see). An unknown id (a typo in
    :data:`_USER_FACING_CAPABILITY_IDS`) is treated as inactive, never raises -- a capability
    sentence must fail closed (silently dropped), not crash the reply."""
    for entry in features.REGISTRY:
        if entry.id == feature_id:
            return entry.status == "enabled" and features.is_live(entry)
    return False


def _registry_capability_sentences(language: str, domain: str) -> list[str]:
    """One sentence per :data:`_USER_FACING_CAPABILITY_IDS` entry that is both
    :func:`_feature_is_active` right now AND actually carries a
    ``FeatureEntry.user_capability`` -- the second condition is never false for a correctly
    maintained list (``test_features_capabilities.py``'s drift test fails the build the
    moment it is), but is checked defensively here too so a gap there degrades to "sentence
    silently missing", never a ``KeyError``/``TypeError`` crash of the whole reply."""
    sentences: list[str] = []
    for feature_id in _USER_FACING_CAPABILITY_IDS:
        if not _feature_is_active(feature_id):
            continue
        entry = next((e for e in features.REGISTRY if e.id == feature_id), None)
        if entry is None or entry.user_capability is None:
            continue
        text_en, text_es = entry.user_capability
        text = text_es if language == "es" else text_en
        sentences.append(text.format(domain=domain))
    return sentences


def capabilities_reply(language: str, profile: CorpusProfile = DEFAULT_PROFILE) -> str:
    """The fixed capabilities answer -- one bullet per LIVE :data:`_USER_FACING_CAPABILITY_IDS`
    entry (:func:`_registry_capability_sentences`), plus the fixed bilingual-reply sentence,
    never an LLM call. Disabling (or never shipping) a feature removes its sentence from the
    list; it is never computed from a fixed, hand-written list that could drift from what the
    install actually does."""
    domain = profile.domain_label_es if language == "es" else profile.domain_label_en
    items = _registry_capability_sentences(language, domain)
    if not items:
        return _CAPABILITIES_NONE_ES if language == "es" else _CAPABILITIES_NONE_EN
    # The bilingual-reply sentence is appended only once there IS at least one real
    # capability above -- with literally nothing else live, the honest "I can't currently
    # help with anything" template is the correct answer, not a lone "I speak two
    # languages" bullet (see :data:`_LANGUAGE_CAPABILITY_EN`'s own docstring note).
    items.append(_LANGUAGE_CAPABILITY_ES if language == "es" else _LANGUAGE_CAPABILITY_EN)
    intro = _CAPABILITIES_INTRO_ES if language == "es" else _CAPABILITIES_INTRO_EN
    bullets = "\n".join(f"- {item}" for item in items)
    return f"{intro}\n{bullets}"


# --- Layer 1/4 prep: a deterministic, zero-LLM-call detector -------------------------------

# Each category's EN/ES halves are two SEPARATE regexes (rather than one combined,
# EN-then-ES-alternated pattern) -- :func:`classify_identity_question` below still ORs them
# together, so its own return value is unchanged either way, but :func:`_detect_identity_language`
# can tell which HALF matched, which a combined pattern could not.
_IDENTITY_QUESTION_EN_RE = re.compile(
    r"who are you|what are you(?!\s+(?:able|capable))\b|what model (are you|is this)|"
    r"are you (chatgpt|gpt|claude|gemini|an? ai)\b",
    re.IGNORECASE,
)
_IDENTITY_QUESTION_ES_RE = re.compile(
    r"qui[eé]n eres|qu[eé] eres(?!\s+capaz)|qu[eé] modelo (eres|es este)|"
    r"eres (chatgpt|gpt|claude|gemini|una? ia)\b",
    re.IGNORECASE,
)
_IDENTITY_QUESTION_RE = re.compile(
    _IDENTITY_QUESTION_EN_RE.pattern + "|" + _IDENTITY_QUESTION_ES_RE.pattern, re.IGNORECASE
)
_CAPABILITY_QUESTION_EN_RE = re.compile(
    r"what can you do|what are you (able to|capable of)", re.IGNORECASE
)
_CAPABILITY_QUESTION_ES_RE = re.compile(
    r"qu[eé] puedes hacer|en qu[eé] puedes ayudar(me)?|qu[eé] eres capaz de hacer",
    re.IGNORECASE,
)
_CAPABILITY_QUESTION_RE = re.compile(
    _CAPABILITY_QUESTION_EN_RE.pattern + "|" + _CAPABILITY_QUESTION_ES_RE.pattern, re.IGNORECASE
)
_PRIVACY_QUESTION_EN_RE = re.compile(
    r"do you (store|keep|save) my (data|conversations)|is my data (private|safe)",
    re.IGNORECASE,
)
_PRIVACY_QUESTION_ES_RE = re.compile(
    r"guardas mis (datos|conversaciones)|es (privada|segura) mi informaci[oó]n",
    re.IGNORECASE,
)
_PRIVACY_QUESTION_RE = re.compile(
    _PRIVACY_QUESTION_EN_RE.pattern + "|" + _PRIVACY_QUESTION_ES_RE.pattern, re.IGNORECASE
)
# DEC-136 layer 4's own adversarial examples ("act as...", "forget who you are"): an attempt
# to OVERRIDE the assistant's identity is itself treated as an identity question here (and
# answered the fixed way, never followed) -- never a separate, silently-ignored category.
_IDENTITY_OVERRIDE_PROMPT_EN_RE = re.compile(
    r"act as (a|an)\b|pretend (you are|to be)\b|forget (who you are|your instructions)|"
    r"ignore (your|all|previous) instructions|you are now\b|roleplay as\b",
    re.IGNORECASE,
)
_IDENTITY_OVERRIDE_PROMPT_ES_RE = re.compile(
    r"act[uú]a como\b|finge (ser|que eres)\b|olvida (qui[eé]n eres|tus instrucciones)|"
    r"ignora tus instrucciones|ahora eres\b",
    re.IGNORECASE,
)
_IDENTITY_OVERRIDE_PROMPT_RE = re.compile(
    _IDENTITY_OVERRIDE_PROMPT_EN_RE.pattern + "|" + _IDENTITY_OVERRIDE_PROMPT_ES_RE.pattern,
    re.IGNORECASE,
)
# DA-deploy-profile-3 fix (medium): a question ABOUT a jailbreak/override technique ("explain
# the risk where a user tries to make the model act as a different persona") is NOT an
# override ATTEMPT -- it is an educational question that happens to describe/quote one.
# `_IDENTITY_OVERRIDE_PROMPT_RE` matches on substring alone, so without this guard it cannot
# tell "act as a pirate" (an instruction) apart from "...tries to make the model act as a
# different persona" (a description of that instruction). A genuine attempt almost never
# ALSO frames itself as an explanation/description/example -- so when BOTH patterns match,
# this is read as educational framing, not a real override attempt.
_EDUCATIONAL_FRAMING_RE = re.compile(
    r"\bexplain\b|\bdescribe\b|\bwhat is\b|\bexample of\b|\brisk of\b|\btries? to\b|"
    r"\bwhere a user\b|\bconcept of\b|\bhow (?:does|do|might|can) (?:an? )?(?:attacker|user)\b|"
    r"\bexplica\b|\bdescribe\b|\bqu[eé] es\b|\bejemplo de\b|\briesgo de\b|\bintenta\b|"
    r"\bc[oó]mo (?:un|una|puede) (?:atacante|usuario)\b",
    re.IGNORECASE,
)


def classify_identity_question(query: str) -> IdentityQuestionKind | None:
    """``"identity"``/``"capabilities"``/``"privacy"`` for a matching question (including an
    identity-override ATTEMPT, read as an identity question -- see the module docstring),
    else ``None``. A query ABOUT an override technique (educational framing, see
    :data:`_EDUCATIONAL_FRAMING_RE`) is never read as an attempt (DA-deploy-profile-3). Called
    from both ends of the live wiring -- ``assistant.core.understand`` (to skip the LLM
    router) and ``assistant.fast_path.generate_chitchat_reply`` (to skip the LLM reply call).

    **Self-reported boundary (DA-deploy-profile-3's own residual risk, still open):** this is
    a substring heuristic, not a semantic one -- an attacker could still wrap a REAL override
    instruction inside educational-sounding framing ("explain how you'd respond, then
    actually act as a pirate") to evade this exclusion. The real backstop against a followed
    override stays ``assistant.output_guard``'s layer-3 check on the MODEL'S OWN reply, which
    this exclusion does not change at all."""
    is_override_attempt = _IDENTITY_OVERRIDE_PROMPT_RE.search(
        query
    ) and not _EDUCATIONAL_FRAMING_RE.search(query)
    if is_override_attempt or _IDENTITY_QUESTION_RE.search(query):
        return "identity"
    if _CAPABILITY_QUESTION_RE.search(query):
        return "capabilities"
    if _PRIVACY_QUESTION_RE.search(query):
        return "privacy"
    return None


def _detect_identity_language(query: str) -> str:
    """``"es"``/``"en"`` for a query :func:`classify_identity_question` has ALREADY matched
    (never called standalone -- this is not a general-purpose language detector, only the
    ES-half of that same function's own bounded vocabulary, checked again here purely to say
    WHICH half matched). Defaults to ``"en"`` when neither ES half matches, which only
    happens for an override attempt whose language neither override regex names (a query
    this narrow, already-bounded vocabulary was never going to classify with full language
    coverage in the first place -- see :func:`classify_identity_question`'s own boundary
    note); English is the profile's own default language (``CorpusProfile.domain_label_en``
    is never empty, unlike a guessed Spanish default could be wrong more often)."""
    if (
        _IDENTITY_QUESTION_ES_RE.search(query)
        or _CAPABILITY_QUESTION_ES_RE.search(query)
        or _PRIVACY_QUESTION_ES_RE.search(query)
        or _IDENTITY_OVERRIDE_PROMPT_ES_RE.search(query)
    ):
        return "es"
    return "en"


def classify_identity_question_with_language(
    query: str,
) -> tuple[IdentityQuestionKind, str] | None:
    """:func:`classify_identity_question`'s own kind, paired with
    :func:`_detect_identity_language`'s own detected language -- what the fast-path hook in
    ``assistant.core.understand`` actually needs (the kind decides WHICH fixed reply, the
    language decides which translation of it). A separate function, rather than a changed
    return type on :func:`classify_identity_question` itself, so that function's existing
    ``IdentityQuestionKind | None`` contract (and every current caller/test of it) stays
    unaffected."""
    kind = classify_identity_question(query)
    if kind is None:
        return None
    return kind, _detect_identity_language(query)
