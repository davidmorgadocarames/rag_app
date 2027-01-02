"""The shared understanding step (T14.2.1-T14.2.3): fast path, then the LLM router.

**Scope interpretation, self-reported (DA-13-J2-1 discipline):** ``:func:`understand``` is
the genuinely NEW piece T14.2.1 asks for -- before this block there was no shared
understanding step at all: ``generation.answer_question`` had none (every ``POST /chat`` ran
full RAG, even for "hi"), ``generation.answer_question_stream`` had its own inline
``classify_intent`` check, and the 14-A2 eval-runner placeholder re-implemented that same
binary check a THIRD time, independently. From this block, all three call ``understand()``
-- ONE implementation, not three.

The RETRIEVE/GENERATE/CHECK part deliberately stays where it already was
(``generation.answer_question``/``answer_question_stream``'s own bodies, ``eval.runner``'s own
direct calls to ``reranking.retrieve``/``generation.answer_from_chunks``) rather than being
relocated into this module too: those functions' tests monkeypatch module-qualified names
(``generation.hybrid_search``, ``generation.embed_query``) that only work because the calling
code lives textually inside ``generation.py`` -- moving it here would silently break every one
of those tests' patch target (the code would still run, against a REAL, unpatched
``hybrid_search``/``embed_query``, instead of failing loudly). Collapsing stream/non-stream/
eval into one single generator end-to-end is a larger refactor than named by T14.2.1-3's rows;
tracked as a follow-up, not silently dropped.

Memory (``summary``/``last_turn``, block 14-C1) is accepted as an optional parameter and is
read/written by the three entry points that have a conversation (DEC-059 option A).
Conversational handling of ``followup``/``ambiguous``/``off_topic`` (a clarifying question, a
polite redirect -- T14.3/14-D1) is not built yet: those three intents fall through to the SAME
retrieve-and-answer path as ``security`` today (the existing conservative default); only
``chitchat`` gets a different (LLM small-talk) reply in this block.

**T14.2.7 (block 14-C2):** retrieval now searches with the router's English
``standalone_query`` instead of the original (possibly non-English, possibly
reference-only -- "what about that?") message -- see :func:`retrieval_query` below, used
by all three entry points (``generation.answer_question``, ``generation.answer_question_stream``,
``eval.runner.evaluate_dialogues``, DEC-059 option A, same pattern 14-C1 already used for
memory). Generation itself still receives the ORIGINAL message, never the rewrite: the
answer must address what the user actually typed, in the language they typed it in
(D14.1) -- a concern T14.2.7 explicitly does not touch.
"""

from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass

from rag_app import metrics
from rag_app.assistant.fast_path import match_fast_path
from rag_app.assistant.identity import classify_identity_question_with_language
from rag_app.assistant.router import route
from rag_app.cache import answer_cache_lookup, answer_cache_store, current_cache_generation
from rag_app.corpus.profile import DEFAULT_PROFILE, CorpusProfile
from rag_app.language_check import classify_language
from rag_app.llm import ChatClient

# T15.7.1 (block cache-A, DEC-068 = options 4+7): re-exported here, not only importable from
# `rag_app.cache` directly, so the eventual production call site (`generation.py`'s
# `answer_question`/`answer_question_stream`, once 15-D wires this in -- see `rag_app.cache`'s
# own module docstring for why that wiring is not done in this block) has one obvious import
# next to `understand`/`retrieval_query` rather than two separate modules to know about.
# DA-cache-A-1: that call site must pass each retrieved chunk's raw `.text`
# (`retrieval.RetrievedChunk.text`) as `chunk_texts` to both functions below -- see
# `rag_app.cache`'s own "Call-site contract" docstring note; this module does not need to
# hash it itself, `rag_app.cache` does. `current_cache_generation` (DA-cache-A-fix-1,
# cache-A-fix2) re-exported for the same reason: the call site reads it right after
# `answer_cache_lookup` and threads it into `answer_cache_store`.
__all__ = [
    "Understanding",
    "understand",
    "retrieval_query",
    "generation_query",
    "named_owasp_version",
    "record_chat_request",
]
__all__ += ["answer_cache_lookup", "answer_cache_store", "current_cache_generation"]


@dataclass
class Understanding:
    """What :func:`understand` decided for one message (T14.2.1-T14.2.3)."""

    intent: str  # chitchat | security | followup | ambiguous | off_topic
    language: str  # en | es
    standalone_query: str
    clarification: str | None
    used_fast_path: bool
    # Wall time of the LLM router call ALONE; ``None`` when the fast path matched (no router
    # call happened to time) -- never 0.0 as a stand-in for "not measured".
    router_latency_s: float | None
    # Positive evidence the raw message is written in a language that is neither English nor
    # Spanish (``language_check.classify_language(query) == "unsupported"``) -- never changes
    # ``intent``/the normal fast-path/router flow below; a caller that wants to show the
    # "language not supported" notice appends it to whatever reply the normal pipeline
    # already produced (see ``assistant.replies.unsupported_language_reply`` and its call
    # sites) instead of refusing to answer. The router itself is never widened to represent a
    # third language (its own prompt stays a forced EN/ES binary).
    unsupported_language: bool = False


def understand(
    chat: ChatClient,
    query: str,
    *,
    summary: str | None = None,
    last_turn: str | None = None,
    previous_intent: str | None = None,
) -> Understanding:
    """Fast path first (T14.2.2, EXACT greeting/thanks/farewell only, now also a LONE
    greeting-typo word -- router-reliability DEC-066 change 1); then an identity/capability/
    privacy question (see below); otherwise the LLM router (T14.2.3).
    ``previous_intent`` (DEC-066 change 4): the PREVIOUS turn's own ``Understanding.intent``,
    forwarded unchanged to :func:`rag_app.assistant.router.route` -- see that function's own
    docstring for why this is a caller-tracked flag, never guessed from ``last_turn`` text.

    ``Understanding.unsupported_language`` is computed here from the raw ``query`` but never
    changes anything below -- the fast path, the identity/capability/privacy check and the
    router still run exactly as before, for every message, so a normal answer is still
    attempted even when the flag is set (see that field's own docstring for why)."""
    unsupported_language = classify_language(query) == "unsupported"
    fast_language = match_fast_path(query)
    if fast_language is not None:
        metrics.observe_understanding_intent("chitchat")
        return Understanding(
            intent="chitchat",
            language=fast_language,
            standalone_query=query,
            clarification=None,
            used_fast_path=True,
            router_latency_s=None,
            unsupported_language=unsupported_language,
        )
    # An identity/capability/privacy question (including an adversarial override attempt,
    # "act as...", "forget who you are") is itself a `chitchat` question -- the router's own
    # system prompt already defines `chitchat` as covering "small talk/meta question about
    # the assistant"; this just answers it with ZERO LLM calls (no router call at all)
    # instead of spending one to re-derive the same verdict. `assistant.fast_path.
    # generate_chitchat_reply` (the ONE function every `chitchat` call site already funnels
    # through) returns the fixed text for the same check, so the final reply is never
    # model-generated either -- see `assistant.identity`'s own module docstring for the full
    # wiring.
    identity_match = classify_identity_question_with_language(query)
    if identity_match is not None:
        _, identity_language = identity_match
        metrics.observe_understanding_intent("chitchat")
        return Understanding(
            intent="chitchat",
            language=identity_language,
            standalone_query=query,
            clarification=None,
            used_fast_path=True,
            router_latency_s=None,
            unsupported_language=unsupported_language,
        )
    start = time.perf_counter()
    router_out = route(
        chat, query, summary=summary, last_turn=last_turn, previous_intent=previous_intent
    )
    router_latency_s = time.perf_counter() - start
    # T14.5.2: intent distribution (every router call), rewrite rate (a genuine
    # standalone_query rewrite, never the fast path above) and clarification rate --
    # labelled ONLY by intent, see metrics.py's own module docstring.
    metrics.observe_understanding_intent(router_out.intent)
    if router_out.standalone_query.strip().lower() != query.strip().lower():
        metrics.observe_understanding_rewrite(router_out.intent)
    if router_out.intent == "ambiguous":
        metrics.observe_understanding_clarification(router_out.intent)
    return Understanding(
        intent=router_out.intent,
        language=router_out.language,
        standalone_query=router_out.standalone_query,
        clarification=router_out.clarification,
        used_fast_path=False,
        router_latency_s=router_latency_s,
        unsupported_language=unsupported_language,
    )


def retrieval_query(decision: Understanding, query: str) -> str:
    """The query retrieval should search with (T14.2.7).

    Uses the router's English ``standalone_query`` when it is present and safe -- a
    genuine, non-empty rewrite -- so retrieval for a follow-up ("what about that?")
    searches with the resolved, self-contained English question instead of a pronoun that
    means nothing to hybrid search. Falls back to the original, raw ``query`` whenever
    ``standalone_query`` is empty/blank (a defensive guard; no live caller actually produces
    this today -- the exact fast path and the router's own ``_security_fallback`` both
    already set ``standalone_query == query`` by construction, so this branch exists for
    robustness, not because it is exercised in practice). Generation (the answer the user
    reads) is UNCHANGED by this function -- callers keep passing the original ``query`` to
    ``answer_from_chunks``/``_stream_answer_tokens`` so the reply still addresses what the
    user actually typed, in their own language (D14.1).
    """
    candidate = decision.standalone_query.strip()
    return candidate if candidate else query


def generation_query(decision: Understanding, query: str) -> str:
    """The query generation (the text the LLM is asked to answer) should address -- block
    `answer-followup-fix`, DEBT-088 B2 (measured in
    the 2026-12-08 ES-judge measurement proposal note, section 5): an elliptical follow-up's
    raw message ("Y los comandos del sistema operativo?") carries NO "prevent"/intent
    framing on its own -- :func:`retrieval_query` above already resolves it into a
    self-contained English question ("How do I prevent OS command injection?") for
    RETRIEVAL, but ``answer_from_chunks``/``_stream_answer_tokens`` kept receiving the
    original, un-resolved ``query`` for GENERATION too, so a live-verified real answer
    described the attack (or defined the term) instead of covering prevention -- the
    retrieved chunks were right, the question the model was actually asked was not.

    Scoped to ``decision.intent == "followup"`` ONLY: a first-turn, self-contained
    "security" question keeps D14.1's original rule (``retrieval_query``'s own docstring,
    `generation.answer_question`'s module docs) -- the answer addresses what the user
    actually typed, in their own language -- unchanged. Only a follow-up's own missing
    intent framing is the gap this closes; B1 (the OTHER measured bug, a first-turn SQLi
    question that omits the corpus's own "Primary Defenses" section) is a separate,
    independent fix in this same block's ``generation._SYSTEM_PROMPT``, not this function.

    Same blank/whitespace-only defensive fallback as :func:`retrieval_query` (no live caller
    produces this today -- every real ``standalone_query`` is non-empty by construction).
    """
    if decision.intent != "followup":
        return query
    candidate = decision.standalone_query.strip()
    return candidate if candidate else query


# T14.2.9 (block 14-C3, DEC-062): the corpus's only three OWASP Top 10 editions -- not a
# generic "any 4-digit number" match, so an unrelated year mentioned in a question never
# triggers a filter that would wrongly exclude every corpus document.
#
# The edition labels themselves now live on the active ``CorpusProfile`` (``version_labels``,
# verbatim-copied onto ``DEFAULT_PROFILE`` below) -- this module's own regex-building CODE is
# unchanged, only the data it reads. Built once at import time from ``DEFAULT_PROFILE`` (the
# only profile today), never per call.
def _version_label_re(profile: CorpusProfile) -> re.Pattern[str]:
    labels = "|".join(re.escape(label) for label in profile.version_labels)
    return re.compile(rf"\b({labels})\b")


_OWASP_EDITION_RE = _version_label_re(DEFAULT_PROFILE)


def named_owasp_version(text: str) -> str | None:
    """The OWASP Top 10 edition explicitly named in ``text``, or ``None`` (T14.2.9, DEC-062
    option A's "owasp_version ... as a filter or boost when the user named an edition (never
    when not named)"). Deliberately reads the RESOLVED retrieval text (what
    :func:`retrieval_query` actually returns -- the router's own ``standalone_query`` when
    present, else the raw message), never the conversation summary's own state directly: the
    router already folds summary/last-turn context into its rewrite (e.g. a terse "What
    about the 2025 edition?" follow-up resolves into a standalone_query that itself names
    "2025"), so checking the resolved text is both simpler AND safer than also consulting the
    summary -- a topic change several turns after an edition was once named can never leak a
    stale version into an unrelated query this way, because nothing in the CURRENT search
    text repeats it.

    Keeps its NAME and SIGNATURE unchanged (``generation.py``/``eval.runner`` import it by
    name) -- a profile-parameterised wrapper around the module-level pattern above, not a
    new required parameter at every call site.
    """
    match = _OWASP_EDITION_RE.search(text)
    return match.group(1) if match else None


def record_chat_request(
    *,
    user_id: uuid.UUID | str | None,
    result: str,
    latency_ms: int | None = None,
    tokens: int | None = None,
    ip_hmac: str | None = None,
) -> None:
    """The ONE place every chat route version calls to log a ``request_log`` row for a chat
    turn (T15.15.3, DEC-129; DEC-125: new chat logic lives here so a future v2 route shares
    this instead of re-deriving the same ``kind="chat"``/field mapping). Thin pass-through
    onto :func:`rag_app.request_log.store.record_request_safe` -- metadata only (never a
    prompt, an answer or a citation; see that function's own docstring for the
    failure-tolerant, never-raises contract). ``rag_app.api.conversations.chat_stream`` is
    today's only caller."""
    from rag_app.request_log.store import record_request_safe

    record_request_safe(
        kind="chat",
        result=result,
        user_id=user_id,
        latency_ms=latency_ms,
        tokens=tokens,
        ip_hmac=ip_hmac,
    )
