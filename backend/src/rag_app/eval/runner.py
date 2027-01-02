"""Run the RAG pipeline over the golden set and collect per-item results."""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from rag_app.config import get_settings
from rag_app.eval.dataset import Dialogue, GoldenItem, PreparedReply
from rag_app.eval.metrics import DialogueTurnResult, ItemResult, looks_like_clarifying_question
from rag_app.eval.trace import build_retrieval_trace
from rag_app.llm import ChatClient, Message, OllamaChat, SchemaT, Usage, make_chat_client

if TYPE_CHECKING:
    # Type-only: `reranking`/`retrieval` are imported lazily at call sites below (existing
    # convention in this module), never at module load time.
    from rag_app.retrieval import RetrievedChunk


def _doc_slug(chunk_uid: str) -> str:
    return chunk_uid.rsplit("::", 1)[0]


class _PreparedReplyChat:
    """One-shot ``ChatClient`` wrapper, EXAM-ONLY (T15.19.3 fix round 3, DEC-144; extended to
    a v2 ``Turn`` by block `coverage-followup-eval`). Built and used exclusively inside
    ``evaluate()``'s per-item loop and ``evaluate_dialogues``'s per-turn loop below, for an
    item/turn that declares a ``prepared_reply`` (``GoldenItem.prepared_reply`` /
    ``Turn.prepared_reply``). Intercepts exactly the call type(s) the item/turn prepares
    (``"answer"``, optionally ``"groundedness"``) ONCE each and returns the item's own canned
    text instead of calling the model, so a reason code (``unsupported_claim``/
    ``contradictory_evidence``) or a specific sufficiency verdict (a genuine partial-coverage
    gap statement, for the "what is left to explain?" follow-up) can be forced
    deterministically while retrieval, the real abstention/guard logic in
    ``generation.answer_from_chunks``, the reason-code attachment and the exam scoring all
    run unmodified against the REAL delegate. Every OTHER call type (``"judge"``, the router's
    ``chat_json``, ...) and every call after the prepared one has already fired falls through
    to the real delegate unchanged.

    Why this cannot leak to production: this class lives in ``rag_app.eval.runner`` -- a
    gate/dev module never imported by ``rag_app.generation``/``rag_app.llm``/
    ``rag_app.api.*`` -- and is only ever constructed here, from a
    ``GoldenItem.prepared_reply``/``Turn.prepared_reply`` that itself only exists on a row
    read from a git-tracked ``eval/golden_set.jsonl``/``eval/golden_set_v2.jsonl`` by
    ``load_golden_set``/``load_dialogues``. No HTTP request, header or environment variable is
    ever consulted to build or select one; ``make_chat_client()`` (what every real request
    actually calls) never returns one under any ``Settings``/env combination -- proved by
    ``test_prepared_reply_chat_cannot_be_reached_from_production`` in
    ``backend/tests/test_abstention_contract.py``.
    """

    def __init__(self, delegate: ChatClient, prepared: PreparedReply) -> None:
        self._delegate = delegate
        self._prepared = prepared
        self._answer_fired = False
        self._groundedness_fired = False

    def chat(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str:
        if call_type == "answer" and not self._answer_fired:
            self._answer_fired = True
            return self._prepared.answer
        if (
            call_type == "groundedness"
            and self._prepared.groundedness is not None
            and not self._groundedness_fired
        ):
            self._groundedness_fired = True
            return self._prepared.groundedness
        return self._delegate.chat(
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            num_ctx=num_ctx,
            call_type=call_type,
        )

    def chat_stream(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        usage: Usage | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> Iterator[str]:
        # Not prepared/faked: `evaluate()` (the only caller of this wrapper) never streams.
        return self._delegate.chat_stream(
            messages,
            temperature=temperature,
            max_tokens=max_tokens,
            usage=usage,
            num_ctx=num_ctx,
            call_type=call_type,
        )

    def chat_json(
        self,
        messages: list[Message],
        schema: type[SchemaT],
        *,
        fallback: SchemaT,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> SchemaT:
        # Not prepared/faked: `evaluate()` (the only caller of this wrapper) never calls a
        # structured-output endpoint (that is the v2/router path, `evaluate_dialogues`).
        return self._delegate.chat_json(
            messages,
            schema,
            fallback=fallback,
            temperature=temperature,
            max_tokens=max_tokens,
            num_ctx=num_ctx,
            call_type=call_type,
        )


def evaluate(
    session: Session,
    items: list[GoldenItem],
    *,
    chat: OllamaChat | None = None,
    top_n: int | None = None,
    corpus_version: int | None = None,
) -> list[ItemResult]:
    """Evaluate each golden item end-to-end (retrieve -> rerank -> answer -> judge).

    ``corpus_version`` (T-corpus-eval-process, DEC-151): ``None`` (every caller before this
    block, and the live gate today) keeps searching whichever ``corpus_versions`` row is
    ``active`` -- unchanged. An explicit version is the shadow exam's own entry point
    (:mod:`rag_app.eval.shadow`): it searches that version WITHOUT ever activating it.
    """
    from rag_app.eval.determinism_check import REPEAT_RUNS, load_unstable_item_ids, majority_vote
    from rag_app.eval.judge import judge_correctness
    from rag_app.generation import answer_from_chunks
    from rag_app.reranking import get_shared_reranker, retrieve

    settings = get_settings()
    top_n = top_n or settings.rerank_top_n
    chat = chat or OllamaChat()
    # T11.4.1: the ONE process-wide shared instance (same as the live API) — one load for
    # the whole golden-set run, not one per item.
    reranker = get_shared_reranker()
    # Items the determinism check's last committed real run found unstable (answer text
    # varies run-to-run at temperature 0, even though the retrieval ranking does not) --
    # repeated+majority-voted below so one unlucky generation can never flip the exam gate's
    # verdict for exactly these items. Load-sensitive (bounded cost): every other item still
    # runs once, as before; a missing/unreadable report means no item gets repeated.
    unstable_ids = load_unstable_item_ids()

    results: list[ItemResult] = []
    for item in items:
        chunks = retrieve(
            session,
            item.question,
            reranker=reranker,
            top_n=top_n,
            version=item.version,
            corpus_version=corpus_version,
        )
        retrieved_docs = [_doc_slug(c.chunk_uid) for c in chunks]
        # T15.19.3 fix round 3 (DEC-144): a real golden-set item that names a `prepared_reply`
        # gets a ONE-SHOT scripted wrapper for THIS call only -- retrieval above already ran
        # for real; `chat` itself (the shared, real client used by every other item) is never
        # mutated. See `_PreparedReplyChat`'s own docstring for the seam and its production
        # non-leak argument.
        item_chat: ChatClient = (
            _PreparedReplyChat(chat, item.prepared_reply)
            if item.prepared_reply is not None
            else chat
        )
        answer = answer_from_chunks(item_chat, item.question, chunks)

        correct: bool | None
        if not item.answerable:
            correct = None
        elif answer.abstained:
            correct = False
        else:
            correct = judge_correctness(chat, item.question, item.ground_truth, answer.text)
            # This item's answer text was found to vary run-to-run at temperature 0: the SAME
            # retrieved chunks are reused (retrieval itself was already found stable for every
            # such item), only the answer+judge step repeats, so the majority verdict can never
            # be skewed by a ranking that happened to differ on one of the repeats.
            if item.id in unstable_ids and item.prepared_reply is None:
                verdicts = [correct]
                for _ in range(REPEAT_RUNS - 1):
                    # Merge-time reminder: once an output-language notice kwarg exists on
                    # answer_from_chunks, pass the same value here as the call above so repeated
                    # runs of one item stay consistent with the original call's language notice.
                    repeat_answer = answer_from_chunks(item_chat, item.question, chunks)
                    verdicts.append(
                        False
                        if repeat_answer.abstained
                        else judge_correctness(
                            chat, item.question, item.ground_truth, repeat_answer.text
                        )
                    )
                correct = majority_vote(verdicts)

        # A pure read of data already computed above -- never a new LLM call, so this can
        # never change the correctness/grounded/abstained verdicts just computed (see
        # rag_app.eval.trace's own module docstring).
        trace = build_retrieval_trace(
            chunks=chunks,
            cited_chunk_uids=[c.chunk_uid for c in answer.citations],
            answerable=item.answerable,
            abstained=answer.abstained,
            correct=correct,
            abstention_no_claims=None,  # v1 `evaluate()` never calls judge_no_claims
        )

        results.append(
            ItemResult(
                id=item.id,
                answerable=item.answerable,
                retrieved_docs=retrieved_docs,
                expected_doc=item.expected_doc,
                abstained=answer.abstained,
                grounded=answer.grounded,
                correct=correct,
                answer_text=answer.text,
                abstention_reason=answer.abstention_reason,
                expected_docs=item.expected_docs,
                trace=trace,
            )
        )
    return results


def evaluate_dialogues(
    session: Session,
    dialogues: list[Dialogue],
    *,
    chat: ChatClient | None = None,
    top_n: int | None = None,
    corpus_version: int | None = None,
) -> list[DialogueTurnResult]:
    """Replay golden-set v2 dialogues through the REAL shared understanding step
    (T14.2.1-T14.2.3, block 14-B2): each turn calls ``rag_app.assistant.core.understand`` --
    the SAME function ``generation.answer_question``/``answer_question_stream`` now call too
    (fast path, then the LLM router) -- closing TF19's "eval runner bypasses the real
    pipeline" finding for the understanding step. The retrieve/generate/groundedness-check
    part still calls the same shared primitives (``reranking.retrieve``,
    ``generation.answer_from_chunks``) this runner already used before 14-B2 (and
    ``evaluate()`` above still does) -- not duplicated into a new module, see
    ``assistant/core.py``'s own scope note on why that part was not relocated.

    T14.2.5/T14.2.6 (block 14-C1): memory (``summary``/``last_turn``) is now wired in, the
    THIRD entry point named by DEC-059's option A -- carried IN-MEMORY across one dialogue's
    own turns (reset for every new ``dialogue``, never across dialogues: each golden-set
    dialogue is its own, independent conversation; there is no DB/encryption here, a
    dialogue is not a real account). ``rag_app.assistant.memory.summarize_turn`` updates it
    after every turn exactly like the real stream path does, right down to the same
    "dropped, not crashed" behaviour on an invalid/unreachable update (``summary_text`` then
    simply stays whatever it already was) -- EXCEPT a fast-path chit-chat turn
    (``decision.used_fast_path``), which skips the write entirely (DA-14-C1 finding 1 fix,
    14-C1-fix): the identical "no second, uncounted LLM call on a cap-exempt turn" rule
    ``api.conversations._update_conversation_summary`` now follows.
    ``observed_intent`` is the real 5-way ``RouterOutput.intent`` (or ``"chitchat"`` from the
    exact fast path, which never calls the router) instead of the old placeholder's
    chitchat/security binary; ``router_latency_s`` is the first real measurement for the
    T14.0.5 "router p95" floor.

    T14.2.7 (block 14-C2): retrieval below searches with ``retrieval_query(decision,
    turn.message)`` -- the router's English ``standalone_query`` when present and safe, else
    the turn's raw ``message`` -- the THIRD entry point for this wiring (DEC-059 option A,
    same pattern as memory). This is the change expected to move ``follow_up_resolution``
    off its 0.500 baseline (14-B2-fix/14-C1): the metric is a pure function of what
    ``retrieve()`` searched for, and a follow-up turn's raw message is frequently a bare
    reference ("where does it rank?") that means nothing to hybrid search on its own.

    B2 (block answer-followup-fix, DEBT-088, living-graph addition -- this runner is the
    THIRD entry point ``generation.answer_question``/``.answer_question_stream``'s own B2
    fix already covers, and the REAL golden-set-v2 eval path this gate's ``--full`` run
    actually scores; it was missing from this block's original touches list, see
    the block graph's own note on this block): ``answer_from_chunks`` below now
    receives ``generation_query(decision, turn.message)`` instead of always the turn's raw
    ``message`` -- identical to before for every intent except a genuine ``followup``,
    where it is the router's own resolved ``standalone_query`` instead. Without this change
    the fix in ``generation.py``/``assistant/core.py`` would never be exercised by the
    golden set at all (this runner, not the live API, is what ``evaluate_dialogues``'s
    caller -- the gate's ``eval``/``exam-v2`` steps -- actually scores).

    T14.2.9 (block 14-C3, DEC-062): ``retrieve()`` below also passes
    ``named_owasp_version(search_query)`` -- the OWASP edition the resolved search query
    itself names, or ``None`` -- as ``version``, scoping retrieval to that edition exactly
    when the user (or the router's own resolved rewrite) named one, never otherwise. Fixes
    the edition-confused misses DEC-062 diagnosed; the chunk-dominance misses (a generic,
    multi-topic document crowding out the correct one even within the SAME edition) are
    fixed one layer down, in ``retrieval.hybrid_search``/``reranking.CrossEncoderReranker``
    themselves, so every caller of ``retrieve()`` gets that fix for free.

    T14.3.1/T14.3.3/T14.3.4 (block 14-D1)/T15.21.2-T15.21.4 (guardrail-fix-1, DEC-118): the
    THIRD entry point for the conversational replies -- ``ambiguous`` asks a FIXED clarifying
    question (``assistant.replies.clarifying_reply``), ``off_topic`` gets a FIXED, polite
    redirect (``assistant.replies.generate_offtopic_reply``), neither retrieves, both pass
    through the same ``assistant.output_guard.guard_reply`` exit filter the two live entry
    points use; ``answer_from_chunks`` now receives ``language=decision.language`` too, so a
    ``security``/``followup`` turn's abstention is the same deterministic, guarded
    conversational one as the two live entry points.

    Uses ``make_chat_client()`` (TF21), unlike the v1 ``evaluate()`` above, which keeps its
    pre-existing hard-coded ``OllamaChat`` default unchanged (out of scope here — the v1 gate
    must stay green and untouched).

    ``is_noisy`` (noisy-query recall) is derived from the dialogue id's ``"typo-"`` prefix
    convention already used by ``eval/golden_set_v2.jsonl`` (every noisy item today is
    single-turn) rather than a new schema field — self-reported limitation: this convention
    would need a real per-turn flag if a future noisy item is added inside a multi-turn dialogue
    at a turn other than the first.

    ``corpus_version`` (T-corpus-eval-process, DEC-151): threaded into every ``retrieve()``
    call below, same meaning/default as :func:`evaluate`'s own parameter. It is also resolved
    to a CONCRETE version number (:func:`rag_app.indexing.get_active_corpus_version` when
    ``None``) and passed to each turn's own :meth:`~rag_app.eval.dataset.Turn.effective` --
    version-scoped labels (``Turn.corpus_min_version``) need a real number to compare
    against, not "whichever is active" left unresolved. The live gate (``corpus_version=
    None``, v1 active today) resolves to ``1``, so every version-scoped turn's
    ``pre_version_*`` fields are what the live gate still sees -- a relabel for a NEWER
    corpus version can never regress today's run.
    """
    from rag_app.assistant.core import (
        generation_query,
        named_owasp_version,
        retrieval_query,
        understand,
    )
    from rag_app.assistant.fast_path import generate_chitchat_reply
    from rag_app.assistant.memory import format_last_turn, summarize_turn
    from rag_app.assistant.output_guard import guard_reply
    from rag_app.assistant.replies import (
        clarifying_reply,
        generate_offtopic_reply,
        unsupported_language_reply,
    )
    from rag_app.eval.judge import judge_correctness, judge_no_claims
    from rag_app.generation import Answer, _coverage_followup_answer, answer_from_chunks
    from rag_app.indexing import get_active_corpus_version
    from rag_app.reranking import get_shared_reranker, retrieve

    settings = get_settings()
    top_n = top_n or settings.rerank_top_n
    chat = chat or make_chat_client()
    reranker = get_shared_reranker()
    # Resolve a concrete version number ONLY when at least one turn is actually
    # version-scoped (`Turn.corpus_min_version`) -- every pre-existing caller/test (none of
    # which ever sets it, several of which pass `session=None`) never pays for or needs this
    # extra DB round trip; `Turn.effective` is a no-op for an unscoped turn regardless of
    # what `resolved_corpus_version` ends up being.
    needs_resolution = corpus_version is None and any(
        turn.corpus_min_version is not None for dialogue in dialogues for turn in dialogue.turns
    )
    resolved_corpus_version = (
        get_active_corpus_version(session) if needs_resolution else corpus_version
    )

    results: list[DialogueTurnResult] = []
    for dialogue in dialogues:
        is_noisy = dialogue.id.startswith("typo-")
        # T14.2.5/T14.2.6: memory carried IN-MEMORY across this dialogue's own turns only --
        # reset for every new dialogue (see this function's own docstring).
        summary_text: str | None = None
        last_turn_text: str | None = None
        # router-reliability (DEC-066 change 4): the PREVIOUS turn's own observed intent,
        # reset per dialogue same as the memory above -- see `router.route`'s own docstring
        # for why this is tracked explicitly here rather than guessed from `last_turn` text.
        previous_intent: str | None = None
        for index, raw_turn in enumerate(dialogue.turns):
            # T-corpus-eval-process (DEC-151 Q2): resolve THIS turn's expectation for the
            # corpus version actually being searched below -- see `Turn.effective`'s own
            # docstring (a no-op for every turn that has never been version-scoped).
            turn = raw_turn.effective(resolved_corpus_version)
            start = time.perf_counter()
            # Default for every zero-retrieval branch below (coverage-followup/chitchat/
            # ambiguous/off_topic) -- only the real `retrieve()` branch reassigns this;
            # `build_retrieval_trace` below then sees an empty-but-present trace row
            # instead of crashing/omitting the turn.
            chunks: list[RetrievedChunk] = []

            # Block `coverage-followup-eval`: the FOURTH entry point for the deterministic
            # "what is left to explain?" short-circuit (`generation._coverage_followup_answer`,
            # already wired into `answer_question_stream`, checked BEFORE `understand()`/
            # retrieval -- same placement here). Previously proven only by direct,
            # production-code-path integration tests (`test_generation_sufficiency.py`); this
            # is what makes the gate's own golden-set v2 run (`--only eval`/`--full`) actually
            # measure it. `session` may be `None` (several existing callers pass it); the
            # function already tolerates that (no DB alert to record).
            coverage_followup = _coverage_followup_answer(turn.message, last_turn_text, session)
            if coverage_followup is not None:
                answer: Answer = coverage_followup
                retrieved_docs: list[str] = []
                observed_intent = "coverage_followup"
                used_fast_path = False
                router_latency_s: float | None = None
            else:
                decision = understand(
                    chat,
                    turn.message,
                    summary=summary_text,
                    last_turn=last_turn_text,
                    previous_intent=previous_intent,
                )
                observed_intent = decision.intent
                used_fast_path = decision.used_fast_path
                router_latency_s = decision.router_latency_s
                # A message with positive evidence of a language that is neither English nor
                # Spanish still gets a normal answer attempt below -- the fixed, bilingual
                # notice is APPENDED to whatever reply comes back, through every
                # `guard_reply` call (and `answer_from_chunks`) below.
                notice = unsupported_language_reply() if decision.unsupported_language else None

                # T14.3.1/T14.3.3/T14.3.4 (block 14-D1): the THIRD entry point for the
                # chitchat/ambiguous/off_topic conversational replies -- same dispatch as
                # `generation.answer_question`/`.answer_question_stream`. Only `security`/
                # `followup` (and, as a conservative fallback, a router error) still retrieve.
                if decision.intent == "chitchat":
                    reply = generate_chitchat_reply(chat, turn.message, decision.language)
                    reply, _ok = guard_reply(
                        reply,
                        kind="chitchat",
                        language=decision.language,
                        citation_count=0,
                        append_notice=notice,
                    )
                    answer = Answer(text=reply, abstained=False, grounded=True)
                    retrieved_docs = []
                elif decision.intent == "ambiguous":
                    # T15.21.2 (guardrail-fix-1, DEC-118): a FIXED question, no LLM call any
                    # more -- see `assistant.replies.clarifying_reply`'s own docstring.
                    reply = clarifying_reply(decision.language)
                    reply, _ok = guard_reply(
                        reply,
                        kind="clarification",
                        language=decision.language,
                        citation_count=0,
                        append_notice=notice,
                    )
                    answer = Answer(text=reply, abstained=False, grounded=True)
                    retrieved_docs = []
                elif decision.intent == "off_topic":
                    reply = generate_offtopic_reply(decision.language)
                    reply, _ok = guard_reply(
                        reply,
                        kind="off_topic",
                        language=decision.language,
                        citation_count=0,
                        append_notice=notice,
                    )
                    answer = Answer(text=reply, abstained=False, grounded=True)
                    retrieved_docs = []
                else:
                    search_query = retrieval_query(decision, turn.message)
                    # T14.2.9 (DEC-062): the THIRD entry point for the named-edition filter --
                    # same rule as `generation.answer_question`'s identical comment.
                    search_version = named_owasp_version(search_query)
                    chunks = retrieve(
                        session,
                        search_query,
                        reranker=reranker,
                        top_n=top_n,
                        version=search_version,
                        corpus_version=corpus_version,
                    )
                    retrieved_docs = [_doc_slug(c.chunk_uid) for c in chunks]
                    gen_query = generation_query(decision, turn.message)
                    # Block `coverage-followup-eval`: a turn that names its own
                    # `prepared_reply` (see `Turn`'s own comment) gets a ONE-SHOT scripted
                    # wrapper for THIS call only -- retrieval above already ran for real;
                    # `chat` itself (shared across the whole dialogue/every other turn) is
                    # never mutated. Same seam `evaluate()` already uses for a v1 item.
                    turn_chat: ChatClient = (
                        _PreparedReplyChat(chat, turn.prepared_reply)
                        if turn.prepared_reply is not None
                        else chat
                    )
                    answer = answer_from_chunks(
                        turn_chat,
                        gen_query,
                        chunks,
                        language=decision.language,
                        append_notice=notice,
                    )
            latency_s = time.perf_counter() - start
            previous_intent = observed_intent

            # DA-14-C1 finding 1 fix (14-C1-fix, HIGH): the same gap as /chat/stream's
            # ``_update_conversation_summary`` -- a fast-path chit-chat turn
            # (``used_fast_path``) has nothing worth summarizing and must not add a
            # second, uncounted LLM call on top of the chit-chat reply. A coverage-followup
            # turn (`used_fast_path=False` above, matching the live `StreamResult` this
            # mirrors -- see `generation.answer_question_stream`'s own call site) DOES still
            # write memory, same as the real stream path. ``last_turn_text`` is
            # still carried forward unconditionally: it reflects whatever the turn actually
            # was (fast path or not), same as the real stream's DB-backed memory read always
            # picks up the last stored turn regardless of how it was answered.
            if not used_fast_path:
                new_summary = summarize_turn(
                    chat,
                    previous_summary=summary_text,
                    last_turn=last_turn_text,
                    question=turn.message,
                    answer=answer.text,
                )
                if new_summary is not None:
                    summary_text = new_summary
            last_turn_text = format_last_turn(turn.message, answer.text)

            correct: bool | None = None
            if turn.answerable:
                correct = (
                    False
                    if answer.abstained
                    else judge_correctness(chat, turn.message, turn.ground_truth or "", answer.text)
                )

            abstention_no_claims: bool | None = None
            if answer.abstained:
                abstention_no_claims = judge_no_claims(chat, turn.message, answer.text)

            # A pure read of data already computed above -- see this module's `evaluate`'s
            # identical comment / rag_app.eval.trace's own module docstring.
            trace = build_retrieval_trace(
                chunks=chunks,
                cited_chunk_uids=[c.chunk_uid for c in answer.citations],
                answerable=turn.answerable,
                abstained=answer.abstained,
                correct=correct,
                abstention_no_claims=abstention_no_claims,
            )

            results.append(
                DialogueTurnResult(
                    dialogue_id=dialogue.id,
                    turn_index=index,
                    expected_intent=turn.expected_intent,
                    observed_intent=observed_intent,
                    is_noisy=is_noisy,
                    retrieved_docs=retrieved_docs,
                    expected_doc=turn.expected_doc,
                    answerable=turn.answerable,
                    abstained=answer.abstained,
                    reply_text=answer.text,
                    correct=correct,
                    clarified=looks_like_clarifying_question(answer.text, bool(answer.citations)),
                    abstention_no_claims=abstention_no_claims,
                    latency_s=latency_s,
                    router_latency_s=router_latency_s,
                    abstention_reason=answer.abstention_reason,
                    trace=trace,
                )
            )
    return results
