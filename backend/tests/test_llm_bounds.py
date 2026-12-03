"""Every LLM call is bounded (DA-31b-3): the worst-case cost of one answer is fixed.

- A static check: every ``.chat(...)`` / ``.chat_stream(...)`` call in ``rag_app`` passes
  ``max_tokens`` (a new call without it fails here).
- Behaviour: both answer paths (``answer_from_chunks`` for ``/chat``, ``answer_question_stream``
  for ``/chat/stream``) call the client with a bound: generation ``Settings.max_tokens``
  (1024), the groundedness check ``GROUNDEDNESS_MAX_TOKENS`` (16).
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import rag_app
from rag_app import generation
from rag_app.assistant.router import ROUTER_MAX_TOKENS
from rag_app.config import Settings, get_settings
from rag_app.generation import (
    GROUNDEDNESS_MAX_TOKENS,
    StreamResult,
    answer_from_chunks,
    answer_question_stream,
)
from rag_app.llm import Usage
from rag_app.retrieval import RetrievedChunk

_SRC = Path(rag_app.__file__).parent
# T14.1.1: chat_json is a third LLM-call method (router/summary callers from 14-B2/14-C1
# onward) -- included here so a future real call site is caught by the same max_tokens
# static check as chat/chat_stream, even though no call site exists yet in this block.
_LLM_METHODS = {"chat", "chat_stream", "chat_json"}


def _llm_calls(path: Path) -> list[ast.Call]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _LLM_METHODS
    ]


def test_every_llm_call_in_the_code_passes_max_tokens() -> None:
    missing = [
        f"{path.relative_to(_SRC)}:{call.lineno}"
        for path in sorted(_SRC.rglob("*.py"))
        for call in _llm_calls(path)
        if not any(kw.arg == "max_tokens" for kw in call.keywords)
    ]
    assert missing == [], f"LLM calls without max_tokens: {missing}"


def test_the_static_check_sees_the_known_call_sites() -> None:
    """Guard against a vacuous pass: generation (2 + 2), query rewrite, eval judge."""
    assert sum(len(_llm_calls(p)) for p in _SRC.rglob("*.py")) >= 6


class _RecordingChat:
    """A ChatClient that records ``max_tokens``/``num_ctx``/``call_type`` and answers
    plausibly (T11.3.4 extends the original ``max_tokens``-only recorder)."""

    def __init__(self) -> None:
        self.bounds: list[tuple[str, int | None]] = []
        self.calls: list[tuple[str, int | None, int | None, str]] = []
        self._answered = False

    def _reply(self) -> str:
        if not self._answered:
            self._answered = True
            return "Use prepared statements [1]."
        return "GROUNDED"

    def chat(
        self,
        messages: Any,
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str:
        self.bounds.append(("chat", max_tokens))
        self.calls.append(("chat", max_tokens, num_ctx, call_type))
        return self._reply()

    def chat_stream(
        self,
        messages: Any,
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        usage: Usage | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> Iterator[str]:
        self.bounds.append(("chat_stream", max_tokens))
        self.calls.append(("chat_stream", max_tokens, num_ctx, call_type))
        yield self._reply()

    def chat_json(
        self,
        messages: Any,
        schema: Any,
        *,
        fallback: Any,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> Any:
        """T14.1.1: completes the ``ChatClient`` protocol so this fake stays structurally
        valid now that ``chat_json`` is part of it. No caller in this test module uses
        it (the router/summary call sites land in 14-B2/14-C1) -- it just records and
        returns the fallback, same recording discipline as ``chat``/``chat_stream``."""
        self.bounds.append(("chat_json", max_tokens))
        self.calls.append(("chat_json", max_tokens, num_ctx, call_type))
        return fallback


def _chunk() -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="owasp::1",
        heading="SQL Injection Prevention",
        text="Use parameterized queries (prepared statements) to prevent SQL injection.",
        version="cheatsheets",
        effective_date=None,
        score=0.9,
    )


def test_chat_path_bounds_generation_and_groundedness() -> None:
    chat = _RecordingChat()
    answer = answer_from_chunks(chat, "How do I prevent SQL injection?", [_chunk()])
    assert not answer.abstained
    assert chat.bounds == [
        ("chat", get_settings().max_tokens),
        ("chat", GROUNDEDNESS_MAX_TOKENS),
    ]


def test_stream_path_bounds_generation_and_groundedness(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _RecordingChat()
    events = list(
        answer_question_stream(
            None,  # type: ignore[arg-type]
            "How do I prevent SQL injection?",
            chat=chat,
            use_rerank=False,
        )
    )
    result = events[-1]
    assert isinstance(result, StreamResult) and not result.answer.abstained
    # T14.2.1/T14.2.3 (block 14-B2): the shared understanding step's router call
    # (``chat_json``, not a ``max_tokens``-bound exemption -- it has its own, ROUTER_MAX_TOKENS)
    # now precedes generation/groundedness on every non-fast-path query.
    assert chat.bounds == [
        ("chat_json", ROUTER_MAX_TOKENS),
        ("chat_stream", get_settings().max_tokens),
        ("chat_stream", GROUNDEDNESS_MAX_TOKENS),
    ]


def test_the_bounds_are_the_documented_values() -> None:
    """ADR 11 "Costs" computes the worst case per answer from these two numbers."""
    assert Settings.model_fields["max_tokens"].default == 1024
    assert GROUNDEDNESS_MAX_TOKENS == 16


# --- 14.7-migration-live part 2a: DA-14.7-migration-2, reasoning-path token re-tune. These
# tests would fail on the pre-change code (``answer_from_chunks``/``answer_question_stream``/
# ``check_groundedness`` always passed the plain ``max_tokens``/``GROUNDEDNESS_MAX_TOKENS``
# regardless of ``azure_openai_reasoning_model`` -- no reasoning-aware branch existed). ---


def _reasoning_settings() -> Settings:
    return Settings(
        llm_provider="azure_openai",
        azure_openai_reasoning_model=True,
        azure_openai_reasoning_headroom_tokens=1024,
    )


def test_effective_bound_switches_only_on_the_reasoning_path() -> None:
    """14.7-migration-live part 2g: ONE helper, `base` + the measured headroom on the
    reasoning path, `base` unchanged otherwise -- replaces the old `effective_max_tokens`/
    `effective_groundedness_max_tokens` pair (removed)."""
    assert _reasoning_settings().effective_bound(1024, "answer") == 2048
    assert _reasoning_settings().effective_bound(GROUNDEDNESS_MAX_TOKENS, "groundedness") == (
        GROUNDEDNESS_MAX_TOKENS + 1024
    )
    assert Settings().effective_bound(1024, "answer") == 1024
    assert Settings().effective_bound(GROUNDEDNESS_MAX_TOKENS, "groundedness") == (
        GROUNDEDNESS_MAX_TOKENS
    )
    # Reasoning flag alone, without the azure_openai provider, must NOT switch (Ollama never
    # reads the reasoning-only headroom field).
    assert Settings(azure_openai_reasoning_model=True).effective_bound(1024, "answer") == 1024


def test_effective_bound_arithmetic_matches_the_measured_values_used_by_config() -> None:
    """ADR "Decision -- part 2g": answer base (`Settings.max_tokens`, 1024) + the default
    headroom (1024) == 2048, the SAME value `eval.azure_side_by_side.measure_token_budget`
    independently recommends from the live run's own data -- a cross-check, not a
    coincidence re-derived here by accident."""
    settings = Settings(llm_provider="azure_openai", azure_openai_reasoning_model=True)
    assert settings.azure_openai_reasoning_headroom_tokens == 1024
    assert settings.effective_bound(settings.max_tokens, "answer") == 2048


# --- Part 2j: per-call-type headroom override (effective_bound's own `call_type` -----------
# parameter, now actually read, not just accepted) -------------------------------------------


def test_effective_bound_reads_the_per_call_type_headroom_map_for_router() -> None:
    """Would FAIL on the pre-2j code (`call_type` accepted but never read -- every call type,
    including router, always got the flat `azure_openai_reasoning_headroom_tokens` default).

    Part 2k raised the production router override to 1024 -- the SAME value as the flat
    default (see that field's own comment: a real `--router-only` run showed ambiguous
    messages reasoning well past the old 512 headroom). That coincidence would make an
    equality-with-the-production-map assertion vacuous (a map that was silently never
    consulted would produce the identical bound today), so this test instead plants a
    DELIBERATELY DIFFERENT override via `model_copy` to prove the lookup mechanism itself is
    actually exercised, independent of what the production default happens to be."""
    settings = _reasoning_settings().model_copy(
        update={"azure_openai_reasoning_headroom_by_call_type": {"router": 777}}
    )
    router_headroom = settings.azure_openai_reasoning_headroom_by_call_type["router"]
    assert router_headroom != settings.azure_openai_reasoning_headroom_tokens
    assert settings.effective_bound(ROUTER_MAX_TOKENS, "router") == ROUTER_MAX_TOKENS + (
        router_headroom
    )


def test_effective_bound_production_router_headroom_is_1024_part_2k() -> None:
    """The real, shipped router override (part 2k, raised from part 2j's original 512) --
    would FAIL if a future change silently lowered it back without updating this test and the
    ADR's own cited evidence (live-20261128T221541Z: an ambiguous message exhausted the full
    712-token bound under the old 512 headroom)."""
    settings = _reasoning_settings()
    assert settings.azure_openai_reasoning_headroom_by_call_type["router"] == 1024
    assert settings.effective_bound(ROUTER_MAX_TOKENS, "router") == ROUTER_MAX_TOKENS + 1024


def test_effective_bound_falls_back_to_the_flat_default_for_every_other_call_type() -> None:
    """Negative control: a call type NOT in the override map (today: everything except
    "router") is untouched by part 2j -- byte-identical to part 2g's own flat-headroom
    behaviour."""
    settings = _reasoning_settings()
    for call_type, base in (
        ("answer", 1024),
        ("groundedness", GROUNDEDNESS_MAX_TOKENS),
        ("rewrite", 128),
        ("chitchat", 80),
        ("offtopic", 80),
        ("abstention", 100),
        ("memory", 300),
        ("judge", 64),
    ):
        assert call_type not in settings.azure_openai_reasoning_headroom_by_call_type
        assert settings.effective_bound(base, call_type) == (
            base + settings.azure_openai_reasoning_headroom_tokens
        )


def test_effective_bound_per_call_type_override_never_applies_on_the_non_reasoning_path() -> None:
    """Non-reasoning path stays byte-identical regardless of the per-call-type map (part 2j
    must not change today's gpt-4.1-mini/Ollama behaviour)."""
    assert Settings().effective_bound(ROUTER_MAX_TOKENS, "router") == ROUTER_MAX_TOKENS


def test_chat_path_uses_reasoning_bounds_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(generation, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    answer = answer_from_chunks(chat, "How do I prevent SQL injection?", [_chunk()])
    assert not answer.abstained
    assert chat.bounds == [
        ("chat", Settings().max_tokens + 1024),
        ("chat", GROUNDEDNESS_MAX_TOKENS + 1024),
    ]


def test_stream_path_uses_reasoning_bounds_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    monkeypatch.setattr(generation, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    events = list(
        answer_question_stream(
            None,  # type: ignore[arg-type]
            "How do I prevent SQL injection?",
            chat=chat,
            use_rerank=False,
        )
    )
    result = events[-1]
    assert isinstance(result, StreamResult) and not result.answer.abstained
    # The router call lands in `assistant.router`, which binds its OWN `get_settings` -- only
    # `generation.get_settings` is patched above, so the router call still reads the real
    # (non-reasoning, test-default) settings; ROUTER_MAX_TOKENS is therefore unchanged, same
    # as before this helper existed.
    assert chat.bounds == [
        ("chat_json", ROUTER_MAX_TOKENS),
        ("chat_stream", Settings().max_tokens + 1024),
        ("chat_stream", GROUNDEDNESS_MAX_TOKENS + 1024),
    ]


# --- T11.3.4: explicit num_ctx per call type ------------------------------------------------


def test_chat_path_passes_num_ctx_per_call_type() -> None:
    chat = _RecordingChat()
    answer_from_chunks(chat, "How do I prevent SQL injection?", [_chunk()])
    settings = get_settings()
    assert chat.calls == [
        ("chat", settings.max_tokens, settings.num_ctx_answer, "answer"),
        ("chat", GROUNDEDNESS_MAX_TOKENS, settings.num_ctx_groundedness, "groundedness"),
    ]


def test_stream_path_passes_num_ctx_per_call_type(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _RecordingChat()
    list(
        answer_question_stream(
            None,  # type: ignore[arg-type]
            "How do I prevent SQL injection?",
            chat=chat,
            use_rerank=False,
        )
    )
    settings = get_settings()
    # T14.2.1/T14.2.3 (block 14-B2): the router call pins num_ctx_answer too (same reasoning
    # as agentic.reformulate/eval.judge.judge_correctness -- see
    # test_router_and_judge_calls_now_pin_num_ctx_to_match_answer_groundedness below).
    assert chat.calls == [
        ("chat_json", ROUTER_MAX_TOKENS, settings.num_ctx_answer, "router"),
        ("chat_stream", settings.max_tokens, settings.num_ctx_answer, "answer"),
        ("chat_stream", GROUNDEDNESS_MAX_TOKENS, settings.num_ctx_groundedness, "groundedness"),
    ]


def test_num_ctx_answer_and_groundedness_must_match() -> None:
    """Measured on the development machine (ADR 11 decision 8): Ollama reloads the whole
    model (~6.3 s) whenever a request's ``num_ctx`` differs from the one it is currently
    loaded with — including a request that omits ``num_ctx`` (Ollama's own default, 2048,
    differs from either of these). One answer always calls generate then groundedness back
    to back, so a mismatch here would reload qwen twice per answer — a latency regression
    invisible to every quality/functional test. See config.py's ``num_ctx_answer`` comment."""
    settings = get_settings()
    assert settings.num_ctx_answer == settings.num_ctx_groundedness


def _num_ctx_attr_name(call: ast.Call) -> str | None:
    """The attribute name of a ``num_ctx=settings.xxx`` keyword, or ``None`` if absent/not a
    plain attribute access (a static, no-import check of the actual source)."""
    for kw in call.keywords:
        if kw.arg == "num_ctx" and isinstance(kw.value, ast.Attribute):
            return kw.value.attr
    return None


def test_router_and_judge_calls_now_pin_num_ctx_to_match_answer_groundedness() -> None:
    """DA-11bB-1 (block B review, fixed block C): the agentic router's query rewrite
    (``agentic.reformulate``) and the eval correctness judge (``eval.judge.judge_correctness``)
    are NOT a future risk, as T11.3.4 assumed ("not on the live API path today") — the ``eval``
    gate step (``eval.benchmark``/``eval.runner``) already reuses ONE ``OllamaChat`` across
    generate -> groundedness -> judge (and the router's rewrite, when exercised) in the SAME
    process/keep-alive window, on every golden-set item, today. Both call sites now pin
    ``num_ctx_answer`` (== ``num_ctx_groundedness``, guarded above) so qwen is never reloaded
    mid-run.

    T14.2.1-T14.2.3 (block 14-B2): the LLM router (``assistant.router.route``) and the
    chit-chat reply (``assistant.fast_path.generate_chitchat_reply``) are on the LIVE chat
    path itself (not just the eval gate) and run back-to-back with generate/groundedness in
    the SAME process -- both pin ``num_ctx_answer`` too, same reasoning.

    T14.2.6 (block 14-C1): the memory-write call (``assistant.memory.summarize_turn``) runs
    right after generate/groundedness on the SAME turn (the live stream path) or the SAME
    dialogue turn (the eval runner) -- same reasoning, same pin.

    T14.3.3/T14.3.4 (block 14-D1): the off-topic redirect and the conversational abstention
    (``assistant.replies.generate_offtopic_reply``/``.generate_abstention_reply``) are on the
    LIVE chat path too (and the eval runner), run back-to-back with generate/groundedness in
    the SAME process -- both pin ``num_ctx_answer`` too, same reasoning.
    """
    from rag_app import agentic
    from rag_app.assistant import fast_path, memory, replies, router
    from rag_app.eval import judge

    for module in (agentic, judge, router, fast_path, memory, replies):
        calls = _llm_calls(Path(module.__file__))
        assert calls, f"{module.__name__}: expected at least one LLM call"
        attrs = [_num_ctx_attr_name(call) for call in calls]
        assert all(attr == "num_ctx_answer" for attr in attrs), (
            f"{module.__name__}: every LLM call must pin num_ctx=settings.num_ctx_answer"
            f" (got {attrs})"
        )


def test_eval_judge_passes_num_ctx_answer_and_call_type_judge() -> None:
    """Behavioural companion to the static check above: a real call records the right value,
    not just the right attribute name."""
    from rag_app.eval.judge import JUDGE_MAX_TOKENS, judge_correctness

    chat = _RecordingChat()
    judge_correctness(chat, "Q?", "reference answer", "candidate answer")
    settings = get_settings()
    assert chat.calls == [("chat", JUDGE_MAX_TOKENS, settings.num_ctx_answer, "judge")]


def test_agentic_reformulate_passes_num_ctx_answer_and_call_type_rewrite() -> None:
    from rag_app.agentic import REWRITE_MAX_TOKENS, reformulate

    chat = _RecordingChat()
    reformulate(chat, "sqli?")
    settings = get_settings()
    assert chat.calls == [("chat", REWRITE_MAX_TOKENS, settings.num_ctx_answer, "rewrite")]


# --- 14.7-migration-live part 2g: every small, fixed call-type bound now goes through
# ``settings.effective_bound`` -- these tests would FAIL on the pre-part-2g code (which always
# passed the bare constant, with no reasoning-path awareness at all, the exact bug the user's
# 3rd real run hit: 16/30 gpt-5-mini dialogues failed with AzureReasoningBudgetExhausted
# because e.g. the router/chit-chat/memory/judge calls never grew their tiny bound). Each pair
# below is a positive (reasoning path adds the headroom) / negative (non-reasoning path is
# byte-identical to before this helper existed) control. ------------------------------------


def test_agentic_reformulate_adds_headroom_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app import agentic

    monkeypatch.setattr(agentic, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    agentic.reformulate(chat, "sqli?")
    assert chat.bounds == [("chat", agentic.REWRITE_MAX_TOKENS + 1024)]


def test_agentic_reformulate_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.agentic import REWRITE_MAX_TOKENS, reformulate

    chat = _RecordingChat()
    reformulate(chat, "sqli?")
    assert chat.bounds == [("chat", REWRITE_MAX_TOKENS)]


def test_fast_path_chitchat_adds_headroom_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.assistant import fast_path

    monkeypatch.setattr(fast_path, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    fast_path.generate_chitchat_reply(chat, "hi", "en")
    assert chat.bounds == [("chat", fast_path.CHITCHAT_REPLY_MAX_TOKENS + 1024)]


def test_fast_path_chitchat_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.assistant.fast_path import CHITCHAT_REPLY_MAX_TOKENS, generate_chitchat_reply

    chat = _RecordingChat()
    generate_chitchat_reply(chat, "hi", "en")
    assert chat.bounds == [("chat", CHITCHAT_REPLY_MAX_TOKENS)]


def test_router_route_adds_headroom_on_the_reasoning_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Part 2j introduced "router"'s own per-call-type override
    (``azure_openai_reasoning_headroom_by_call_type``); part 2k raised it to 1024 (same value
    as the flat default every other call type below also gets, see
    ``_reasoning_settings()``'s own default) after a real run showed the original 512 was too
    tight for ambiguous messages -- the override entry is kept (rather than removed) so a
    future call-type-specific value can still be set independently of the flat default."""
    from rag_app.assistant import router

    monkeypatch.setattr(router, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    router.route(chat, "how do I prevent sql injection?")
    router_headroom = _reasoning_settings().azure_openai_reasoning_headroom_by_call_type["router"]
    assert chat.bounds == [("chat_json", router.ROUTER_MAX_TOKENS + router_headroom)]


def test_router_route_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.assistant.router import ROUTER_MAX_TOKENS, route

    chat = _RecordingChat()
    route(chat, "how do I prevent sql injection?")
    assert chat.bounds == [("chat_json", ROUTER_MAX_TOKENS)]


def test_replies_offtopic_and_abstention_add_headroom_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.assistant import replies

    monkeypatch.setattr(replies, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    replies.generate_offtopic_reply(chat, "what's the weather?", "en")
    replies.generate_abstention_reply(chat, "q", "en")
    assert chat.bounds == [
        ("chat", replies.OFFTOPIC_REPLY_MAX_TOKENS + 1024),
        ("chat", replies.ABSTENTION_REPLY_MAX_TOKENS + 1024),
    ]


def test_replies_offtopic_and_abstention_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.assistant.replies import (
        ABSTENTION_REPLY_MAX_TOKENS,
        OFFTOPIC_REPLY_MAX_TOKENS,
        generate_abstention_reply,
        generate_offtopic_reply,
    )

    chat = _RecordingChat()
    generate_offtopic_reply(chat, "what's the weather?", "en")
    generate_abstention_reply(chat, "q", "en")
    assert chat.bounds == [
        ("chat", OFFTOPIC_REPLY_MAX_TOKENS),
        ("chat", ABSTENTION_REPLY_MAX_TOKENS),
    ]


def test_memory_summarize_turn_adds_headroom_on_the_reasoning_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rag_app.assistant import memory

    monkeypatch.setattr(memory, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    memory.summarize_turn(chat, previous_summary=None, last_turn=None, question="q", answer="a")
    assert chat.bounds == [("chat_json", memory.MEMORY_SUMMARY_MAX_TOKENS + 1024)]


def test_memory_summarize_turn_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.assistant.memory import MEMORY_SUMMARY_MAX_TOKENS, summarize_turn

    chat = _RecordingChat()
    summarize_turn(chat, previous_summary=None, last_turn=None, question="q", answer="a")
    assert chat.bounds == [("chat_json", MEMORY_SUMMARY_MAX_TOKENS)]


def test_judge_calls_add_headroom_on_the_reasoning_path(monkeypatch: pytest.MonkeyPatch) -> None:
    from rag_app.eval import judge

    monkeypatch.setattr(judge, "get_settings", _reasoning_settings)
    chat = _RecordingChat()
    judge.judge_correctness(chat, "Q?", "reference", "candidate")
    judge.judge_no_claims(chat, "Q?", "I don't know")
    assert chat.bounds == [
        ("chat", judge.JUDGE_MAX_TOKENS + 1024),
        ("chat", judge.JUDGE_MAX_TOKENS + 1024),
    ]


def test_judge_calls_unchanged_on_the_non_reasoning_path() -> None:
    from rag_app.eval.judge import JUDGE_MAX_TOKENS, judge_correctness, judge_no_claims

    chat = _RecordingChat()
    judge_correctness(chat, "Q?", "reference", "candidate")
    judge_no_claims(chat, "Q?", "I don't know")
    assert chat.bounds == [("chat", JUDGE_MAX_TOKENS), ("chat", JUDGE_MAX_TOKENS)]


# --- End-to-end proof (part 2g, C): a real call site fails with just its small base bound on
# the reasoning path, but succeeds once ``effective_bound`` adds the headroom -- exactly the
# user's 3rd real run's own failure mode (AzureReasoningBudgetExhausted on agentic.reformulate-
# shaped small-bound calls), fixed by this block. ------------------------------------------


def test_reformulate_fails_with_the_bare_base_bound_but_succeeds_with_the_headroom(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    from rag_app import llm as llm_module
    from rag_app.agentic import REWRITE_MAX_TOKENS, reformulate
    from rag_app.llm import AzureOpenAIChat, AzureReasoningBudgetExhausted

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> Any:
        request = httpx.Request("POST", _url)
        sent_bound = json["max_completion_tokens"]
        if sent_bound < REWRITE_MAX_TOKENS + 1024:
            # The bare base bound (no headroom) -- the reasoning deployment's hidden tokens
            # exhaust it before any visible content, exactly the live-run failure mode.
            return httpx.Response(
                200,
                request=request,
                json={"choices": [{"message": {"content": ""}, "finish_reason": "length"}]},
            )
        return httpx.Response(
            200,
            request=request,
            json={"choices": [{"message": {"content": "precise rewritten query"}}]},
        )

    monkeypatch.setattr(llm_module.httpx, "post", fake_post)

    # Negative control: the bare base bound alone (no headroom) fails.
    bare_client = AzureOpenAIChat(
        endpoint="http://fake", api_key="k", deployment="d", api_version="v", reasoning_model=True
    )
    with pytest.raises(AzureReasoningBudgetExhausted):
        bare_client.chat(
            [{"role": "user", "content": "sqli?"}],
            max_tokens=REWRITE_MAX_TOKENS,
            call_type="rewrite",
        )

    # Positive: the real call site (agentic.reformulate), through effective_bound, adds the
    # headroom automatically and succeeds.
    monkeypatch.setattr(
        "rag_app.agentic.get_settings",
        lambda: Settings(llm_provider="azure_openai", azure_openai_reasoning_model=True),
    )
    result = reformulate(bare_client, "sqli?")
    assert result == "precise rewritten query"
