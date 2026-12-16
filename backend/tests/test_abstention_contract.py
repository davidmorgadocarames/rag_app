"""The abstention contract (T15.19.3, block abstain-contract, gap G-b, DEC-092/118).

Every test here fails on pre-abstain-contract code: ``generation.Answer`` had no
``abstention_reason`` field at all, so every assertion on it would be an ``AttributeError``
(or, for the eval-level checks, ``rag_app.eval.deterministic`` had no
``check_abstention_reason`` function and ``GoldenItem``/``Turn`` had no
``expected_abstention_reason`` field).
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import rag_app
from rag_app import generation
from rag_app.abstention import (
    ABSTENTION_REASONS,
    check_abstention_contract,
    is_valid_abstention_reason,
)
from rag_app.config import Settings
from rag_app.eval.dataset import Dialogue, GoldenItem, PreparedReply, Turn, _turn_from_row
from rag_app.eval.deterministic import check_abstention_reason
from rag_app.eval.gate import _abstention_reason_failures, _abstention_reason_failures_v2
from rag_app.eval.metrics import DialogueTurnResult, ItemResult
from rag_app.eval.runner import _PreparedReplyChat, evaluate
from rag_app.generation import INSUFFICIENT, StreamResult
from rag_app.llm import AzureOpenAIChat, OllamaChat, Usage, make_chat_client
from rag_app.retrieval import RetrievedChunk

# --- abstention.py: the pure contract -------------------------------------------------------


def test_all_five_reason_codes_are_valid() -> None:
    assert ABSTENTION_REASONS == {
        "no_chunks",
        "below_threshold",
        "contradictory_evidence",
        "unsupported_claim",
        "loop_limit",
    }
    for reason in ABSTENTION_REASONS:
        assert is_valid_abstention_reason(reason) is True


def test_none_and_unknown_reasons_are_invalid() -> None:
    assert is_valid_abstention_reason(None) is False
    assert is_valid_abstention_reason("made_up_reason") is False


def test_an_abstention_without_a_code_fails_the_contract() -> None:
    """The row's own Done-when, at the contract level: ``abstained=True`` with no reason."""
    assert check_abstention_contract(True, None) is False


def test_an_abstention_with_a_valid_code_passes_the_contract() -> None:
    for reason in ABSTENTION_REASONS:
        assert check_abstention_contract(True, reason) is True


def test_a_non_abstained_answer_must_carry_no_reason() -> None:
    assert check_abstention_contract(False, None) is True
    assert check_abstention_contract(False, "no_chunks") is False


def test_loop_limit_has_no_production_producer_yet_but_validates_at_contract_level() -> None:
    """T17.1.2/T20.2.1 (DEC-092 C1) will be the real producer; today this is the ONLY place
    ``loop_limit`` is exercised -- a future producer attaching it must stay contract-valid."""
    answer = generation.Answer(
        text="draft not approved", abstained=True, abstention_reason="loop_limit"
    )
    assert check_abstention_contract(answer.abstained, answer.abstention_reason) is True


# --- generation.py: the real producers -------------------------------------------------------


def _chunk(text: str = "Use parameterized queries.") -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="c1", heading="h", text=text, version="2021", effective_date=None, score=1.0
    )


class _FakeChatSync:
    """Non-streaming ``chat()``: first call answers, second is the groundedness verdict --
    same minimal fake ``test_generation.py``'s own ``_FakeChatSync`` already uses."""

    def __init__(self, answer_text: str, verdict: str = "GROUNDED") -> None:
        self._answer_text = answer_text
        self._verdict = verdict
        self.calls = 0

    def chat(self, *_a: object, **_kw: object) -> str:
        self.calls += 1
        return self._answer_text if self.calls == 1 else self._verdict

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        return fallback


class _FakeChat:
    """Minimal ``chat_stream`` fake (streaming path), same shape as ``test_generation.py``'s."""

    def __init__(self, deltas: list[str]) -> None:
        self._deltas = deltas

    def chat_stream(self, *_a: object, usage: Usage | None = None, **_kw: object) -> Iterator[str]:
        yield from self._deltas
        if usage is not None:
            usage.add(Usage(prompt_tokens=10, completion_tokens=len(self._deltas)))


class _FakeChatStreamSeq:
    """One fixed delta sequence per ``chat_stream`` call, in order (streaming groundedness
    needs a SECOND call)."""

    def __init__(self, sequences: list[list[str]]) -> None:
        self._sequences = sequences
        self.calls = 0

    def chat_stream(self, *_a: object, usage: Usage | None = None, **_kw: object) -> Iterator[str]:
        seq = self._sequences[self.calls]
        self.calls += 1
        yield from seq
        if usage is not None:
            usage.add(Usage(prompt_tokens=10, completion_tokens=len(seq)))

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        return fallback


def test_no_chunks_abstains_with_no_chunks_reason() -> None:
    answer = generation.answer_from_chunks(_FakeChatSync("unused"), "q", [])
    assert answer.abstained is True
    assert answer.abstention_reason == "no_chunks"


def test_insufficient_sentinel_abstains_with_below_threshold_reason() -> None:
    answer = generation.answer_from_chunks(_FakeChatSync(INSUFFICIENT), "q", [_chunk()])
    assert answer.abstained is True
    assert answer.abstention_reason == "below_threshold"


def test_citation_only_after_retry_abstains_with_unsupported_claim_reason() -> None:
    """F70: both attempts (original + the one retry) return a bare citation marker."""
    answer = generation.answer_from_chunks(_FakeChatSync("[1]", verdict="[1]"), "q", [_chunk()])
    assert answer.abstained is True
    assert answer.abstention_reason == "unsupported_claim"


def test_no_citation_abstains_with_unsupported_claim_reason() -> None:
    chat = _FakeChatSync("This is a real sentence that cites nothing at all from the context.")
    answer = generation.answer_from_chunks(chat, "q", [_chunk()])
    assert answer.abstained is True
    assert answer.abstention_reason == "unsupported_claim"


def test_not_grounded_abstains_with_contradictory_evidence_reason() -> None:
    chat = _FakeChatSync("Parameterized queries stop it [1].", verdict="NOT_GROUNDED")
    answer = generation.answer_from_chunks(chat, "q", [_chunk()])
    assert answer.abstained is True
    assert answer.abstention_reason == "contradictory_evidence"


def test_grounded_answer_carries_no_abstention_reason() -> None:
    chat = _FakeChatSync("Parameterized queries stop it [1].", verdict="GROUNDED")
    answer = generation.answer_from_chunks(chat, "q", [_chunk()])
    assert answer.abstained is False
    assert answer.abstention_reason is None


# --- the SAME reasons on the STREAM path (API + stream, backwards compatible) ---------------


def test_stream_no_chunks_abstains_with_no_chunks_reason(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [])
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    events = list(
        generation.answer_question_stream(
            object(),  # type: ignore[arg-type]
            "what is xss",
            chat=_FakeChat([]),  # type: ignore[arg-type]
            use_rerank=False,
        )
    )
    result = events[-1]
    assert isinstance(result, StreamResult)
    assert result.answer.abstained is True
    assert result.answer.abstention_reason == "no_chunks"


def test_stream_no_citation_abstains_with_unsupported_claim_reason(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    events = list(
        generation.answer_question_stream(
            object(),  # type: ignore[arg-type]
            "what is xss",
            chat=_FakeChat(["This cites nothing from the context at all."]),  # type: ignore[arg-type]
            use_rerank=False,
        )
    )
    result = events[-1]
    assert isinstance(result, StreamResult)
    assert result.answer.abstained is True
    assert result.answer.abstention_reason == "unsupported_claim"


def test_stream_not_grounded_abstains_with_contradictory_evidence_reason(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    chat = _FakeChatStreamSeq([["Parameterized queries stop it [1]."], ["NOT_GROUNDED"]])
    events = list(
        generation.answer_question_stream(
            object(),  # type: ignore[arg-type]
            "what is xss",
            chat=chat,  # type: ignore[arg-type]
            use_rerank=False,
        )
    )
    result = events[-1]
    assert isinstance(result, StreamResult)
    assert result.answer.abstained is True
    assert result.answer.abstention_reason == "contradictory_evidence"


# --- eval/deterministic.py: the exam-level check ---------------------------------------------


def test_no_expectation_is_a_no_op() -> None:
    assert check_abstention_reason(abstained=True, reason=None, expected_reason=None) == []
    assert check_abstention_reason(abstained=False, reason=None, expected_reason=None) == []


def test_expected_reason_but_no_abstention_fails() -> None:
    issues = check_abstention_reason(abstained=False, reason=None, expected_reason="no_chunks")
    assert issues and "did not abstain" in issues[0]


def test_abstention_with_no_code_fails_even_when_a_reason_is_expected() -> None:
    """The row's own Done-when, at the exam level: an abstention without a code fails."""
    issues = check_abstention_reason(abstained=True, reason=None, expected_reason="no_chunks")
    assert issues and "no valid reason code" in issues[0]


def test_wrong_reason_code_fails() -> None:
    issues = check_abstention_reason(
        abstained=True, reason="unsupported_claim", expected_reason="no_chunks"
    )
    assert issues and "mismatch" in issues[0]


def test_matching_reason_code_passes() -> None:
    assert (
        check_abstention_reason(abstained=True, reason="no_chunks", expected_reason="no_chunks")
        == []
    )


# --- eval/dataset.py: the fixture field --------------------------------------------------


def test_golden_item_defaults_to_no_expectation() -> None:
    item = GoldenItem(
        id="x",
        question="q",
        ground_truth="gt",
        expected_doc=None,
        version=None,
        answerable=False,
    )
    assert item.expected_abstention_reason is None


def test_turn_from_row_reads_the_expected_reason() -> None:
    turn = _turn_from_row(
        {
            "message": "How do I configure a Cisco ASA firewall?",
            "expected_intent": "security",
            "language": "en",
            "answerable": False,
            "expected_abstention_reason": "below_threshold",
        }
    )
    assert turn.expected_abstention_reason == "below_threshold"


# --- eval/gate.py: each reason has >= 1 exam item that passes ONLY with the right code -----


def _dialogue_with_turn(turn: Turn) -> Dialogue:
    return Dialogue(id="dlg-1", turns=(turn,))


def test_gate_v2_passes_only_when_the_reason_matches() -> None:
    turn = Turn(
        message="How do I configure a Cisco ASA firewall?",
        expected_intent="security",
        language="en",
        answerable=False,
        expected_abstention_reason="below_threshold",
    )
    dialogues = [_dialogue_with_turn(turn)]

    correct = DialogueTurnResult(
        dialogue_id="dlg-1",
        turn_index=0,
        expected_intent="security",
        observed_intent="security",
        is_noisy=False,
        retrieved_docs=[],
        expected_doc=None,
        answerable=False,
        abstained=True,
        reply_text="I don't know.",
        correct=None,
        clarified=False,
        abstention_no_claims=None,
        latency_s=0.1,
        abstention_reason="below_threshold",
    )
    assert _abstention_reason_failures_v2([correct], dialogues) == []

    wrong_code = DialogueTurnResult(**{**vars(correct), "abstention_reason": "no_chunks"})
    assert _abstention_reason_failures_v2([wrong_code], dialogues) != []

    no_code = DialogueTurnResult(**{**vars(correct), "abstention_reason": None})
    failures = _abstention_reason_failures_v2([no_code], dialogues)
    assert failures and "no valid reason code" in failures[0]

    not_abstained = DialogueTurnResult(
        **{**vars(correct), "abstained": False, "abstention_reason": None}
    )
    assert _abstention_reason_failures_v2([not_abstained], dialogues) != []


def test_gate_v1_passes_only_when_the_reason_matches() -> None:
    item = GoldenItem(
        id="no-chunks-item",
        question="q",
        ground_truth="",
        expected_doc=None,
        version="no-such-edition",
        answerable=False,
        expected_abstention_reason="no_chunks",
    )
    correct = ItemResult(
        id="no-chunks-item",
        answerable=False,
        retrieved_docs=[],
        expected_doc=None,
        abstained=True,
        grounded=False,
        correct=None,
        abstention_reason="no_chunks",
    )
    assert _abstention_reason_failures([correct], [item]) == []

    wrong = ItemResult(**{**vars(correct), "abstention_reason": "below_threshold"})
    assert _abstention_reason_failures([wrong], [item]) != []


# --- fix round 3 (DEC-144): REAL golden-set items for unsupported_claim/contradictory_evidence
# via a PREPARED, fault-injected model reply (rag_app.eval.runner._PreparedReplyChat) ---------
#
# Every test below fails on the pre-fix-round-3 code: `GoldenItem` had no `prepared_reply`
# field at all (`TypeError: unexpected keyword argument`), and `rag_app.eval.runner` had no
# `_PreparedReplyChat` (`ImportError`).


def _item_chunk() -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="cs-sql-injection-prevention::1",
        heading="Use parameterized queries",
        text="Use parameterized queries to prevent SQL injection.",
        version="2021",
        effective_date=None,
        score=1.0,
    )


def _fake_session_evaluate(items: list[GoldenItem], chat: object) -> list[ItemResult]:
    """`evaluate()`'s own ``retrieve``/``get_shared_reranker`` imports are deferred (resolved
    at call time), same reason ``test_eval_dialogue_runner.py`` monkeypatches
    ``rag_app.reranking.retrieve`` directly instead of ``rag_app.eval.runner.retrieve`` (which
    does not exist as a module-level name)."""
    import pytest

    mp = pytest.MonkeyPatch()
    try:
        mp.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
        mp.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [_item_chunk()])
        return evaluate(object(), items, chat=chat)  # type: ignore[arg-type]
    finally:
        mp.undo()


def test_prepared_reply_chat_fires_the_answer_call_type_once_only() -> None:
    """The wrapper intercepts exactly the ``"answer"`` call, never touches the real delegate
    for it, and falls through to the delegate for every other call type/every later call."""
    prepared = PreparedReply(answer="prepared text")
    delegate = _FakeChatSync("delegate text")
    chat = _PreparedReplyChat(delegate, prepared)

    assert chat.chat([], call_type="answer") == "prepared text"
    assert delegate.calls == 0  # the real delegate was never reached for this call
    # a SECOND "answer" call (e.g. a retry) is no longer prepared -- falls through for real
    assert chat.chat([], call_type="answer") == "delegate text"
    assert delegate.calls == 1


class _CallTypeEchoChat:
    """Minimal fake that answers by ``call_type`` (unlike ``_FakeChatSync``, which answers by
    call ORDER) -- used only to test ``_PreparedReplyChat``'s own fall-through in isolation."""

    def __init__(self, reply_by_call_type: dict[str, str]) -> None:
        self._reply_by_call_type = reply_by_call_type
        self.calls: list[str] = []

    def chat(self, *_a: object, call_type: str = "unknown", **_kw: object) -> str:
        self.calls.append(call_type)
        return self._reply_by_call_type.get(call_type, "unused")


def test_prepared_reply_chat_fires_groundedness_only_when_the_item_prepared_one() -> None:
    delegate = _CallTypeEchoChat({"groundedness": "GROUNDED"})
    chat = _PreparedReplyChat(delegate, PreparedReply(answer="a"))  # no groundedness prepared
    assert chat.chat([], call_type="groundedness") == "GROUNDED"  # falls through for real
    assert delegate.calls == ["groundedness"]

    chat2 = _PreparedReplyChat(
        _CallTypeEchoChat({}), PreparedReply(answer="a", groundedness="NOT_GROUNDED")
    )
    assert chat2.chat([], call_type="groundedness") == "NOT_GROUNDED"


def test_evaluate_attaches_unsupported_claim_from_a_prepared_reply() -> None:
    """The REAL `generation.answer_from_chunks` code decides this, from a REAL (mocked)
    retrieval -- only the model's own wording is replaced."""
    item = GoldenItem(
        id="neg-unsupported-claim",
        question="How do I prevent SQL injection?",
        ground_truth="NOT_IN_CORPUS",
        expected_doc=None,
        version=None,
        answerable=False,
        expected_abstention_reason="unsupported_claim",
        prepared_reply=PreparedReply(
            answer="I believe this is handled somewhere, though I am not certain exactly how."
        ),
    )
    chat = _FakeChatSync("unused")
    results = _fake_session_evaluate([item], chat)
    assert results[0].abstention_reason == "unsupported_claim"
    assert chat.calls == 0  # the real delegate was never reached: fully injected
    assert _abstention_reason_failures(results, [item]) == []


def test_evaluate_attaches_contradictory_evidence_from_a_prepared_reply() -> None:
    item = GoldenItem(
        id="neg-contradictory-evidence",
        question="How do I prevent SQL injection?",
        ground_truth="NOT_IN_CORPUS",
        expected_doc=None,
        version=None,
        answerable=False,
        expected_abstention_reason="contradictory_evidence",
        prepared_reply=PreparedReply(
            answer="Parameterized queries are irrelevant to preventing SQL injection [1].",
            groundedness="NOT_GROUNDED",
        ),
    )
    chat = _FakeChatSync("unused")
    results = _fake_session_evaluate([item], chat)
    assert results[0].abstention_reason == "contradictory_evidence"
    assert chat.calls == 0
    assert _abstention_reason_failures(results, [item]) == []


def test_prepared_reply_items_fail_the_exam_when_the_mapping_is_broken(
    monkeypatch,  # type: ignore[no-untyped-def]
) -> None:
    """DEC-144: proves these are REAL discriminating exam items, not vacuous passes --
    temporarily breaking the reason the real code attaches (monkeypatch, never stashing, F80)
    must make the SAME prepared-reply item fail the exam check."""
    item = GoldenItem(
        id="neg-contradictory-evidence",
        question="How do I prevent SQL injection?",
        ground_truth="NOT_IN_CORPUS",
        expected_doc=None,
        version=None,
        answerable=False,
        expected_abstention_reason="contradictory_evidence",
        prepared_reply=PreparedReply(
            answer="Parameterized queries are irrelevant to preventing SQL injection [1].",
            groundedness="NOT_GROUNDED",
        ),
    )
    real_answer_from_chunks = generation.answer_from_chunks

    def _wrong_code(*args: object, **kwargs: object) -> generation.Answer:
        answer = real_answer_from_chunks(*args, **kwargs)  # type: ignore[arg-type]
        if answer.abstained:
            answer.abstention_reason = "below_threshold"  # the WRONG code, on purpose
        return answer

    monkeypatch.setattr(generation, "answer_from_chunks", _wrong_code)
    results = _fake_session_evaluate([item], _FakeChatSync("unused"))
    assert results[0].abstention_reason == "below_threshold"
    failures = _abstention_reason_failures(results, [item])
    assert failures and "mismatch" in failures[0]

    def _no_code(*args: object, **kwargs: object) -> generation.Answer:
        answer = real_answer_from_chunks(*args, **kwargs)  # type: ignore[arg-type]
        if answer.abstained:
            answer.abstention_reason = None  # no code at all, on purpose
        return answer

    monkeypatch.setattr(generation, "answer_from_chunks", _no_code)
    results_no_code = _fake_session_evaluate([item], _FakeChatSync("unused"))
    failures_no_code = _abstention_reason_failures(results_no_code, [item])
    assert failures_no_code and "no valid reason code" in failures_no_code[0]


# --- the injection seam cannot leak to production (DEC-144) ----------------------------------

_SRC = Path(rag_app.__file__).parent
# `eval/` is the gate/dev module tree the seam itself lives in; `devtools/` is the OTHER
# gate-only tree (`schema_check.py`'s own docstring names the seam in prose, never imports
# it) -- neither is reachable from a live request. Every module outside both must never
# reference the seam at all.
_GATE_ONLY_DIRS = {"eval", "devtools"}
_PRODUCTION_PY_FILES = [
    p for p in sorted(_SRC.rglob("*.py")) if not _GATE_ONLY_DIRS & set(p.relative_to(_SRC).parts)
]


def test_prepared_reply_chat_cannot_be_reached_from_production() -> None:
    """Every production module (everything outside `rag_app.eval`) is grepped for any
    reference to the injection seam -- it must be completely absent, not merely unused."""
    assert _PRODUCTION_PY_FILES  # sanity: the scan actually found files
    for path in _PRODUCTION_PY_FILES:
        text = path.read_text(encoding="utf-8")
        assert "PreparedReply" not in text, f"{path} references the exam-only injection seam"


def test_make_chat_client_never_returns_the_prepared_reply_wrapper() -> None:
    """No `Settings`/env combination a live request could produce ever makes the production
    chat-client factory return anything but a real provider client -- `make_chat_client` reads
    only `Settings.llm_provider` and never consults anything named `prepared_reply`."""
    ollama_client = make_chat_client(Settings(llm_provider="ollama"))
    assert isinstance(ollama_client, OllamaChat)
    assert not isinstance(ollama_client, _PreparedReplyChat)

    azure_client = make_chat_client(Settings(llm_provider="azure_openai"))
    assert isinstance(azure_client, AzureOpenAIChat)
    assert not isinstance(azure_client, _PreparedReplyChat)
