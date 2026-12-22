"""Tracing gate test (T16.5.5, block 16-T): one question through the REAL answer pipeline
(only retrieval and the LLM are faked) produces the expected spans with the stage names, and a
recursive scan of every exported value finds no user text. No collector: ``InMemoryExporter``.

The question, the retrieved chunk and the model's answer carry distinctive marker words; the
scan looks for any of them anywhere in the OTLP body that would leave the process. A negative
control proves the scan catches text when a span does carry it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from rag_app import generation, tracing
from rag_app.llm import Usage
from rag_app.retrieval import RetrievedChunk

QUESTION = "How should Zephyrine Quillfeather rotate the vaultkeeper credentials?"
ANSWER = "Rotate the marmalade credentials every ninety days [1]."
CHUNK_TEXT = "Gooseberry policy: rotate service credentials regularly."
MARKERS = ("zephyrine", "quillfeather", "vaultkeeper", "marmalade", "gooseberry", "ninety")


@pytest.fixture(autouse=True)
def _reset_tracing() -> Iterator[None]:
    tracing.reset()
    yield
    tracing.reset()


def _strings(obj: Any) -> Iterator[str]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(obj, list | tuple):
        for item in obj:
            yield from _strings(item)
    else:
        yield str(obj)


def user_text_found(body: dict[str, Any]) -> list[str]:
    """Every exported string (keys included) that contains user/corpus/answer text."""
    texts = (QUESTION.lower(), ANSWER.lower(), CHUNK_TEXT.lower(), *MARKERS)
    return [s for s in _strings(body) if any(t in s.lower() for t in texts)]


def _chunk() -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="c1",
        heading="Gooseberry heading",
        text=CHUNK_TEXT,
        version="2021",
        effective_date=None,
        score=1.0,
    )


class _FakeChat:
    """``chat()``: first the answer, then the groundedness verdict; ``chat_json``: fallback
    (the router's conservative "security" path); ``chat_stream``: the answer as deltas."""

    def __init__(self) -> None:
        self.calls = 0

    def chat(self, *_a: object, **_kw: object) -> str:
        self.calls += 1
        return ANSWER if self.calls == 1 else "GROUNDED"

    def chat_json(self, _m: object, _s: object, *, fallback: object, **_kw: object) -> object:
        return fallback

    def chat_stream(self, *_a: object, usage: Usage | None = None, **_kw: object) -> Iterator[str]:
        yield from ANSWER.split(" ")
        if usage is not None:
            usage.add(Usage(prompt_tokens=10, completion_tokens=8))


def _names(spans: list[tracing.FinishedSpan]) -> list[str]:
    return [s.name for s in spans]


def test_one_question_produces_the_expected_spans_without_user_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter, model="qwen2.5:7b-instruct-q4_K_M")

    answer = generation.answer_question(None, QUESTION, chat=_FakeChat(), use_rerank=False)  # type: ignore[arg-type]
    assert not answer.abstained

    spans = exporter.spans
    assert len({s.trace_id for s in spans}) == 1
    root = spans[-1]
    assert root.name == "request" and root.parent_span_id is None
    assert root.attributes["secrag.streaming"] is False
    assert root.attributes["secrag.intent"] == "security"
    assert root.attributes["secrag.chunk_ids"] == ["c1"]
    assert root.attributes["secrag.chunk_scores"] == [1.0]
    assert "secrag.dropped_attributes" not in root.attributes
    by_id = {s.span_id: s for s in spans}
    stage_spans = [s for s in spans if s.parent_span_id == root.span_id]
    assert [(s.name, s.attributes["secrag.stage"]) for s in stage_spans] == [
        ("router", "classify"),
        ("generation", "generate"),
        ("groundedness", "groundedness"),
    ]
    steps = sorted(
        (by_id[s.parent_span_id].name, s.name)
        for s in spans
        if s.parent_span_id and s.parent_span_id != root.span_id
    )
    assert steps == sorted(
        [
            ("generation", "build_prompt"),
            ("generation", "llm_first_token"),
            ("generation", "parse_answer"),
            ("groundedness", "build_check_prompt"),
            ("groundedness", "llm_verdict"),
            ("groundedness", "parse_verdict"),
        ]
    )
    assert len(spans) == 10
    assert all(s.attributes["secrag.outcome"] == "ok" for s in spans)

    body = tracing.otlp_json(spans)
    assert user_text_found(body) == []
    # Every exported attribute key is on the closed allow-list.
    assert {k for s in spans for k in s.attributes} <= set(tracing.ALLOWED_ATTRIBUTES)


class _FakeEmbedder:
    def embed_one(self, _text: str) -> list[float]:
        return [0.0] * 4


class _FakeCrossEncoder:
    def predict(self, pairs: list[tuple[str, str]]) -> list[float]:
        return [1.0] * len(pairs)


def test_retrieval_and_rerank_produce_their_stage_and_step_spans(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-16-T-5: the real ``hybrid_search`` + ``CrossEncoderReranker.rerank`` run (only the
    embedder, the SQL helpers and the model are faked), so their ``timing`` stages/steps map to
    ``retrieval``/``rerank`` spans end to end, still without any user text."""
    from rag_app import reranking, retrieval

    monkeypatch.setattr(retrieval, "OllamaEmbedder", _FakeEmbedder)
    monkeypatch.setattr(retrieval, "_vector_uids", lambda *_a, **_k: ["c1"])
    monkeypatch.setattr(retrieval, "_bm25_uids", lambda *_a, **_k: ["c1"])
    monkeypatch.setattr(retrieval, "_load_chunks", lambda *_a, **_k: {"c1": _chunk()})
    reranker = reranking.CrossEncoderReranker()
    reranker._model = _FakeCrossEncoder()  # type: ignore[assignment]
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)

    answer = generation.answer_question(None, QUESTION, chat=_FakeChat(), reranker=reranker)  # type: ignore[arg-type]
    assert not answer.abstained

    spans = exporter.spans
    root = spans[-1]
    assert root.name == "request" and {s.trace_id for s in spans} == {root.trace_id}
    assert root.attributes["secrag.chunk_ids"] == ["c1"]
    stages = [
        (s.name, s.attributes["secrag.stage"]) for s in spans if s.parent_span_id == root.span_id
    ]
    assert stages == [
        ("router", "classify"),
        ("retrieval", "embed"),
        ("retrieval", "hybrid_search"),
        ("rerank", "rerank_inference"),
        ("generation", "generate"),
        ("groundedness", "groundedness"),
    ]
    by_id = {s.span_id: s for s in spans}
    steps = {
        (by_id[s.parent_span_id].attributes["secrag.stage"], s.name)
        for s in spans
        if s.parent_span_id and s.parent_span_id != root.span_id
    }
    assert {
        ("embed", "embed_query"),
        ("hybrid_search", "vector_search"),
        ("hybrid_search", "bm25_search"),
        ("hybrid_search", "rrf_fusion"),
        ("hybrid_search", "load_chunks"),
        ("rerank_inference", "wait_slot"),
        ("rerank_inference", "cross_encoder"),
        ("rerank_inference", "order_by_scores"),
    } <= steps
    assert user_text_found(tracing.otlp_json(spans)) == []


def test_streaming_question_records_the_stream_spans_without_user_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Unlike `answer_question`, the streaming path calls `embed_query` itself (T13.12.5/
    # DEBT-062, see generation.py's own comment) instead of leaving it inside
    # `hybrid_search`, so faking `hybrid_search` alone is not enough here: the real
    # `OllamaEmbedder` would still make a live HTTP call. Fake it too (same pattern as
    # DA-16-T-5's `_FakeEmbedder` above) so this test never needs a live Ollama.
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    monkeypatch.setattr(generation, "OllamaEmbedder", _FakeEmbedder)
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)

    events = list(
        generation.answer_question_stream(None, QUESTION, chat=_FakeChat(), use_rerank=False)  # type: ignore[arg-type]
    )
    assert events

    spans = exporter.spans
    root = spans[-1]
    assert root.name == "request" and root.attributes["secrag.streaming"] is True
    assert "secrag.ttft_ms" in root.attributes
    assert root.attributes["gen_ai.usage.input_tokens"] > 0
    assert root.attributes["gen_ai.usage.output_tokens"] > 0
    assert root.attributes["secrag.intent"] == "security"
    # One trace, and every parent link resolves inside it (the streaming hand-off path).
    assert {s.trace_id for s in spans} == {root.trace_id}
    ids = {s.span_id for s in spans}
    assert all(s.parent_span_id in ids for s in spans if s is not root)
    names = set(_names(spans))
    assert {"router", "generation", "token_stream"} <= names
    assert user_text_found(tracing.otlp_json(spans)) == []


def test_negative_control_the_scan_catches_text_in_a_span() -> None:
    """A span that DID carry the question (bypassing the guard) must fail the scan."""
    leaked = tracing.FinishedSpan(
        "request", "a" * 32, "b" * 16, None, 1, 2, {"secrag.stage": QUESTION}, False
    )
    assert user_text_found(tracing.otlp_json([leaked]))


def test_negative_control_the_guard_drops_text_offered_through_the_public_api() -> None:
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)
    with tracing.span("request", {"secrag.stage": QUESTION, "question": QUESTION}):
        tracing.set_attributes({"secrag.intent": ANSWER, "secrag.model": QUESTION})
    body = tracing.otlp_json(exporter.spans)
    assert user_text_found(body) == []
    assert exporter.spans[0].attributes["secrag.dropped_attributes"] == 4
    assert "zephyrine" not in json.dumps(body).lower()
