"""Unit tests for ``chat_json`` (T14.1.1/T14.1.2): structured output, mocked -- no live
Ollama call (cost, per the orchestrator's prompt).

Covers: Ollama's ``format`` field pinned to the plain, untightened Pydantic schema; the
shared validate/retry/fallback contract (one bounded retry, then the caller's safe
fallback) for both invalid JSON and a schema violation; ``num_ctx``/``call_type``
plumbing identical to ``chat``/``chat_stream``.
"""

from __future__ import annotations

import enum
import logging
from typing import Any

import pytest
from pydantic import BaseModel

from rag_app import llm
from rag_app.llm import OllamaChat


class _RouterOutput(BaseModel):
    intent: str
    language: str


_FALLBACK = _RouterOutput(intent="security", language="en")


class _Nested(BaseModel):
    topic: str


class _Mood(str, enum.Enum):
    HAPPY = "happy"
    SAD = "sad"


class _WithOptionalNestedListAndEnum(BaseModel):
    name: str
    note: str | None = None
    mood: _Mood
    nested: _Nested
    items: list[_Nested]


# --- Fake HTTP plumbing (same pattern as test_llm.py) ----------------------------------------


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


def _ollama_payload(content: str) -> dict[str, Any]:
    return {"message": {"content": content}}


# --- OllamaChat.chat_json ---------------------------------------------------------------------


def test_ollama_chat_json_happy_path_returns_validated_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> _FakeHttpResponse:
        captured.append(json)
        return _FakeHttpResponse(_ollama_payload('{"intent": "chitchat", "language": "en"}'))

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = OllamaChat(host="http://fake", model="m")
    result = client.chat_json(
        [{"role": "user", "content": "hi"}],
        _RouterOutput,
        fallback=_FALLBACK,
        max_tokens=64,
        num_ctx=8192,
        call_type="router",
    )
    assert result == _RouterOutput(intent="chitchat", language="en")
    assert len(captured) == 1
    body = captured[0]
    assert body["format"] == _RouterOutput.model_json_schema()
    assert body["options"]["num_ctx"] == 8192
    assert body["options"]["num_predict"] == 64


def test_ollama_chat_json_retries_once_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> _FakeHttpResponse:
        calls["n"] += 1
        if calls["n"] == 1:
            content = "not json at all"
        else:
            content = '{"intent": "security", "language": "en"}'
        return _FakeHttpResponse(_ollama_payload(content))

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = OllamaChat(host="http://fake", model="m")
    result = client.chat_json(
        [{"role": "user", "content": "hi"}], _RouterOutput, fallback=_FALLBACK, max_tokens=64
    )
    assert calls["n"] == 2  # the retry really made a second HTTP call
    assert result == _RouterOutput(intent="security", language="en")


def test_ollama_chat_json_falls_back_after_invalid_json_twice(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    calls = {"n": 0}

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> _FakeHttpResponse:
        calls["n"] += 1
        return _FakeHttpResponse(_ollama_payload("still not json"))

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    caplog.set_level(logging.WARNING, logger="rag_app.llm")
    client = OllamaChat(host="http://fake", model="m")
    result = client.chat_json(
        [{"role": "user", "content": "hi"}],
        _RouterOutput,
        fallback=_FALLBACK,
        max_tokens=64,
        call_type="router",
    )
    assert calls["n"] == 2  # bounded: exactly one retry, never an unbounded loop
    assert result is _FALLBACK
    messages = [r.getMessage() for r in caplog.records if r.name == "rag_app.llm"]
    assert any("call_type=router" in m for m in messages)
    assert any("falling back" in m for m in messages)


def test_ollama_chat_json_sends_the_untightened_schema_even_with_an_optional_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``OllamaChat.chat_json`` must keep sending the plain, untightened
    ``schema.model_json_schema()`` as-is -- Ollama's ``format`` field has no
    ``strict: true`` requirement, so a field with a default correctly stays absent
    from ``required`` there."""
    captured: list[dict[str, Any]] = []

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> _FakeHttpResponse:
        captured.append(json)
        return _FakeHttpResponse(
            _ollama_payload(
                '{"name": "a", "note": null, "mood": "happy",'
                ' "nested": {"topic": "t"}, "items": []}'
            )
        )

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = OllamaChat(host="http://fake", model="m")
    fallback = _WithOptionalNestedListAndEnum(
        name="fb", mood=_Mood.SAD, nested=_Nested(topic="fb"), items=[]
    )
    client.chat_json(
        [{"role": "user", "content": "hi"}],
        _WithOptionalNestedListAndEnum,
        fallback=fallback,
        max_tokens=64,
    )
    assert len(captured) == 1
    raw_schema = _WithOptionalNestedListAndEnum.model_json_schema()
    assert captured[0]["format"] == raw_schema
    # a field with a default is correctly absent from Pydantic's own "required".
    assert "note" not in raw_schema["required"]


def test_ollama_chat_json_falls_back_on_a_schema_violation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valid JSON that does not satisfy the Pydantic schema (missing ``language``) is
    rejected exactly like invalid JSON -- never returned as-is."""
    calls = {"n": 0}

    def fake_post(_url: str, *, json: dict[str, Any], **_kw: Any) -> _FakeHttpResponse:
        calls["n"] += 1
        return _FakeHttpResponse(_ollama_payload('{"intent": "security"}'))

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = OllamaChat(host="http://fake", model="m")
    result = client.chat_json(
        [{"role": "user", "content": "hi"}], _RouterOutput, fallback=_FALLBACK, max_tokens=64
    )
    assert calls["n"] == 2
    assert result is _FALLBACK
