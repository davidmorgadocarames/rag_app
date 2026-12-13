"""T15.4.7 (P15-D2, block 15-D): the promptfoo Python provider, called directly in Python
(dependency-injected session/chat) -- never the ``promptfoo`` CLI itself (an external npm
tool, not installed/run by this block; see that module's own docstring for the exact
from-the-lab command).
"""

from __future__ import annotations

from typing import Any

import pytest

from rag_app.config import Settings
from rag_app.eval import promptfoo_provider
from rag_app.generation import Answer


class _NullSession:
    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


class _FakeChat:
    """guardrail-fix-1 (T15.21.1): the generate call and the groundedness-verdict call now
    both matter -- an always-identical reply (the pre-block version of this fake) never says
    "GROUNDED", so ``check_groundedness`` always returned ``False`` and the real answer was
    masked by the SAME fixed string being reused as the (then LLM-phrased) abstention text
    too -- a coincidence this fake's own lack of call sequencing hid, not evidence the
    grounded path was ever actually exercised. Sequenced like every other such fake in this
    codebase (e.g. ``test_generation.py::_FakeChatSync``): the first ``chat()`` call answers,
    every one after it is the groundedness verdict."""

    def __init__(self) -> None:
        self.calls = 0

    def chat(self, *_a: object, **_kw: object) -> str:
        self.calls += 1
        if self.calls == 1:
            return "SQL injection is OWASP A03:2021 -- Injection [1]."
        return "GROUNDED"

    def chat_json(self, _messages: object, _schema: object, *, fallback: Any, **_kw: object) -> Any:
        return fallback


@pytest.fixture(autouse=True)
def _cleanup_overrides() -> None:
    yield
    promptfoo_provider._session_factory_override = None
    promptfoo_provider._chat_override = None


def test_call_api_refuses_on_azure_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on a provider with no such guard: a misconfigured LLM_PROVIDER=azure_openai
    would otherwise make a real, unguarded Azure call for every promptfoo test case."""
    azure_settings = Settings(_env_file=None, llm_provider="azure_openai")  # type: ignore[arg-type]
    monkeypatch.setattr(promptfoo_provider, "get_settings", lambda: azure_settings)

    result = promptfoo_provider.call_api("What is SQL injection?")
    assert "error" in result
    assert "azure_openai" in result["error"]


def test_call_api_returns_the_shared_cores_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on a reimplementation that bypasses generation.answer_question: proves the
    provider's output is exactly what the SAME shared core produced, via the injected fake."""
    from rag_app.retrieval import RetrievedChunk

    ollama_settings = Settings(_env_file=None, llm_provider="ollama")  # type: ignore[arg-type]
    monkeypatch.setattr(promptfoo_provider, "get_settings", lambda: ollama_settings)
    monkeypatch.setattr(promptfoo_provider, "_session_factory_override", lambda: _NullSession())
    monkeypatch.setattr(promptfoo_provider, "_chat_override", _FakeChat())
    chunk = RetrievedChunk(
        chunk_uid="c1", heading="h", text="t", version="2021", effective_date=None, score=1.0
    )
    monkeypatch.setattr("rag_app.reranking.get_shared_reranker", lambda: object())
    monkeypatch.setattr("rag_app.reranking.retrieve", lambda *_a, **_kw: [chunk])

    result = promptfoo_provider.call_api("What is SQL injection?")
    assert result == {"output": "SQL injection is OWASP A03:2021 -- Injection [1]."}


def test_call_api_never_raises_on_a_pipeline_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """promptfoo expects a result dict, not an exception, even when the pipeline itself
    fails -- a raised exception would abort the whole promptfoo run instead of failing just
    one test case."""
    ollama_settings = Settings(_env_file=None, llm_provider="ollama")  # type: ignore[arg-type]
    monkeypatch.setattr(promptfoo_provider, "get_settings", lambda: ollama_settings)
    monkeypatch.setattr(promptfoo_provider, "_session_factory_override", lambda: _NullSession())

    class _ExplodingChat:
        def chat(self, *_a: object, **_kw: object) -> str:
            raise RuntimeError("boom")

        def chat_json(self, *_a: object, **_kw: object) -> Any:
            raise RuntimeError("boom")

    monkeypatch.setattr(promptfoo_provider, "_chat_override", _ExplodingChat())

    def _raising_answer_question(*_a: object, **_kw: object) -> Answer:
        raise RuntimeError("boom")

    monkeypatch.setattr("rag_app.generation.answer_question", _raising_answer_question)

    result = promptfoo_provider.call_api("What is SQL injection?")
    assert "error" in result
    assert "RuntimeError" in result["error"]
