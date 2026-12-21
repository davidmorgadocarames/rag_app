"""Unit tests for ``rag_app.agents.tools`` (T17.1.3 read-only tools).

No live LLM, no database: the two tools that hit `rag_app.reranking.retrieve` monkeypatch
it (same seam `test_agentic.py` already uses); the three SQL-based tools get a tiny fake
``Session`` whose ``execute(...)`` returns a canned ``.mappings().all()`` row set.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from rag_app import reranking as reranking_mod
from rag_app.agents import tools as agent_tools
from rag_app.agents.tools import ToolContext
from rag_app.retrieval import RetrievedChunk
from rag_app.switches.tools import known_tool_ids


def _chunk(chunk_uid: str, heading: str, text_value: str, score: float = 0.9) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=chunk_uid,
        heading=heading,
        text=text_value,
        version="2021",
        effective_date=None,
        score=score,
    )


class _FakeResult:
    def __init__(self, rows: list[dict[str, object]]) -> None:
        self._rows = rows

    def mappings(self) -> _FakeResult:
        return self

    def all(self) -> list[dict[str, object]]:
        return self._rows


class _FakeSession:
    """Mimics only ``Session.execute(stmt, params).mappings().all()``."""

    def __init__(self, rows_fn: Callable[[dict[str, object]], list[dict[str, object]]]) -> None:
        self._rows_fn = rows_fn

    def execute(self, _stmt: object, params: dict[str, object] | None = None) -> _FakeResult:
        return _FakeResult(self._rows_fn(params or {}))


# --- registration (T15.14.1 extensibility) --------------------------------------------------


def test_all_four_tools_are_registered_with_the_switches_registry() -> None:
    ids = known_tool_ids()
    for name in agent_tools.TOOL_SPECS:
        assert name in ids


# --- search_corpus ----------------------------------------------------------------------------


def test_search_corpus_wraps_the_result_as_untrusted_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reranking_mod, "_shared_reranker", None)
    shared = reranking_mod.get_shared_reranker()

    def fake_retrieve(
        _session: object,
        _query: str,
        *,
        reranker: object,
        top_n: object = None,
        version: object = None,
    ) -> list[RetrievedChunk]:
        assert reranker is shared
        return [_chunk("doc::0", "Injection", "Use prepared statements.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.search_corpus(ctx, "How do I prevent SQL injection?")
    assert result.startswith(f"<<<{agent_tools.SEARCH_CORPUS}>>>")
    assert "doc::0" in result
    assert "Use prepared statements." in result


def test_search_corpus_with_no_session_returns_an_empty_wrapped_block() -> None:
    ctx = ToolContext(session=None)
    result = agent_tools.search_corpus(ctx, "anything")
    assert result == f"<<<{agent_tools.SEARCH_CORPUS}>>>\n\n<<<END {agent_tools.SEARCH_CORPUS}>>>"


# --- get_document_section ----------------------------------------------------------------------


def test_get_document_section_returns_the_matching_chunk() -> None:
    row = {"heading": "Injection", "text": "Use prepared statements."}
    session = _FakeSession(lambda _params: [row])
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    result = agent_tools.get_document_section(ctx, "owasp-top10-2021", "injection")
    assert "Use prepared statements." in result


def test_get_document_section_missing_section_says_source_not_available() -> None:
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    result = agent_tools.get_document_section(ctx, "owasp-top10-2021", "no-such-section")
    assert agent_tools.SOURCE_NOT_AVAILABLE in result


def test_get_document_section_nonexistent_document_is_the_same_as_a_missing_section() -> None:
    """A non-existent document and an existing document with no matching section must be
    indistinguishable (T17.3b.1's convention, reused here) -- both are an empty row set
    from the same JOIN query, so this is true by construction; asserted explicitly."""
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    missing_doc = agent_tools.get_document_section(ctx, "no-such-document", "injection")
    missing_section = agent_tools.get_document_section(ctx, "owasp-top10-2021", "no-such-section")
    assert missing_doc == missing_section


# --- compare_corpus_versions --------------------------------------------------------------------


def test_compare_corpus_versions_diffs_the_two_editions() -> None:
    def rows_fn(params: dict[str, object]) -> list[dict[str, object]]:
        if params.get("version") == "2021":
            return [{"text": "A03:2021 Injection"}]
        return [{"text": "A03:2025 Injection (renamed)"}]

    session = _FakeSession(rows_fn)
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "owasp-top10", "2021", "2025")
    assert "A03:2021 Injection" in result
    assert "A03:2025 Injection (renamed)" in result


def test_compare_corpus_versions_both_empty_says_source_not_available() -> None:
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "no-such-document", "2021", "2025")
    assert agent_tools.SOURCE_NOT_AVAILABLE in result


# --- verify_content_against_corpus --------------------------------------------------------------


def test_verify_content_against_corpus_marks_a_well_supported_claim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reranking_mod, "_shared_reranker", None)
    reranking_mod.get_shared_reranker()

    def fake_retrieve(
        _session: object,
        query: str,
        *,
        reranker: object,
        top_n: object = None,
        version: object = None,
    ) -> list[RetrievedChunk]:
        return [_chunk("doc::0", "Injection", "Use prepared statements to prevent SQL injection.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.verify_content_against_corpus(
        ctx, "Use prepared statements to prevent SQL injection."
    )
    assert "supported [doc::0]" in result


def test_verify_content_against_corpus_marks_an_unrelated_claim_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(reranking_mod, "_shared_reranker", None)
    reranking_mod.get_shared_reranker()

    def fake_retrieve(
        _session: object,
        query: str,
        *,
        reranker: object,
        top_n: object = None,
        version: object = None,
    ) -> list[RetrievedChunk]:
        return [_chunk("doc::0", "Injection", "Use prepared statements to prevent SQL injection.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.verify_content_against_corpus(ctx, "The sky is blue on a clear day.")
    assert "unsupported" in result
    assert "supported [" not in result


def test_verify_content_against_corpus_with_no_session_marks_every_claim_unsupported() -> None:
    ctx = ToolContext(session=None)
    result = agent_tools.verify_content_against_corpus(ctx, "Any claim at all.")
    assert "unsupported" in result
