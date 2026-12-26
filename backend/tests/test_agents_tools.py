"""Unit tests for ``rag_app.agents.tools`` (T17.1.3 read-only tools).

No live LLM, no database: the two tools that hit `rag_app.reranking.retrieve` monkeypatch
it (same seam `test_agentic.py` already uses); the three SQL-based tools get a tiny fake
``Session`` whose ``execute(...)`` returns a canned ``.mappings().all()`` row set.

Fixture content is deliberately domain-agnostic (no OWASP/security-specific wording, no
hard-coded real document slug) -- orchestrator note 2026-12-21: the corpus this registry
serves is not fixed to one domain, so neither the registry nor its tests should assume one.
"""

from __future__ import annotations

import ast
import inspect
from collections.abc import Callable

import pytest

from rag_app import reranking as reranking_mod
from rag_app.agents import tools as agent_tools
from rag_app.agents.tools import ToolContext, ToolScope
from rag_app.retrieval import RetrievedChunk
from rag_app.switches.tools import known_tool_ids

_SCOPE = ToolScope(department=None)


def _chunk(chunk_uid: str, heading: str, text_value: str, score: float = 0.9) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=chunk_uid,
        heading=heading,
        text=text_value,
        version="v1",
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


class _FakeScalars:
    def __init__(self, values: list[int]) -> None:
        self._values = values

    def all(self) -> list[int]:
        return self._values


class _FakeSession:
    """Mimics only ``Session.execute(stmt, params).mappings().all()`` and the seam's
    ``Session.scalars(...).all()`` read of the registered corpus versions."""

    def __init__(
        self,
        rows_fn: Callable[[dict[str, object]], list[dict[str, object]]],
        corpus_versions: tuple[int, ...] = (1, 2),
    ) -> None:
        self._rows_fn = rows_fn
        self._corpus_versions = list(corpus_versions)

    def execute(self, _stmt: object, params: dict[str, object] | None = None) -> _FakeResult:
        return _FakeResult(self._rows_fn(params or {}))

    def scalars(self, _stmt: object) -> _FakeScalars:
        return _FakeScalars(self._corpus_versions)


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
        return [_chunk("doc::0", "Overview", "Water the plants every morning.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.search_corpus(ctx, "When should the plants be watered?")
    assert result.startswith(f"<<<{agent_tools.SEARCH_CORPUS}>>>")
    assert "doc::0" in result
    assert "Water the plants every morning." in result


def test_search_corpus_with_no_session_returns_an_empty_wrapped_block() -> None:
    ctx = ToolContext(session=None)
    result = agent_tools.search_corpus(ctx, "anything")
    assert result == f"<<<{agent_tools.SEARCH_CORPUS}>>>\n\n<<<END {agent_tools.SEARCH_CORPUS}>>>"


# --- get_document_section ----------------------------------------------------------------------


def test_get_document_section_returns_the_matching_chunk() -> None:
    row = {"heading": "Overview", "text": "Water the plants every morning."}
    session = _FakeSession(lambda _params: [row])
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.get_document_section(ctx, "handbook", "overview")
    assert "Water the plants every morning." in result


def test_get_document_section_missing_section_says_source_not_available() -> None:
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.get_document_section(ctx, "handbook", "no-such-section")
    assert agent_tools.SOURCE_NOT_AVAILABLE in result


def test_get_document_section_nonexistent_document_is_the_same_as_a_missing_section() -> None:
    """A non-existent document and an existing document with no matching section must be
    indistinguishable (T17.3b.1's convention, reused here) -- both are an empty row set
    from the same JOIN query, so this is true by construction; asserted explicitly."""
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    missing_doc = agent_tools.get_document_section(ctx, "no-such-document", "overview")
    missing_section = agent_tools.get_document_section(ctx, "handbook", "no-such-section")
    assert missing_doc == missing_section


# --- compare_corpus_versions --------------------------------------------------------------------


def test_compare_corpus_versions_diffs_one_slug_across_two_corpus_versions() -> None:
    """DA-17-C1-3: the same slug loaded under corpus versions 1 and 2 gives a real diff --
    each side is read with its own explicit corpus version (not the active one)."""
    texts = {1: "Water the plants weekly.", 2: "Water the plants daily (revised)."}
    seen: list[object] = []

    def rows_fn(params: dict[str, object]) -> list[dict[str, object]]:
        assert params["slug"] == "handbook"
        seen.append(params["corpus_version"])
        return [{"text": texts[params["corpus_version"]]}]  # type: ignore[index]

    session = _FakeSession(rows_fn, corpus_versions=(1, 2))
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "handbook", 1, 2)
    assert seen == [1, 2]
    assert "-Water the plants weekly." in result
    assert "+Water the plants daily (revised)." in result
    assert "no textual difference" not in result


@pytest.mark.parametrize(
    ("from_version", "to_version"),
    [(1, 3), (3, 2), ("1", 2), (True, 2)],
    ids=["unknown-to", "unknown-from", "string", "bool"],
)
def test_compare_corpus_versions_refuses_an_unregistered_version_without_reading_chunks(
    from_version: object, to_version: object
) -> None:
    session = _RecordingSession(corpus_versions=(1, 2))
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "handbook", from_version, to_version)  # type: ignore[arg-type]
    assert agent_tools.SOURCE_NOT_AVAILABLE in result
    # Refused by code before any chunk read (an unknown `from` reads nothing at all).
    if from_version != 1:
        assert session.calls == []


def test_the_seam_raises_on_an_unregistered_corpus_version() -> None:
    session = _RecordingSession(corpus_versions=(1, 2))
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    with pytest.raises(agent_tools.UnknownCorpusVersionError):
        agent_tools._scoped_chunk_rows(ctx, "c.text", "TRUE", {}, corpus_version=9)
    assert session.calls == []


def test_compare_corpus_versions_both_empty_says_source_not_available() -> None:
    session = _FakeSession(lambda _params: [])
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "no-such-document", 1, 2)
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
        return [_chunk("doc::0", "Overview", "Water the plants every morning before 9am.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.verify_content_against_corpus(
        ctx, "Water the plants every morning before 9am."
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
        return [_chunk("doc::0", "Overview", "Water the plants every morning before 9am.")]

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    result = agent_tools.verify_content_against_corpus(ctx, "The sky is blue on a clear day.")
    assert "unsupported" in result
    assert "supported [" not in result


def test_verify_content_against_corpus_with_no_session_marks_every_claim_unsupported() -> None:
    ctx = ToolContext(session=None)
    result = agent_tools.verify_content_against_corpus(ctx, "Any claim at all.")
    assert "unsupported" in result


# --- DEC-153 H3: the single scope/filter seam for tool SQL ----------------------------------


class _RecordingSession:
    """Records every chunk read (``execute``); ``scalars`` answers the seam's lookup of the
    registered corpus versions."""

    def __init__(self, corpus_versions: tuple[int, ...] = (1, 2, 7)) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []
        self._corpus_versions = list(corpus_versions)

    def execute(self, stmt: object, params: dict[str, object] | None = None) -> _FakeResult:
        self.calls.append((str(stmt), dict(params or {})))
        return _FakeResult([])

    def scalars(self, _stmt: object) -> _FakeScalars:
        return _FakeScalars(self._corpus_versions)


_SQL_TOOL_CALLS = [
    pytest.param(
        lambda ctx: agent_tools.get_document_section(ctx, "handbook", "overview"),
        id="get_document_section",
    ),
    pytest.param(
        lambda ctx: agent_tools.compare_corpus_versions(ctx, "handbook", 1, 2),
        id="compare_corpus_versions",
    ),
]


@pytest.mark.parametrize("call", _SQL_TOOL_CALLS)
def test_sql_tools_without_a_scope_fail_closed_and_never_query(
    call: Callable[[ToolContext], str],
) -> None:
    session = _RecordingSession()
    ctx = ToolContext(session=session)  # type: ignore[arg-type]
    with pytest.raises(agent_tools.ToolScopeMissingError):
        call(ctx)
    assert session.calls == []


def test_get_document_section_reads_only_the_scoped_corpus_version() -> None:
    """The seam adds the active-corpus filter the retrieval path already applies (before
    DEC-153 the SQL tools read every loaded corpus version) and binds the scope's version."""
    session = _RecordingSession()
    scope = ToolScope(department=None, corpus_version=7)
    ctx = ToolContext(session=session, scope=scope)  # type: ignore[arg-type]
    agent_tools.get_document_section(ctx, "handbook", "overview")
    assert session.calls
    for sql, params in session.calls:
        assert "c.corpus_version = COALESCE(:corpus_version" in sql
        assert params["corpus_version"] == 7


def test_compare_corpus_versions_binds_each_explicit_version_not_the_scope() -> None:
    session = _RecordingSession()
    scope = ToolScope(department=None, corpus_version=7)
    ctx = ToolContext(session=session, scope=scope)  # type: ignore[arg-type]
    agent_tools.compare_corpus_versions(ctx, "handbook", 1, 2)
    assert [params["corpus_version"] for _sql, params in session.calls] == [1, 2]
    for sql, _params in session.calls:
        assert "c.corpus_version = COALESCE(:corpus_version" in sql


@pytest.mark.parametrize("clashing_key", ["slug", "section", "corpus_version"])
def test_a_department_param_clashing_with_a_tool_param_raises(
    monkeypatch: pytest.MonkeyPatch, clashing_key: str
) -> None:
    """DA-17-C1-4: no silent overwrite either way between the hook's and the tool's params."""

    def clashing_clause(_scope: ToolScope) -> tuple[str, dict[str, object]]:
        return f" AND d.department = :{clashing_key}", {clashing_key: "team-a"}

    monkeypatch.setattr(agent_tools, "_department_clause", clashing_clause)
    session = _RecordingSession()
    ctx = ToolContext(session=session, scope=ToolScope(department="team-a"))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="conflicting bound parameter"):
        agent_tools.get_document_section(ctx, "handbook", "overview")
    assert session.calls == []


def test_a_tool_param_named_like_the_seam_binding_raises() -> None:
    session = _RecordingSession()
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="conflicting bound parameter"):
        agent_tools._scoped_chunk_rows(ctx, "c.text", "TRUE", {"corpus_version": 1})
    assert session.calls == []


def test_the_department_hook_reaches_every_sql_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    """21-B/21-C plug the department filter into ONE function; both SQL tools pick it up."""
    seen: list[str | None] = []

    def fake_clause(scope: ToolScope) -> tuple[str, dict[str, object]]:
        seen.append(scope.department)
        return " AND d.department = :department", {"department": scope.department}

    monkeypatch.setattr(agent_tools, "_department_clause", fake_clause)
    session = _RecordingSession()
    ctx = ToolContext(session=session, scope=ToolScope(department="team-a"))  # type: ignore[arg-type]
    agent_tools.get_document_section(ctx, "handbook", "overview")
    agent_tools.compare_corpus_versions(ctx, "handbook", 1, 2)
    assert len(session.calls) == 3  # one section read + two version reads
    for sql, params in session.calls:
        assert "AND d.department = :department" in sql
        assert params["department"] == "team-a"
    assert seen == ["team-a"] * 3


_SESSION_READ_METHODS = {"execute", "scalars", "scalar", "stream", "exec_driver_sql"}


def test_every_sql_read_in_the_tools_module_is_inside_the_seam() -> None:
    """Static guard (DA-17-C1-6): a new tool cannot bypass the scope seam with its own
    session.execute/scalars/scalar/stream/exec_driver_sql call anywhere in the module
    (module level included)."""
    tree = ast.parse(inspect.getsource(agent_tools))
    owners: set[str] = set()

    def visit(node: ast.AST, owner: str) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and owner == "<module>":
            owner = node.name  # outermost function owns its nested helpers' calls too
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _SESSION_READ_METHODS
        ):
            owners.add(owner)
        for child in ast.iter_child_nodes(node):
            visit(child, owner)

    visit(tree, "<module>")
    assert owners == {"_scoped_chunk_rows"}


# --- DEC-153 H2: exposure flag ---------------------------------------------------------------


def test_exposure_defaults_to_internal() -> None:
    spec = agent_tools.ToolSpec("new_tool", "d", simple=True, run=lambda _ctx: "")
    assert spec.exposure == "internal"


def test_an_unknown_exposure_value_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown exposure"):
        agent_tools.ToolSpec(
            "new_tool",
            "d",
            simple=True,
            run=lambda _ctx: "",
            exposure="public",  # type: ignore[arg-type]
        )


def test_every_registered_tool_has_a_valid_exposure() -> None:
    for spec in agent_tools.TOOL_SPECS.values():
        assert spec.exposure in agent_tools.EXPOSURES


# --- M4: argument schemas (size/type bounds) ------------------------------------------------


def test_every_registered_tool_has_an_argument_schema() -> None:
    """M4 Done-when: every SHIPPED tool is validated before it runs -- fails on old code
    (``args_model`` did not exist at all)."""
    for name, spec in agent_tools.TOOL_SPECS.items():
        assert spec.args_model is not None, f"{name} has no args_model"


def test_search_corpus_args_rejects_an_oversized_query() -> None:
    with pytest.raises(Exception, match="query"):
        agent_tools.SearchCorpusArgs(query="x" * 2001)


def test_search_corpus_args_rejects_an_unexpected_extra_field() -> None:
    with pytest.raises(Exception, match="extra"):
        agent_tools.SearchCorpusArgs(query="ok", not_a_real_field="x")  # type: ignore[call-arg]


def test_compare_corpus_versions_args_rejects_a_string_or_bool_version() -> None:
    """DA-17-C1-3/M4: a model-supplied version must be a real int -- not a numeric string,
    not a bool (``True``/``False`` are ``int`` subclasses in Python)."""
    with pytest.raises(Exception, match="from_version"):
        agent_tools.CompareCorpusVersionsArgs(document="h", from_version="1", to_version=2)  # type: ignore[arg-type]
    with pytest.raises(Exception, match="from_version"):
        agent_tools.CompareCorpusVersionsArgs(document="h", from_version=True, to_version=2)


# --- M4: verify_content_against_corpus caps the number of sentence-level reranks -----------


def test_verify_content_against_corpus_caps_the_number_of_claims_reranked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """M4: each claim costs one hybrid search + cross-encoder rerank on the shared,
    concurrency-capped reranker -- fails on old code (``calls["n"]`` would equal the full
    sentence count, not :data:`agent_tools.MAX_VERIFY_CLAIMS`)."""
    monkeypatch.setattr(reranking_mod, "_shared_reranker", None)
    reranking_mod.get_shared_reranker()
    calls = {"n": 0}

    def fake_retrieve(
        _session: object,
        _query: str,
        *,
        reranker: object,
        top_n: object = None,
        version: object = None,
    ) -> list[RetrievedChunk]:
        calls["n"] += 1
        return []

    monkeypatch.setattr(reranking_mod, "retrieve", fake_retrieve)
    ctx = ToolContext(session=object())  # type: ignore[arg-type]
    content = " ".join(f"Sentence number {i}." for i in range(agent_tools.MAX_VERIFY_CLAIMS + 5))
    result = agent_tools.verify_content_against_corpus(ctx, content)
    assert calls["n"] == agent_tools.MAX_VERIFY_CLAIMS
    assert "truncated" in result.lower()


# --- M4: `section` is escaped before it reaches ILIKE ----------------------------------------


def test_get_document_section_escapes_ilike_wildcards_in_section() -> None:
    """M4: fails on old code -- the bound ``:section`` there is ``f"%{section}%"`` with no
    escaping, so a model-supplied ``%``/``_`` reaches the database as a wildcard rather
    than a literal character."""
    session = _RecordingSession()
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    agent_tools.get_document_section(ctx, "handbook", "a%b_c")
    assert session.calls
    _sql, params = session.calls[0]
    assert params["section"] == "%a\\%b\\_c%"


# --- L7: compare_corpus_versions only reads active/previously-active versions ---------------


class _RecordingVersionsSession:
    """Like ``_RecordingSession`` but also records the SQL text of the registered-versions
    lookup (``scalars``) -- L7 needs that lookup itself to carry the active-or-retired
    filter, not just return the right answer for this fixture's canned values."""

    def __init__(self, allowed_versions: tuple[int, ...] = (1,)) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []
        self.scalars_sql: list[str] = []
        self._allowed_versions = list(allowed_versions)

    def execute(self, stmt: object, params: dict[str, object] | None = None) -> _FakeResult:
        self.calls.append((str(stmt), dict(params or {})))
        return _FakeResult([])

    def scalars(self, stmt: object) -> _FakeScalars:
        self.scalars_sql.append(str(stmt))
        return _FakeScalars(self._allowed_versions)


def test_compare_corpus_versions_registered_check_filters_to_active_or_retired() -> None:
    """L7: fails on old code -- the old SQL is ``SELECT version FROM corpus_versions`` with
    no WHERE at all, so it never excludes a never-promoted (shadow-exam) candidate."""
    session = _RecordingVersionsSession(allowed_versions=(1,))
    ctx = ToolContext(session=session, scope=_SCOPE)  # type: ignore[arg-type]
    result = agent_tools.compare_corpus_versions(ctx, "handbook", 1, 2)
    assert agent_tools.SOURCE_NOT_AVAILABLE in result  # 2 is not "promoted" per this fixture
    assert session.scalars_sql
    for sql in session.scalars_sql:
        assert "active OR retired_at IS NOT NULL" in sql
