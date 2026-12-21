"""T17.1.3 -- the four read-only agent tools (DEC-093 corpus-agnostic names):
``search_corpus``, ``get_document_section``, ``compare_corpus_versions``,
``verify_content_against_corpus``. ``generate_document`` is T17.3b.1, a different block.

Every tool is registered once (module import time) with ``rag_app.switches.tools`` (T15.14.1
"Agent tools" switch registry) so the admin per-tool/all-tools emergency switch can target it
with no extra code -- the same "registration call, not an edit elsewhere" contract that
module already documents.

Every tool's OUTPUT is untrusted data (T17.1.3): wrapped with ``rag_app.guardrails.
wrap_untrusted`` before it can ever reach a chat message, same as every other retrieved
context in this codebase (T15.4.1).

``search_corpus`` delegates to ``rag_app.reranking.retrieve`` -- the SAME shared-reranker
path ``rag_app.agentic.answer_agentic`` already uses (T11.4.1: one process-wide instance,
never a fresh load per call). The other three query ``documents``/``chunks`` directly via
``session.execute(text(...))`` (the same convention ``rag_app.retrieval`` already uses) --
no schema change.

**Residual risk (disclosed, not hidden):** this block's tests exercise the tool CONTRACT
(registration, untrusted wrapping, refusal) with fakes, not a DB-backed integration test
against live Postgres -- nothing calls these tools from a live endpoint yet (X13 dormant;
see the ADR), so that gap is deferred to the block that wires a live caller.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sqlalchemy import text
from sqlalchemy.orm import Session

from rag_app import reranking as reranking_mod
from rag_app.guardrails import wrap_untrusted
from rag_app.switches.tools import register_switchable_tool

if TYPE_CHECKING:
    from rag_app.reranking import CrossEncoderReranker

SOURCE_NOT_AVAILABLE = "source not available"

# Per-tool "simple" flag (DEC-092 C5): the demo department only ever sees simple tools.
SEARCH_CORPUS = "search_corpus"
GET_DOCUMENT_SECTION = "get_document_section"
COMPARE_CORPUS_VERSIONS = "compare_corpus_versions"
VERIFY_CONTENT_AGAINST_CORPUS = "verify_content_against_corpus"


@dataclass(frozen=True)
class ToolSpec:
    """One registered tool (T17.1.8 single registry): ``name`` doubles as the
    switches-registry ``tool_id`` and the per-request allow-list entry."""

    name: str
    description: str
    simple: bool  # DEC-092 C5: demo department only ever gets simple=True tools.
    run: Callable[..., str]


@dataclass
class ToolContext:
    """Dependencies a tool call needs -- never user-identifying beyond the session itself,
    never logged. ``session=None`` is valid for a pure-fixture unit test that monkeypatches
    the underlying retrieval/query function."""

    session: Session | None
    reranker: CrossEncoderReranker | None = None
    top_n: int | None = None
    version: str | None = None


def _max_snippet(text_value: str, limit: int = 400) -> str:
    return text_value if len(text_value) <= limit else text_value[:limit] + "…"


def search_corpus(ctx: ToolContext, query: str) -> str:
    """DEC-093: corpus-agnostic hybrid search + rerank, the researcher step's main tool."""
    session = ctx.session
    if session is None:
        return wrap_untrusted(SEARCH_CORPUS, "")
    reranker = ctx.reranker or reranking_mod.get_shared_reranker()
    chunks = reranking_mod.retrieve(
        session, query, reranker=reranker, top_n=ctx.top_n, version=ctx.version
    )
    if not chunks:
        return wrap_untrusted(SEARCH_CORPUS, "")
    lines = [f"[{c.chunk_uid}] {c.heading}: {_max_snippet(c.text)}" for c in chunks]
    return wrap_untrusted(SEARCH_CORPUS, "\n".join(lines))


def get_document_section(ctx: ToolContext, document: str, section: str) -> str:
    """Looks up ``document`` (a ``documents.slug``) and returns the chunk(s) whose heading
    matches ``section`` (case-insensitive substring). Non-existent document and
    non-matching section both return the SAME ``SOURCE_NOT_AVAILABLE`` text (T17.3b.1's
    convention: a forbidden and a non-existent source must be indistinguishable)."""
    session = ctx.session
    if session is None:
        return wrap_untrusted(GET_DOCUMENT_SECTION, SOURCE_NOT_AVAILABLE)
    rows = (
        session.execute(
            text(
                "SELECT c.heading, c.text FROM chunks c "
                "JOIN documents d ON d.id = c.document_id "
                "WHERE d.slug = :slug AND c.heading ILIKE :section "
                "ORDER BY c.ordinal LIMIT 5"
            ),
            {"slug": document, "section": f"%{section}%"},
        )
        .mappings()
        .all()
    )
    if not rows:
        return wrap_untrusted(GET_DOCUMENT_SECTION, SOURCE_NOT_AVAILABLE)
    body = "\n\n".join(f"{row['heading']}\n{row['text']}" for row in rows)
    return wrap_untrusted(GET_DOCUMENT_SECTION, body)


def compare_corpus_versions(
    ctx: ToolContext, document_or_topic: str, from_version: str, to_version: str
) -> str:
    """A plain text diff of ``document_or_topic``'s chunks between two existing
    ``chunks.version`` tag values (domain-agnostic: whatever edition/revision labels the
    loaded corpus itself uses; no document slug or version label is hard-coded here)."""
    session = ctx.session
    if session is None:
        return wrap_untrusted(COMPARE_CORPUS_VERSIONS, SOURCE_NOT_AVAILABLE)

    def _text_for(version: str) -> str:
        rows = (
            session.execute(
                text(
                    "SELECT c.text FROM chunks c JOIN documents d ON d.id = c.document_id "
                    "WHERE d.slug = :slug AND c.version = :version ORDER BY c.ordinal"
                ),
                {"slug": document_or_topic, "version": version},
            )
            .mappings()
            .all()
        )
        return "\n".join(row["text"] for row in rows)

    old_text = _text_for(from_version)
    new_text = _text_for(to_version)
    if not old_text and not new_text:
        return wrap_untrusted(COMPARE_CORPUS_VERSIONS, SOURCE_NOT_AVAILABLE)
    diff = "\n".join(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=from_version,
            tofile=to_version,
            lineterm="",
        )
    )
    return wrap_untrusted(COMPARE_CORPUS_VERSIONS, diff or "no textual difference")


_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")
_WORD_RE = re.compile(r"[a-zA-Z0-9]+")


def _claim_supported(ctx: ToolContext, claim: str) -> tuple[bool, str | None]:
    """A deterministic, cheap support check (word-overlap against the top retrieved chunk)
    -- no extra LLM call. "contradicted" (as opposed to merely unsupported) is NOT
    distinguished here; T17.4.7 (block 17-F, a later block) adds the richer LLM-judge
    version of this same tool name for the MCP-exposed contract -- this is the in-process
    agent's own cheaper variant, same name, compatible (never a different signature), a
    deliberate simplification disclosed here rather than left silent."""
    session = ctx.session
    if session is None:
        return False, None
    reranker = ctx.reranker or reranking_mod.get_shared_reranker()
    chunks = reranking_mod.retrieve(session, claim, reranker=reranker, top_n=1)
    if not chunks:
        return False, None
    claim_words = set(_WORD_RE.findall(claim.lower()))
    chunk_words = set(_WORD_RE.findall(chunks[0].text.lower()))
    if not claim_words:
        return False, None
    overlap = len(claim_words & chunk_words) / len(claim_words)
    return overlap >= 0.5, chunks[0].chunk_uid


def verify_content_against_corpus(ctx: ToolContext, content: str, scope: str | None = None) -> str:
    """Splits ``content`` into claims (sentences) and verdicts each one supported/unsupported
    against the corpus -- short quotes only, never a whole section returned verbatim."""
    claims = [c.strip() for c in _SENTENCE_SPLIT_RE.split(content) if c.strip()]
    if not claims:
        return wrap_untrusted(VERIFY_CONTENT_AGAINST_CORPUS, "")
    lines = []
    for claim in claims:
        supported, chunk_uid = _claim_supported(ctx, claim)
        verdict = f"supported [{chunk_uid}]" if supported and chunk_uid else "unsupported"
        lines.append(f"{verdict}: {_max_snippet(claim, 160)}")
    return wrap_untrusted(VERIFY_CONTENT_AGAINST_CORPUS, "\n".join(lines))


TOOL_SPECS: dict[str, ToolSpec] = {
    SEARCH_CORPUS: ToolSpec(
        SEARCH_CORPUS,
        "Hybrid search + rerank over the active corpus.",
        simple=True,
        run=search_corpus,
    ),
    GET_DOCUMENT_SECTION: ToolSpec(
        GET_DOCUMENT_SECTION,
        "Fetch one section of a known document by slug + heading.",
        simple=True,
        run=get_document_section,
    ),
    COMPARE_CORPUS_VERSIONS: ToolSpec(
        COMPARE_CORPUS_VERSIONS,
        "Diff a document/topic between two corpus editions.",
        simple=False,
        run=compare_corpus_versions,
    ),
    VERIFY_CONTENT_AGAINST_CORPUS: ToolSpec(
        VERIFY_CONTENT_AGAINST_CORPUS,
        "Verdict each claim in a text as supported/unsupported by the corpus.",
        simple=False,
        run=verify_content_against_corpus,
    ),
}

for _spec in TOOL_SPECS.values():
    register_switchable_tool(_spec.name, _spec.description)
