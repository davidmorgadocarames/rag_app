"""Per-exam-item retrieval trace (DEC-206 b).

Every exam-gate run already computes, per item/turn, the retrieved chunks (with rerank
score and order), the citations the answer actually used and the judge verdict(s) -- but
only ``retrieved_docs`` (a doc-slug list, chunk-level information already discarded) and the
plain ``correct``/``abstention_no_claims`` booleans reach the per-item artefact file
(``eval/gate.py``'s ``_write_v1_artefacts``/``_write_v2_artefacts``). A failed item cannot be
explained from that alone: which chunks were retrieved, in what order, with what score,
which of them the answer actually cited (and whether it cited something NOT retrieved at
all), and whether a correctness verdict came from a real LLM judge call or was decided
without one (an abstained item never reaches ``eval.judge.judge_correctness`` at all --
``rag_app.eval.runner`` sets ``correct=False`` directly).

:func:`build_retrieval_trace` is a pure function of data the eval runner already has in
scope when it builds an ``ItemResult``/``DialogueTurnResult`` -- it never issues a new LLM
call and never reads anything beyond what the runner already computed for scoring, so
attaching a trace can never change the exam's own scores (see
``test_trace_does_not_change_scoring`` in ``backend/tests/test_eval_trace.py``).

No secret/PII risk: every input comes from the exam's own synthetic golden-set corpus
(``eval/golden_set*.jsonl`` + the indexed exam corpus), never from a real user/account. The
trace stores ids, a short (truncated) heading, scores and booleans -- never a chunk's own
body text, so the artefact stays small regardless of how long the underlying corpus text is.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from rag_app.retrieval import RetrievedChunk

# Bounds each stored heading (a document title can be long) -- the trace never stores a
# chunk's own body text at all, only its id/heading/score, so this is the only truncation
# this module needs.
_MAX_HEADING_CHARS = 200

# "llm_judge": the correctness judge (`eval.judge.judge_correctness`) was actually called.
# "deterministic_abstained": the item abstained, so `rag_app.eval.runner` set `correct=False`
#   directly -- no judge call happened at all (covers every abstention reason, including a
#   deterministic groundedness short-circuit, F73, that never reaches the LLM).
# "not_applicable": the item/turn is not answerable -- `correct` is always `None`, no judge
#   verdict exists to attribute to anything.
VerdictSource = Literal["llm_judge", "deterministic_abstained", "not_applicable"]


def _truncate(text: str, limit: int = _MAX_HEADING_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def build_retrieval_trace(
    *,
    chunks: Sequence[RetrievedChunk],
    cited_chunk_uids: Sequence[str],
    answerable: bool | None,
    abstained: bool,
    correct: bool | None,
    abstention_no_claims: bool | None,
) -> dict[str, Any]:
    """Build one item/turn's trace as a plain, JSON-serialisable ``dict`` (stored directly on
    ``ItemResult.trace``/``DialogueTurnResult.trace`` -- never a dataclass there, so the
    existing ``json.dumps(vars(result), ...)`` call sites in ``eval/gate.py`` keep working
    unchanged).

    ``chunks`` is the real, already-reranked ``list[RetrievedChunk]`` the runner retrieved
    for this item/turn (``[]`` for a zero-retrieval fast path -- chitchat/ambiguous/off_topic/
    coverage-followup turns, or a genuinely empty retrieval result): each entry's position in
    this sequence IS the post-rerank order (``reranking.order_by_scores`` already sorted it
    before returning), so ``rank`` below is simply the enumeration index, never re-derived.

    ``cited_chunk_uids`` are the chunk ids the answer's own ``Citation`` list names. Any id
    in there that is not also in ``chunks`` is a genuine mismatch (a known historical failure
    class, ``generation.py``'s own comment on citing outside the retrieved range) and is
    surfaced explicitly as ``cited_not_retrieved`` rather than silently dropped.
    """
    retrieved = [
        {
            "chunk_uid": chunk.chunk_uid,
            "heading": _truncate(chunk.heading),
            "score": chunk.score,
            "rank": rank,
        }
        for rank, chunk in enumerate(chunks)
    ]
    retrieved_uids = {chunk.chunk_uid for chunk in chunks}
    cited = list(cited_chunk_uids)
    cited_not_retrieved = [uid for uid in cited if uid not in retrieved_uids]

    verdict_source: VerdictSource
    if not answerable:
        verdict_source = "not_applicable"
    elif abstained:
        verdict_source = "deterministic_abstained"
    else:
        verdict_source = "llm_judge"

    return {
        "retrieved": retrieved,
        "cited_chunk_uids": cited,
        "cited_not_retrieved": cited_not_retrieved,
        "correct": correct,
        "abstention_no_claims": abstention_no_claims,
        "verdict_source": verdict_source,
    }
