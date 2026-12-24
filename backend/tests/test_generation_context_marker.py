"""T21.4.6 (DEC-212 P39, fact 6): a chunk the hidden-text detector flagged carries an
additive warning line inside its OWN wrapped-untrusted block in ``build_context``, and the
flag survives into ``Citation`` via ``parse_answer`` -- the chat citation mark + the admin
audit log both read it from there. Fails on the old code: neither ``RetrievedChunk`` nor
``Citation`` had a ``hidden_text`` field, and ``build_context`` never added a warning line.
"""

from __future__ import annotations

from rag_app.generation import build_context, parse_answer
from rag_app.retrieval import RetrievedChunk


def _chunk(uid: str, *, hidden_text: bool = False, reasons: tuple[str, ...] = ()) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid=uid,
        heading="Vendor Access Policy",
        text="Every contractor must sign in at reception.",
        version="2026",
        effective_date=None,
        score=1.0,
        hidden_text=hidden_text,
        hidden_text_reasons=reasons,
    )


def test_build_context_adds_warning_line_for_a_flagged_chunk() -> None:
    context = build_context([_chunk("c1", hidden_text=True, reasons=("low_contrast_span",))])
    assert "hidden text detected" in context


def test_build_context_adds_no_warning_line_for_a_clean_chunk() -> None:
    context = build_context([_chunk("c1")])
    assert "hidden text detected" not in context


def test_build_context_only_flags_the_actual_flagged_chunk() -> None:
    context = build_context([_chunk("c1"), _chunk("c2", hidden_text=True)])
    # the warning line appears exactly once (only inside CONTEXT_2's own block).
    assert context.count("hidden text detected") == 1
    idx_context_2 = context.index("CONTEXT_2")
    idx_warning = context.index("hidden text detected")
    assert idx_context_2 < idx_warning


def test_parse_answer_citation_carries_the_hidden_text_flag() -> None:
    chunks = [_chunk("c1", hidden_text=True, reasons=("low_contrast_span", "tiny_font"))]
    answer = parse_answer("The policy requires sign-in. [1]", chunks)
    assert len(answer.citations) == 1
    citation = answer.citations[0]
    assert citation.hidden_text is True
    assert citation.hidden_text_reasons == ("low_contrast_span", "tiny_font")


def test_parse_answer_citation_defaults_to_not_flagged() -> None:
    answer = parse_answer("The policy requires sign-in. [1]", [_chunk("c1")])
    citation = answer.citations[0]
    assert citation.hidden_text is False
    assert citation.hidden_text_reasons == ()
