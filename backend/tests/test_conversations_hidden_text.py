"""``_citation_dicts`` carries the hidden-text flag into the persisted/API payload, and
``_record_hidden_text_citations`` writes exactly one audit event per flagged citation -- the
admin-queryable incident. No database required: ``audit.record_event`` only ever reads the
chain tip (mocked to "no previous row") and calls ``session.add``, proven here with a plain
mock session (same style as ``tests/test_indexing.py``'s ``_ExplodingSession``). Fails on the
old code: ``_citation_dicts`` had no hidden-text keys at all, and
``_record_hidden_text_citations`` did not exist.
"""

from __future__ import annotations

import uuid
from unittest.mock import MagicMock

from rag_app import audit
from rag_app.api.conversations import _citation_dicts, _record_hidden_text_citations
from rag_app.db.models import AuditEvent
from rag_app.generation import Answer, Citation


def _citation(marker: int, *, hidden_text: bool = False, reasons: tuple[str, ...] = ()) -> Citation:
    return Citation(
        marker=marker,
        chunk_uid=f"doc::{marker}",
        heading="Vendor Access Policy",
        version="2026",
        effective_date=None,
        hidden_text=hidden_text,
        hidden_text_reasons=reasons,
    )


def test_citation_dicts_carries_the_hidden_text_flag() -> None:
    answer = Answer(
        text="See [1].",
        citations=[_citation(1, hidden_text=True, reasons=("low_contrast_span",))],
    )
    dicts = _citation_dicts(answer)
    assert dicts == [
        {
            "marker": 1,
            "chunk_uid": "doc::1",
            "heading": "Vendor Access Policy",
            "version": "2026",
            "effective_date": None,
            "hidden_text": True,
            "hidden_text_reasons": ["low_contrast_span"],
        }
    ]


def test_citation_dicts_defaults_to_not_flagged() -> None:
    answer = Answer(text="See [1].", citations=[_citation(1)])
    dicts = _citation_dicts(answer)
    assert dicts[0]["hidden_text"] is False
    assert dicts[0]["hidden_text_reasons"] == []


def test_record_hidden_text_citations_writes_one_event_per_flagged_citation() -> None:
    session = MagicMock()
    # The chain-tip lookup (`audit.record_event`'s own `session.execute(...).scalar()`) must
    # see "no previous row" (`None`), not an auto-mocked, non-`str` truthy value that would
    # break the hash computation -- every other attribute stays a plain auto-mock.
    session.execute.return_value.scalar.return_value = None
    user_id = uuid.uuid4()
    answer = Answer(
        text="See [1] and [2].",
        citations=[
            _citation(1, hidden_text=True, reasons=("low_contrast_span", "tiny_font")),
            _citation(2),  # clean -- must NOT produce an event
        ],
    )

    _record_hidden_text_citations(session, user_id, answer)

    assert session.add.call_count == 1
    (added,) = session.add.call_args[0]
    assert isinstance(added, AuditEvent)
    assert added.event_type == audit.EVENT_HIDDEN_TEXT_DETECTED
    assert added.user_id == user_id
    assert added.target == "doc::1"  # the chunk_uid, never the chunk text
    assert added.result == "low_contrast_span,tiny_font"


def test_record_hidden_text_citations_is_a_no_op_when_nothing_is_flagged() -> None:
    session = MagicMock()
    answer = Answer(text="See [1].", citations=[_citation(1)])

    _record_hidden_text_citations(session, uuid.uuid4(), answer)

    session.add.assert_not_called()
