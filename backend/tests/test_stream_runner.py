"""``rag_app.streaming.runner.run_stream_chat_task`` against a FAKE, in-memory
:class:`EventStore` (no database needed -- the Postgres implementation is proven separately,
against the real contract, in ``test_stream_events.py``). This file only proves the runner's
OWN logic: batching, the cancel check, TTFT, and the terminal event/status it writes.

Block asvs-crypto: every event the runner writes is now encrypted (``_FakeEventStore.events``
stores the RAW ``{"ciphertext": ...}`` shape ``append_event`` actually received) -- every
assertion below goes through ``_decrypted`` first, the SAME ``rag_app.crypto.decrypt`` +
``json.loads`` round trip ``api.features.stream_v2``'s own read side uses."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest
from cryptography.fernet import Fernet

from rag_app import generation
from rag_app.crypto import decrypt
from rag_app.llm import Usage
from rag_app.streaming import runner
from rag_app.streaming.events import EventEnvelope, StreamTaskRecord
from rag_app.streaming.runner import STOPPED_TEXT, run_stream_chat_task

_USER_KEY = Fernet.generate_key()


def _decrypted(data: dict[str, object]) -> dict[str, Any]:
    ciphertext = data["ciphertext"]
    assert isinstance(ciphertext, str)
    decoded = json.loads(decrypt(_USER_KEY, ciphertext.encode()))
    assert isinstance(decoded, dict)
    return decoded


@dataclass
class _FakeEventStore:
    """A minimal, single-task fake -- just enough of the EventStore contract for the runner
    to drive. ``cancel_after`` lets a test flip ``cancel_requested`` mid-run, simulating the
    Stop endpoint's own ``request_cancel`` racing the worker."""

    task_id: uuid.UUID
    cancel_after: int | None = None
    events: list[EventEnvelope] = field(default_factory=list)
    status: str = "running"
    _seq: int = 0
    _get_task_calls: int = 0

    def get_task(self, task_id: uuid.UUID) -> StreamTaskRecord | None:
        assert task_id == self.task_id
        self._get_task_calls += 1
        cancel = self.cancel_after is not None and self._get_task_calls > self.cancel_after
        return StreamTaskRecord(
            id=self.task_id,
            conversation_id=uuid.uuid4(),
            kind="chat",
            status=self.status,
            cancel_requested=cancel,
            lease_owner=None,
            lease_expires_at=None,
            v=1,
            created_at=None,  # type: ignore[arg-type]
            updated_at=None,  # type: ignore[arg-type]
        )

    def append_event(
        self, task_id: uuid.UUID, event_type: str, data: dict[str, object]
    ) -> EventEnvelope:
        self._seq += 1
        env = EventEnvelope(
            id=str(self._seq),
            task_id=task_id,
            seq=self._seq,
            v=1,
            type=event_type,
            data=data,
            created_at=None,  # type: ignore[arg-type]
        )
        self.events.append(env)
        return env

    def set_status(self, task_id: uuid.UUID, status: str) -> None:
        self.status = status


class _FakeChat:
    def __init__(self, deltas: list[str]) -> None:
        self._deltas = deltas

    def chat_stream(
        self, *_a: object, usage: Usage | None = None, call_type: str | None = None, **_kw: object
    ) -> Iterator[str]:
        # The SAME chat_stream call also drives the groundedness-judge call
        # (`call_type="groundedness"`): answer "GROUNDED" there so the fixture's own answer
        # text (never itself containing that word) is not mistaken for ungrounded -- keeps
        # this fixture's turn genuinely non-abstained, matching what it has always been used
        # to mean in the two other tests below.
        if usage is not None:
            usage.add(Usage(prompt_tokens=10, completion_tokens=len(self._deltas)))
        if call_type == "groundedness":
            yield "GROUNDED"
            return
        yield from self._deltas

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        return fallback


def _patch_pipeline(monkeypatch: pytest.MonkeyPatch, chat: object) -> None:
    monkeypatch.setattr(
        generation,
        "hybrid_search",
        lambda *_a, **_k: [
            generation.RetrievedChunk(
                chunk_uid="c1",
                heading="h",
                text="t",
                version="2021",
                effective_date=None,
                score=1.0,
            )
        ],
    )
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    monkeypatch.setattr(generation, "make_chat_client", lambda: chat, raising=False)


def test_run_stream_chat_task_emits_batched_tokens_then_done(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    chat = _FakeChat(["Use ", "parameterized ", "queries ", "[1]"])
    _patch_pipeline(monkeypatch, chat)
    store = _FakeEventStore(task_id=uuid.uuid4())

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    types = [e.type for e in store.events]
    assert "token" in types
    assert types[-1] == "done"
    done = _decrypted(store.events[-1].data)
    assert done["ttft_ms"] is not None
    assert done["ttft_ms"] >= 0
    assert store.status == "done"
    # DA review finding 1 (14e4ba2): a normal, non-abstained turn's "done" event must carry
    # `abstention_reason`, null -- the SAME field/semantics the live `/chat/stream` "done"
    # event already uses (api/conversations.py).
    assert done["abstention_reason"] is None
    # The full answer text is present somewhere across the token events, unmodified. Also
    # proves the DB-stored shape never carries the plaintext substring (asvs-crypto).
    assert (
        "".join(_decrypted(e.data)["text"] for e in store.events if e.type == "token")
        == "Use parameterized queries [1]"
    )
    for event in store.events:
        assert "parameterized" not in json.dumps(event.data)


def test_run_stream_chat_task_done_event_carries_abstention_reason_when_abstained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA review finding 1 (14e4ba2): the dormant stream-v2 "done" event omitted
    `abstention_reason`, unlike the live `/chat/stream` "done" event in api/conversations.py
    which already carries it. An empty retrieval (`hybrid_search` -> []) abstains with the
    deterministic `no_chunks` code; the "done" event must carry that exact code."""
    _patch_pipeline(monkeypatch, _FakeChat(["unused"]))
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [])
    store = _FakeEventStore(task_id=uuid.uuid4())

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    done = store.events[-1]
    assert done.type == "done"
    decrypted = _decrypted(done.data)
    assert decrypted["abstained"] is True
    assert decrypted["abstention_reason"] == "no_chunks"


def test_run_stream_chat_task_freezes_text_and_marks_stopped_on_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Done-when: "Stop freezes text (stopped by user)" -- the task never reaches `done`
    once cancelled, and the stop text is exactly `STOPPED_TEXT`."""
    chat = _FakeChat(["one ", "two ", "three ", "four ", "five"])
    _patch_pipeline(monkeypatch, chat)
    # Cancel is observed after the first get_task() call (right before the first pipeline
    # event is processed) -- simulates Stop arriving almost immediately.
    store = _FakeEventStore(task_id=uuid.uuid4(), cancel_after=1)

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    types = [e.type for e in store.events]
    assert "done" not in types
    assert types[-1] == "stopped"
    assert _decrypted(store.events[-1].data)["text"] == STOPPED_TEXT
    assert store.status == "stopped"


def test_run_stream_chat_task_records_an_error_event_on_pipeline_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _ExplodingChat:
        def chat_stream(self, *_a: object, **_kw: object) -> Iterator[str]:
            raise RuntimeError("boom")

        def chat_json(
            self, _messages: object, _schema: object, *, fallback: object, **_kw: object
        ) -> object:
            return fallback

    _patch_pipeline(monkeypatch, _ExplodingChat())
    store = _FakeEventStore(task_id=uuid.uuid4())

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    assert store.events[-1].type == "error"
    assert store.status == "error"


def test_run_stream_chat_task_ends_in_error_when_the_pipeline_exhausts_without_a_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pipeline that ends (no exception, no ``StreamResult`` -- e.g. an internal
    ``return`` inside ``answer_question_stream`` that is not an exception) must still leave
    the task in a terminal status, never ``running`` forever."""

    def _exhausts_without_a_result(*_a: object, **_kw: object) -> Iterator[object]:
        yield generation.StreamStage(stage="classifying")
        return

    monkeypatch.setattr(runner, "answer_question_stream", _exhausts_without_a_result)
    store = _FakeEventStore(task_id=uuid.uuid4())

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    assert store.events[-1].type == "error"
    assert store.status == "error"


def test_run_stream_chat_task_returns_cleanly_when_the_task_row_vanishes_mid_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing task row is logged, never raised -- it already returns early and there is
    nothing to write to (unchanged behaviour)."""
    chat = _FakeChat(["one ", "two "])
    _patch_pipeline(monkeypatch, chat)

    @dataclass
    class _VanishingStore(_FakeEventStore):
        def get_task(self, task_id: uuid.UUID) -> StreamTaskRecord | None:
            return None

    store = _VanishingStore(task_id=uuid.uuid4())

    run_stream_chat_task(
        store,
        session=None,
        task_id=store.task_id,
        query="q",
        user_key=_USER_KEY,  # type: ignore[arg-type]
    )

    assert store.events == []
    assert store.status == "running"  # unchanged -- nothing to write to
