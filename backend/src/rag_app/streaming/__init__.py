"""Streaming v2 (T15.13.1, block 15-stream-be, DEC-085): SSE events with a monotonic
sequence number + an envelope format version, ~50 ms token batching, a cancellable durable
task, and a replayable EventStore -- Postgres today, Valkey in 16b-valkey-events against the
SAME :class:`rag_app.streaming.events.EventStore` contract (X12).

**Dormant (X13).** Nothing in this package is reachable from a live request unless
``rag_app.api.features.stream_v2``'s router is mounted -- today it is registered
``stage="dormant"``, so it is not (prod shape: a plain 404; see
``rag_app.stage``/``rag_app.api.registry``). The existing ``POST /chat/stream``
(``rag_app.api.conversations.chat_stream``, T11.2.16) is UNCHANGED and keeps working exactly
as before -- this package is a parallel, additive implementation, never a replacement for it
while dormant.

Three submodules:

- :mod:`rag_app.streaming.events` -- the durable-task + :class:`EventStore` contract and its
  Postgres implementation.
- :mod:`rag_app.streaming.batching` -- the ~50 ms :class:`TokenBatcher`.
- :mod:`rag_app.streaming.runner` -- drives ``rag_app.generation.answer_question_stream``
  (the SAME pipeline generator ``/chat/stream`` already uses) into an :class:`EventStore`
  instead of an in-memory queue.
"""

from __future__ import annotations
