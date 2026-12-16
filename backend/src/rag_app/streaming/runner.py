"""Streaming v2 task runner (T15.13.1): drives ``rag_app.generation.answer_question_stream``
-- the SAME pipeline generator ``POST /chat/stream`` already uses -- into an
:class:`rag_app.streaming.events.EventStore` instead of the ad-hoc in-memory queue
``rag_app.api.conversations._pipeline_events`` builds for that older path. Dormant (X13):
this only ever runs from ``rag_app.api.features.stream_v2``'s worker thread, itself only
reachable while that router is mounted.

**Real TTFT (T15.13.1's own done-when).** ``time.perf_counter()`` is read once when the run
starts and once at the first ``StreamToken`` this generator produces -- the SAME two points
``rag_app.timing.mark_first_token`` uses for the existing path, here recorded directly onto
the ``done``/``stopped`` event's payload (``ttft_ms``) rather than a Prometheus histogram
label, since a dormant feature's own metric is not yet wired into ``metrics.py`` (a
documented follow-up for when this feature is launched, not a silent gap: the VALUE is real
and present on every terminal event either way, ``backend/tests/test_stream_events.py``
asserts it).

**Stop ("Stop = its own POST that sets a cancel flag checked between chunks").** The task's
own ``cancel_requested`` flag (set by a separate endpoint, a separate request) is read
BETWEEN pipeline events -- never mid-delta, matching ``_pipeline_events``'s own granularity
for a client disconnect. On cancel: the batcher's own remaining buffer is flushed once (so
no already-generated text is lost), a ``stopped`` event carries the frozen text
``"stopped by user"``, and the task moves to ``status="stopped"`` -- never ``"done"``.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Generator
from typing import cast

from sqlalchemy.orm import Session

from rag_app.generation import (
    StreamEvent,
    StreamResult,
    StreamStage,
    StreamStep,
    StreamToken,
    answer_question_stream,
)
from rag_app.streaming.batching import TokenBatcher
from rag_app.streaming.events import EventStore

logger = logging.getLogger("rag_app.streaming.runner")

STOPPED_TEXT = "stopped by user"


def _flush_tokens(store: EventStore, task_id: uuid.UUID, batcher: TokenBatcher) -> str:
    batch = batcher.flush()
    if batch:
        store.append_event(task_id, "token", {"text": batch})
    return batch or ""


def run_stream_chat_task(
    store: EventStore,
    session: Session,
    task_id: uuid.UUID,
    query: str,
    *,
    version: str | None = None,
) -> None:
    """Runs one chat turn, writing batched ``stage``/``step``/``token``/``done`` (or
    ``stopped``/``error``) events to ``store`` -- see this module's own docstring for the
    cancel/TTFT contracts. Never raises: a pipeline failure becomes an ``error`` event and
    ``status="error"``, exactly like ``api.conversations``'s own ``ERROR_GENERATION``/
    ``ERROR_RETRIEVAL`` mapping does for the existing path (a narrower code here -- this
    dormant MVP does not yet distinguish retrieval vs. generation failures, a documented
    follow-up, not a silent one)."""
    batcher = TokenBatcher()
    start = time.perf_counter()
    first_token_at: float | None = None
    # `answer_question_stream` is typed `Iterator[StreamEvent]` (its real return shape could
    # in principle be any iterator), but every actual implementation, today and for the
    # foreseeable future, is a plain generator -- `.close()` below needs that guarantee, the
    # SAME one `api.conversations._pipeline_events`'s own `pipeline.close()` call relies on
    # (there, satisfied directly by that function's own `Generator[...]` return annotation).
    pipeline = cast(
        "Generator[StreamEvent, None, None]",
        answer_question_stream(session, query, version=version),
    )
    try:
        for event in pipeline:
            task = store.get_task(task_id)
            if task is None:  # the task row vanished (should not happen outside a test)
                return
            if task.cancel_requested:
                _flush_tokens(store, task_id, batcher)
                store.append_event(task_id, "stopped", {"text": STOPPED_TEXT})
                store.set_status(task_id, "stopped")
                return
            if isinstance(event, StreamStage):
                _flush_tokens(store, task_id, batcher)
                store.append_event(task_id, "stage", {"stage": event.stage})
            elif isinstance(event, StreamStep):
                store.append_event(
                    task_id,
                    "step",
                    {
                        "stage": event.stage,
                        "step": event.step,
                        "phase": event.phase,
                        "detail": event.detail,
                    },
                )
            elif isinstance(event, StreamToken):
                if first_token_at is None:
                    first_token_at = time.perf_counter()
                batch = batcher.add(event.text)
                if batch:
                    store.append_event(task_id, "token", {"text": batch})
            elif isinstance(event, StreamResult):
                _flush_tokens(store, task_id, batcher)
                ttft_ms = (
                    round((first_token_at - start) * 1000, 1)
                    if first_token_at is not None
                    else None
                )
                store.append_event(
                    task_id,
                    "done",
                    {
                        "answer": event.answer.text,
                        "abstained": event.answer.abstained,
                        "grounded": event.answer.grounded,
                        "abstention_reason": event.answer.abstention_reason,
                        "ttft_ms": ttft_ms,
                    },
                )
                store.set_status(task_id, "done")
                return
    except Exception as exc:  # noqa: BLE001 - surfaced as an `error` event, never a raise
        logger.warning("stream v2 task failed (%s)", type(exc).__name__)
        try:
            store.append_event(task_id, "error", {"code": "generation_failed"})
            store.set_status(task_id, "error")
        except Exception:  # noqa: BLE001 - best effort; the task stays at its last state
            logger.warning("stream v2: could not record the error event")
    finally:
        pipeline.close()
