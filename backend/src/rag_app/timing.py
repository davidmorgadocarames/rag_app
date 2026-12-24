"""Per-stage latency timing for one answer (T11.3.1).

``generation.py`` opens a :func:`recorder` around one answer (streaming or not);
``retrieval.py`` and ``reranking.py`` wrap their own sub-stages with :func:`stage` — a
no-op when no recorder is active (eval/agentic callers, which measure their own runs
separately), so this module can be imported everywhere without threading a parameter
through every call. When a recorder IS active, ``emit()`` writes exactly one structured
JSON line to the ``rag_app.timing`` logger per answer: stage name -> duration in
milliseconds, plus ``ttft_ms`` (time to first token; ``None`` when nothing streamed) and
``total_ms``. **No PII**: never the question text, an answer, a user id or an IP — only
stage names (a small, fixed vocabulary) and durations.

An optional ``on_stage`` callback (wired to ``rag_app.metrics.observe_stage`` by the
caller, T11.3.2) is invoked for every stage duration AND for ``"total"``/``"ttft"`` at
``emit()`` time, so the Prometheus histograms get exactly the same numbers as the log.

T13.8.1 adds a SECOND, independent callback: ``on_step`` (wired to
``rag_app.metrics.observe_step``), fed by :func:`step`/:func:`record_step` -- atomic steps
WITHIN a stage (e.g. ``retrieving``/``embed_query``). Unlike ``add()``/``on_stage``, step
durations are forwarded straight to ``on_step`` and never added to ``durations_s``, so they
never appear in the per-answer JSON log line -- that line keeps EXACTLY the stage vocabulary
it already had (see ``test_no_pii_in_the_timing_record``'s allow-list).

T16.5.4 (block 16-T) reuses the same hooks for per-request tracing: ``recorder`` opens the
trace's ``request`` root span, ``stage``/``record`` a span per stage and ``step``/``record_step``
a child span per step (``rag_app.tracing``; anonymous metadata only, a no-op while
``TRACING_ENABLED`` is off). Like the hooks themselves, spans only exist inside an active
recorder.
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

from rag_app import tracing

logger = logging.getLogger("rag_app.timing")

OnStage = Callable[[str, float], None]
OnStep = Callable[[str, str, float], None]

_log_installed = False


def install_timing_log() -> None:
    """Make the ``rag_app.timing`` JSON lines actually reach the process's logs.

    This app never calls ``logging.basicConfig``; uvicorn's own logging config
    (``uvicorn.config.LOGGING_CONFIG``) only sets up its OWN loggers and leaves the root
    logger unconfigured at its default level (``WARNING``) — so a plain
    ``logger.info(...)`` here would otherwise be silently dropped before any handler is
    even consulted. Setting this logger's own level to INFO and giving it a handler fixes
    that without touching the root logger (``propagate`` stays True, so pytest's
    ``caplog`` — which hooks the root logger — still sees every record in tests).
    Idempotent, like ``rag_app.logsafe.install_log_redaction``; called from
    ``create_app`` and from the Job entry points that answer questions (eval/CLI mains
    do not need it — they print to stdout directly).
    """
    global _log_installed
    if _log_installed:
        return
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    _log_installed = True


@dataclass
class TimingRecorder:
    """Accumulates stage durations (seconds) for one answer."""

    streaming: bool
    on_stage: OnStage | None = None
    on_step: OnStep | None = None
    durations_s: dict[str, float] = field(default_factory=dict)
    ttft_s: float | None = None
    _start: float = field(default_factory=time.perf_counter)

    def add(self, stage: str, elapsed_s: float) -> None:
        self.durations_s[stage] = self.durations_s.get(stage, 0.0) + elapsed_s
        if self.on_stage is not None:
            self.on_stage(stage, elapsed_s)

    def add_step(self, stage: str, step: str, elapsed_s: float) -> None:
        """Record one atomic step duration (T13.8.1) -- forwarded to ``on_step`` only, never
        into ``durations_s``/the JSON log (see the module docstring)."""
        if self.on_step is not None:
            self.on_step(stage, step, elapsed_s)

    def mark_first_token(self) -> None:
        """Record time-to-first-token once (a later call is a no-op)."""
        if self.ttft_s is None:
            self.ttft_s = time.perf_counter() - self._start

    def emit(self) -> None:
        """Log one JSON record and report ``total``/``ttft`` to ``on_stage``."""
        total_s = time.perf_counter() - self._start
        if self.on_stage is not None:
            self.on_stage("total", total_s)
            if self.ttft_s is not None:
                self.on_stage("ttft", self.ttft_s)
        record: dict[str, object] = {
            "event": "answer_timing",
            "streaming": self.streaming,
            "total_ms": round(total_s * 1000, 1),
            "ttft_ms": round(self.ttft_s * 1000, 1) if self.ttft_s is not None else None,
            **{f"{name}_ms": round(secs * 1000, 1) for name, secs in self.durations_s.items()},
        }
        logger.info(json.dumps(record, sort_keys=True))


_current: contextvars.ContextVar[TimingRecorder | None] = contextvars.ContextVar(
    "rag_app_timing_current", default=None
)


@contextmanager
def recorder(
    *, streaming: bool, on_stage: OnStage | None = None, on_step: OnStep | None = None
) -> Iterator[TimingRecorder]:
    """Open one timing recorder for the current answer and emit it on exit (always —
    partial data from a failed/interrupted answer is still useful and still carries no PII)."""
    rec = TimingRecorder(streaming=streaming, on_stage=on_stage, on_step=on_step)
    # T16.5.4: the same recorder is the trace's root span (a no-op while tracing is off).
    with tracing.span(tracing.ROOT_SPAN, {"secrag.streaming": streaming}):
        token = _current.set(rec)
        try:
            yield rec
        finally:
            _current.reset(token)
            rec.emit()
            if rec.ttft_s is not None:
                tracing.set_attributes({"secrag.ttft_ms": round(rec.ttft_s * 1000, 1)})


@contextmanager
def stage(name: str) -> Iterator[None]:
    """Time one stage; a no-op (just runs the block) when no recorder is active."""
    rec = _current.get()
    if rec is None:
        yield
        return
    with tracing.span(tracing.stage_span_name(name), {"secrag.stage": name}):
        start = time.perf_counter()
        try:
            yield
        finally:
            rec.add(name, time.perf_counter() - start)


def record(name: str, elapsed_s: float) -> None:
    """Record a stage duration measured by the caller (e.g. an incremental stream)."""
    rec = _current.get()
    if rec is not None:
        rec.add(name, elapsed_s)
        tracing.record_span(tracing.stage_span_name(name), elapsed_s, {"secrag.stage": name})


@contextmanager
def step(stage_name: str, step_name: str) -> Iterator[None]:
    """Time one ATOMIC STEP within ``stage_name`` (T13.8.1); a no-op outside an active
    recorder, exactly like :func:`stage`. Always safe to nest inside a :func:`stage` block
    (or several, like ``reranking``'s wait_slot/cross_encoder).

    DA-13-G1-4: if the wrapped block raises AND ``add_step`` (whose ``on_step`` is wired to
    ``metrics.observe_step``, which raises on an unlisted (stage, step) pair) ALSO raises
    while recording the step, Python would otherwise replace the block's own exception with
    that secondary one (a ``raise`` inside ``finally`` while another exception is already
    propagating discards it, keeping it only as ``__context__``) -- a metrics bug would
    momentarily hide a real pipeline error. Caught and logged ONLY on that path, so the
    original exception always propagates untouched; on the NORMAL (no exception) path,
    ``add_step`` still raises as before -- an unlisted pair at a real call site must keep
    crashing loudly (the "dev-time bug signal" ``metrics.STEP_ALLOWLIST``'s own docstring
    promises), never be silently swallowed just because nothing else went wrong.
    """
    rec = _current.get()
    if rec is None:
        yield
        return
    with tracing.span(step_name, {"secrag.step_stage": stage_name}):
        start = time.perf_counter()
        try:
            yield
        except BaseException:
            try:
                rec.add_step(stage_name, step_name, time.perf_counter() - start)
            except Exception:
                logger.exception(
                    "rag_app.timing.step: failed to record step (%r, %r)", stage_name, step_name
                )
            raise
        else:
            rec.add_step(stage_name, step_name, time.perf_counter() - start)


def record_step(stage_name: str, step_name: str, elapsed_s: float) -> None:
    """Record one atomic-step duration measured by the caller (e.g. an incremental stream's
    own first-delta/rest-of-stream split, T13.8.1) -- the :func:`record` analogue for steps."""
    rec = _current.get()
    if rec is not None:
        rec.add_step(stage_name, step_name, elapsed_s)
        tracing.record_span(step_name, elapsed_s, {"secrag.step_stage": stage_name})


def mark_first_token() -> None:
    """Mark time-to-first-token on the active recorder (no-op without one)."""
    rec = _current.get()
    if rec is not None:
        rec.mark_first_token()
