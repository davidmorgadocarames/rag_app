"""Per-request pipeline tracing, anonymous metadata only (T16.5.4/T16.5.5, block 16-T).

One trace per answered request: a ``request`` root span plus one span per pipeline stage
(``router``, ``retrieval``, ``rerank``, ``generation``, ``groundedness`` ...) and one child span
per atomic step, all fed by ``rag_app.timing``'s existing ``recorder``/``stage``/``step`` hooks
(so the pipeline code needs no tracing calls of its own). Later stages (memory, a chat-loop
iteration, 17-C2's agent nodes) open their own span with :func:`span` under the same rules.

**Off by default, never required** (X13 spirit: nothing runs unless configured). With
``TRACING_ENABLED=false`` -- the default on every target and always in the gate -- :func:`span`
is a single ``None`` check: no thread, no exporter, no network. Enabled, finished traces go to a
bounded in-process queue and a daemon thread POSTs them as OTLP/HTTP JSON to
``TRACING_ENDPOINT`` (self-hosted Langfuse, ``deploy/langfuse/``); a slow, down or refusing
collector drops traces and logs the exception CLASS -- it never delays or fails a request.
Remaining traces are flushed at interpreter exit (``atexit``, bounded by the HTTP timeout).

**Anonymous metadata only (DEC-071, the plan's "changes since the plan").** Every attribute
passes a closed allow-list (:data:`ALLOWED_ATTRIBUTES`) keyed by name AND value shape: numbers,
booleans, chunk ids/scores and short code-identifier strings (no whitespace, bounded length) --
never a question, answer, summary, prompt, user/e-mail/IP/conversation/session id or secret. An
unknown key or a value of the wrong shape is DROPPED (and counted), never exported; an
exception is recorded only as its class name, never its message. Span names must be snake_case
code identifiers. Trace and span ids are random per request (``secrets``), linked to nothing
else, so the traces hold no personal data (no X3 purge step needed; see the ADR).

**Engine- and domain-agnostic:** no Ollama/vLLM or security-corpus specifics here; the model
attribute is whatever ``LLM_MODEL`` says, and the exporter speaks plain OTLP/HTTP, so any OTLP
collector can replace Langfuse by changing ``TRACING_ENDPOINT`` and the two keys.

Why a ~100-line exporter instead of the OpenTelemetry SDK: see
``docs/adr/adr_phase16_tracing.md`` (no new hash-locked dependencies; same wire format).
"""

from __future__ import annotations

import atexit
import base64
import contextvars
import logging
import math
import queue
import re
import secrets
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

logger = logging.getLogger("rag_app.tracing")

ROOT_SPAN = "request"
SERVICE_NAME = "secrag-backend"

# rag_app.timing stage name -> generic span name (one name per pipeline stage, so a later
# chat-loop/agent block adds spans without renaming these). The precise timing stage stays
# available as the ``secrag.stage`` attribute.
STAGE_SPAN_NAMES: Mapping[str, str] = {
    "classify": "router",
    "embed": "retrieval",
    "hybrid_search": "retrieval",
    "rerank_load": "rerank",
    "rerank_inference": "rerank",
    "generate": "generation",
    "responding": "generation",
    "groundedness": "groundedness",
}
UNKNOWN_STAGE_SPAN = "stage"

_IDENT = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
_CLASS_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# Model tags / run ids / hashes: no whitespace, so no sentence of user text can pass.
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,95}$")
_MAX_LIST = 64
MAX_SPANS_PER_TRACE = 512

# The closed attribute allow-list: key -> value shape. Adding a key is a reviewed code change.
ALLOWED_ATTRIBUTES: Mapping[str, str] = {
    "secrag.stage": "ident",
    "secrag.step_stage": "ident",
    "secrag.streaming": "bool",
    "secrag.outcome": "ident",
    "secrag.error_type": "class_name",
    "secrag.ttft_ms": "number",
    "secrag.intent": "ident",
    "secrag.model": "label",
    "secrag.loop_iteration": "int",
    "secrag.chunk_ids": "int_list",
    "secrag.chunk_scores": "number_list",
    "secrag.dropped_attributes": "int",
    "secrag.dropped_spans": "int",
    "gen_ai.usage.input_tokens": "int",
    "gen_ai.usage.output_tokens": "int",
    # DEC-090 D4: exam run correlation (metadata only).
    "secrag.exam_run_id": "label",
    "secrag.exam_env_hash": "label",
}


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_number(v: object) -> bool:
    return (_is_int(v) or isinstance(v, float)) and math.isfinite(v)  # type: ignore[arg-type]


def _shape_ok(shape: str, v: object) -> bool:
    if shape == "bool":
        return isinstance(v, bool)
    if shape == "int":
        return _is_int(v)
    if shape == "number":
        return _is_number(v)
    if shape in ("ident", "class_name", "label"):
        pattern = {"ident": _IDENT, "class_name": _CLASS_NAME, "label": _LABEL}[shape]
        return isinstance(v, str) and pattern.fullmatch(v) is not None
    if shape in ("int_list", "number_list"):
        check = _is_int if shape == "int_list" else _is_number
        return (
            isinstance(v, list | tuple) and len(v) <= _MAX_LIST and all(check(item) for item in v)
        )
    return False


def filter_attributes(attributes: Mapping[str, object] | None) -> tuple[dict[str, Any], int]:
    """Apply the allow-list: return (kept attributes, number dropped). Never raises."""
    kept: dict[str, Any] = {}
    dropped = 0
    for key, value in (attributes or {}).items():
        shape = ALLOWED_ATTRIBUTES.get(key)
        if shape is not None and _shape_ok(shape, value):
            kept[key] = list(value) if isinstance(value, tuple) else value
        else:
            dropped += 1
    return kept, dropped


def stage_span_name(stage: str) -> str:
    return STAGE_SPAN_NAMES.get(stage, UNKNOWN_STAGE_SPAN)


@dataclass(frozen=True)
class FinishedSpan:
    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None
    start_ns: int
    end_ns: int
    attributes: dict[str, Any]
    error: bool


@dataclass
class _Trace:
    trace_id: str
    spans: list[FinishedSpan] = field(default_factory=list)
    dropped_spans: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, span: FinishedSpan) -> None:
        # One slot is kept for the root (it finishes last and carries the overflow count).
        with self.lock:
            if span.parent_span_id is None or len(self.spans) < MAX_SPANS_PER_TRACE - 1:
                self.spans.append(span)
            else:
                self.dropped_spans += 1


@dataclass
class _ActiveSpan:
    name: str
    trace: _Trace
    span_id: str
    parent_span_id: str | None
    start_ns: int
    attributes: dict[str, Any]
    dropped: int = 0


class Exporter(Protocol):
    def export(self, spans: Sequence[FinishedSpan]) -> None: ...


class InMemoryExporter:
    """Test/offline exporter: keeps every exported span (the gate uses this, never a network)."""

    def __init__(self) -> None:
        self.spans: list[FinishedSpan] = []

    def export(self, spans: Sequence[FinishedSpan]) -> None:
        self.spans.extend(spans)


def _otlp_value(value: Any) -> dict[str, Any]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}  # OTLP JSON: 64-bit ints as strings
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_otlp_value(v) for v in value]}}
    return {"stringValue": str(value)}


def otlp_json(spans: Sequence[FinishedSpan]) -> dict[str, Any]:
    """OTLP/HTTP JSON body (ExportTraceServiceRequest) for ``spans``."""
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": SERVICE_NAME}}]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "rag_app.tracing"},
                        "spans": [
                            {
                                "traceId": s.trace_id,
                                "spanId": s.span_id,
                                **({"parentSpanId": s.parent_span_id} if s.parent_span_id else {}),
                                "name": s.name,
                                "kind": 1,  # SPAN_KIND_INTERNAL
                                "startTimeUnixNano": str(s.start_ns),
                                "endTimeUnixNano": str(s.end_ns),
                                "attributes": [
                                    {"key": k, "value": _otlp_value(v)}
                                    for k, v in sorted(s.attributes.items())
                                ],
                                "status": {"code": 2 if s.error else 1},
                            }
                            for s in spans
                        ],
                    }
                ],
            }
        ]
    }


class OtlpHttpExporter:
    """POSTs OTLP/HTTP JSON to ``<endpoint>/v1/traces`` with HTTP Basic auth (Langfuse keys)."""

    def __init__(
        self, endpoint: str, public_key: str, secret_key: str, timeout_seconds: float
    ) -> None:
        import httpx

        self._url = endpoint.strip().rstrip("/") + "/v1/traces"
        token = base64.b64encode(f"{public_key}:{secret_key}".encode()).decode()
        self._client = httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            headers={"Authorization": f"Basic {token}"},
        )

    def export(self, spans: Sequence[FinishedSpan]) -> None:
        response = self._client.post(self._url, json=otlp_json(spans))
        response.raise_for_status()


class _Pipeline:
    """Hands finished traces to the exporter: inline (tests) or via a bounded queue + daemon
    thread (production, so a request never waits on the collector)."""

    QUEUE_MAX = 256
    BATCH_MAX = 32

    def __init__(self, exporter: Exporter, *, background: bool, model: str = "") -> None:
        self.exporter = exporter
        self.model = model
        self.dropped_traces = 0
        self._queue: queue.Queue[list[FinishedSpan]] | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if background:
            self._queue = queue.Queue(maxsize=self.QUEUE_MAX)
            self._thread = threading.Thread(target=self._run, name="rag-app-tracing", daemon=True)
            self._thread.start()

    def submit(self, spans: list[FinishedSpan]) -> None:
        if self._queue is None:
            self._export(spans)
            return
        try:
            self._queue.put_nowait(spans)
        except queue.Full:
            self.dropped_traces += 1

    def _export(self, spans: list[FinishedSpan]) -> None:
        try:
            self.exporter.export(spans)
        except Exception as exc:  # noqa: BLE001 - tracing never fails the app
            # Class name only: an HTTP error message could echo the endpoint/headers.
            logger.warning("rag_app.tracing: export failed (%s)", type(exc).__name__)

    def _drain(self) -> list[FinishedSpan]:
        assert self._queue is not None
        batch: list[FinishedSpan] = []
        for _ in range(self.BATCH_MAX):
            try:
                batch.extend(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _run(self) -> None:
        assert self._queue is not None
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            self._export(first + self._drain())

    def shutdown(self) -> None:
        """Stop the worker and flush what is queued (called at interpreter exit)."""
        if self._thread is None or self._queue is None:
            return
        self._stop.set()
        self._thread.join(timeout=2.0)
        while batch := self._drain():
            self._export(batch)


_current: contextvars.ContextVar[_ActiveSpan | None] = contextvars.ContextVar(
    "rag_app_tracing_current", default=None
)
_pipeline: _Pipeline | None = None
_configured = False
_config_lock = threading.Lock()


def _from_settings() -> _Pipeline | None:
    try:
        from rag_app.config import get_settings
        from rag_app.settings.tracing import tracing_settings_problems

        settings = get_settings()
        if not settings.tracing_enabled:
            return None
        problems = tracing_settings_problems(settings)
        if problems:
            logger.error("rag_app.tracing: disabled -- %s", "; ".join(problems))
            return None
        exporter = OtlpHttpExporter(
            settings.tracing_endpoint,
            settings.tracing_public_key,
            settings.tracing_secret_key.get_secret_value(),
            settings.tracing_timeout_seconds,
        )
        pipeline = _Pipeline(exporter, background=True, model=settings.llm_model)
        atexit.register(pipeline.shutdown)
        return pipeline
    except Exception as exc:  # noqa: BLE001 - a settings problem leaves tracing off
        logger.warning("rag_app.tracing: disabled -- cannot configure (%s)", type(exc).__name__)
        return None


def _get_pipeline() -> _Pipeline | None:
    global _pipeline, _configured
    if not _configured:
        with _config_lock:
            if not _configured:
                _pipeline = _from_settings()
                _configured = True
    return _pipeline


def configure(exporter: Exporter | None, *, background: bool = False, model: str = "") -> None:
    """Install ``exporter`` directly (tests/tools), or ``None`` to turn tracing off. Skips the
    settings; :func:`reset` goes back to reading them on next use."""
    global _pipeline, _configured
    with _config_lock:
        _pipeline = _Pipeline(exporter, background=background, model=model) if exporter else None
        _configured = True


def reset() -> None:
    """Forget the current pipeline; the next span re-reads the settings."""
    global _pipeline, _configured
    with _config_lock:
        _pipeline = None
        _configured = False


def _new_id(nbytes: int) -> str:
    return secrets.token_hex(nbytes)


def _start(name: str, attributes: Mapping[str, object] | None, pipeline: _Pipeline) -> _ActiveSpan:
    if _IDENT.fullmatch(name) is None:
        name = UNKNOWN_STAGE_SPAN
    parent = _current.get()
    kept, dropped = filter_attributes(attributes)
    if parent is None:
        trace = _Trace(trace_id=_new_id(16))
        if pipeline.model and _LABEL.fullmatch(pipeline.model):
            kept.setdefault("secrag.model", pipeline.model)
    else:
        trace = parent.trace
    return _ActiveSpan(
        name=name,
        trace=trace,
        span_id=_new_id(8),
        parent_span_id=parent.span_id if parent else None,
        start_ns=time.time_ns(),
        attributes=kept,
        dropped=dropped,
    )


def _finish(active: _ActiveSpan, error_type: str | None, pipeline: _Pipeline, end_ns: int) -> None:
    attrs = dict(active.attributes)
    attrs["secrag.outcome"] = "error" if error_type else "ok"
    if error_type and _CLASS_NAME.fullmatch(error_type):
        attrs["secrag.error_type"] = error_type
    if active.dropped:
        attrs["secrag.dropped_attributes"] = active.dropped
    is_root = active.parent_span_id is None
    if is_root and active.trace.dropped_spans:
        attrs["secrag.dropped_spans"] = active.trace.dropped_spans
    active.trace.add(
        FinishedSpan(
            name=active.name,
            trace_id=active.trace.trace_id,
            span_id=active.span_id,
            parent_span_id=active.parent_span_id,
            start_ns=active.start_ns,
            end_ns=end_ns,
            attributes=attrs,
            error=error_type is not None,
        )
    )
    if is_root:
        with active.trace.lock:
            spans = list(active.trace.spans)
        pipeline.submit(spans)


@contextmanager
def span(name: str, attributes: Mapping[str, object] | None = None) -> Iterator[None]:
    """Trace the wrapped block as one span (a new trace when no span is active). A no-op when
    tracing is off; never raises on its own and never alters the block's exception."""
    pipeline = _get_pipeline()
    active: _ActiveSpan | None = None
    token: contextvars.Token[_ActiveSpan | None] | None = None
    if pipeline is not None:
        try:
            active = _start(name, attributes, pipeline)
            token = _current.set(active)
        except Exception as exc:  # noqa: BLE001
            logger.warning("rag_app.tracing: span start failed (%s)", type(exc).__name__)
            active = None
    error_type: str | None = None
    try:
        yield
    except BaseException as exc:
        error_type = type(exc).__name__
        raise
    finally:
        if active is not None and pipeline is not None:
            try:
                if token is not None:
                    try:
                        _current.reset(token)
                    except ValueError:  # exited in another context (stream hand-off)
                        _current.set(None)
                _finish(active, error_type, pipeline, time.time_ns())
            except Exception as exc:  # noqa: BLE001
                logger.warning("rag_app.tracing: span end failed (%s)", type(exc).__name__)


def record_span(
    name: str, elapsed_s: float, attributes: Mapping[str, object] | None = None
) -> None:
    """Record an already-measured child span ending now (e.g. an incremental stream)."""
    pipeline = _get_pipeline()
    parent = _current.get()
    if pipeline is None or parent is None:
        return
    try:
        end_ns = time.time_ns()
        active = _start(name, attributes, pipeline)
        active.start_ns = end_ns - max(0, int(elapsed_s * 1e9))
        _finish(active, None, pipeline, end_ns)
    except Exception as exc:  # noqa: BLE001
        logger.warning("rag_app.tracing: record_span failed (%s)", type(exc).__name__)


def set_attributes(attributes: Mapping[str, object]) -> None:
    """Add allow-listed attributes to the current span (a no-op without one)."""
    active = _current.get()
    if active is None:
        return
    kept, dropped = filter_attributes(attributes)
    active.attributes.update(kept)
    active.dropped += dropped
