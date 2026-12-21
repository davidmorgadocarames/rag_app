"""Exporter edge cases vs the OTel SDK / OTLP-HTTP spec (block 16-T, user request 2026-12-21):
retries + Retry-After, timeouts, partial success, batching, exit flush (incl. a SIGTERM
graceful shutdown), fork safety, id format, context across threads/async tasks, clock steps,
TLS/redirect/auth-header hygiene. No collector and no network: ``httpx.MockTransport``.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import logging
import os
import ssl
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest

from rag_app import tracing

BACKEND_SRC = Path(__file__).resolve().parents[1] / "src"
KEY = "secret-" + "for-test-only"


@pytest.fixture(autouse=True)
def _reset_tracing() -> Iterator[None]:
    tracing.reset()
    yield
    tracing.reset()


def _span() -> tracing.FinishedSpan:
    return tracing.FinishedSpan("request", "a" * 32, "b" * 16, None, 1, 2, {}, False)


def _exporter(
    monkeypatch: pytest.MonkeyPatch, handler: Callable[[httpx.Request], httpx.Response]
) -> tuple[tracing.OtlpHttpExporter, list[float]]:
    monkeypatch.setattr(
        httpx, "Client", functools.partial(httpx.Client, transport=httpx.MockTransport(handler))
    )
    exporter = tracing.OtlpHttpExporter("http://localhost:3100/api/public/otel", "pk", KEY, 2.0)
    waits: list[float] = []
    exporter._wait = lambda s: waits.append(s) or False  # type: ignore[func-returns-value]
    return exporter, waits


def _sequence(*responses: httpx.Response | Exception) -> Callable[[httpx.Request], httpx.Response]:
    items = list(responses)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        item = items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    handler.calls = calls  # type: ignore[attr-defined]
    return handler


# --- retries / Retry-After / timeouts ------------------------------------------------------


def test_retryable_status_is_retried_with_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _sequence(httpx.Response(503), httpx.Response(502), httpx.Response(200))
    exporter, waits = _exporter(monkeypatch, handler)
    exporter.export([_span()])
    assert len(handler.calls) == 3  # type: ignore[attr-defined]
    assert waits == [0.5, 1.0]


def test_retry_after_seconds_is_honoured_and_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _sequence(
        httpx.Response(429, headers={"Retry-After": "2"}),
        httpx.Response(429, headers={"Retry-After": "120"}),
        httpx.Response(200),
    )
    exporter, waits = _exporter(monkeypatch, handler)
    exporter.export([_span()])
    assert waits == [2.0, tracing.MAX_RETRY_DELAY_S]


def test_retry_after_http_date_is_understood() -> None:
    when = format_datetime(datetime.now(UTC) + timedelta(seconds=3), usegmt=True)
    delay = tracing._retry_after_seconds(when)
    assert delay is not None and 1.0 <= delay <= 3.0
    assert tracing._retry_after_seconds("soon") is None
    assert tracing._retry_after_seconds(None) is None


def test_retries_are_bounded_then_the_error_is_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _sequence(*(httpx.Response(503) for _ in range(tracing.MAX_ATTEMPTS)))
    exporter, _waits = _exporter(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        exporter.export([_span()])
    assert len(handler.calls) == tracing.MAX_ATTEMPTS  # type: ignore[attr-defined]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 413, 500])
def test_non_retryable_status_is_not_retried(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    handler = _sequence(httpx.Response(status))
    exporter, waits = _exporter(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        exporter.export([_span()])
    assert len(handler.calls) == 1 and waits == []  # type: ignore[attr-defined]


def test_timeouts_and_connection_errors_are_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _sequence(
        httpx.ConnectTimeout("t"), httpx.ReadTimeout("t"), httpx.Response(200, json={})
    )
    exporter, waits = _exporter(monkeypatch, handler)
    exporter.export([_span()])
    assert len(handler.calls) == 3 and waits == [0.5, 1.0]  # type: ignore[attr-defined]


def test_the_configured_timeout_bounds_every_http_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    exporter, _ = _exporter(monkeypatch, lambda _r: httpx.Response(200))
    t = exporter._client.timeout
    assert (t.connect, t.read, t.write, t.pool) == (2.0, 2.0, 2.0, 2.0)


def test_after_shutdown_there_are_no_retry_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _sequence(httpx.Response(503))
    exporter, waits = _exporter(monkeypatch, handler)
    exporter.stop.set()
    with pytest.raises(httpx.HTTPStatusError):
        exporter.export([_span()])
    assert len(handler.calls) == 1 and waits == []  # type: ignore[attr-defined]


# --- partial success / failure logging -----------------------------------------------------


def test_partial_success_is_counted_without_logging_the_collector_message(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    body = {"partialSuccess": {"rejectedSpans": "3", "errorMessage": "bad span zork"}}
    exporter, _ = _exporter(monkeypatch, lambda _r: httpx.Response(200, json=body))
    caplog.set_level(logging.WARNING, logger="rag_app.tracing")
    exporter.export([_span()])
    assert exporter.rejected_spans == 3
    assert "rejected 3 span(s)" in caplog.text and "zork" not in caplog.text


@pytest.mark.parametrize("response", [httpx.Response(200), httpx.Response(200, text="ok")])
def test_empty_or_non_json_success_bodies_are_fine(
    monkeypatch: pytest.MonkeyPatch, response: httpx.Response
) -> None:
    exporter, _ = _exporter(monkeypatch, lambda _r: response)
    exporter.export([_span()])
    assert exporter.rejected_spans == 0


def test_export_failures_log_class_and_status_but_never_the_key_or_url(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    exporter, _ = _exporter(monkeypatch, lambda _r: httpx.Response(401))
    tracing.configure(exporter)
    caplog.set_level(logging.WARNING, logger="rag_app.tracing")
    with tracing.span("request"):
        pass
    assert "HTTPStatusError 401" in caplog.text
    assert KEY not in caplog.text and "Basic" not in caplog.text and "localhost" not in caplog.text


# --- TLS / redirects / header hygiene ------------------------------------------------------


def test_tls_is_verified_and_redirects_are_not_followed(monkeypatch: pytest.MonkeyPatch) -> None:
    real = tracing.OtlpHttpExporter("https://collector.example.org/otel", "pk", KEY, 2.0)
    pool = real._client._transport._pool  # type: ignore[attr-defined]
    assert pool._ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert pool._ssl_context.check_hostname is True

    handler = _sequence(httpx.Response(307, headers={"Location": "http://elsewhere.test/x"}))
    exporter, _ = _exporter(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        exporter.export([_span()])
    assert [r.url.host for r in handler.calls] == ["localhost"]  # type: ignore[attr-defined]


def test_repr_never_shows_the_auth_header(monkeypatch: pytest.MonkeyPatch) -> None:
    exporter, _ = _exporter(monkeypatch, lambda _r: httpx.Response(200))
    assert KEY not in repr(exporter) and "Basic" not in repr(exporter)


# --- batching / queue -----------------------------------------------------------------------


def test_queued_traces_are_batched_up_to_the_batch_limit() -> None:
    release = threading.Event()
    batches: list[int] = []

    class _Slow:
        def export(self, spans: list[tracing.FinishedSpan]) -> None:
            release.wait(5)
            batches.append(len(spans))

    tracing.configure(_Slow(), background=True)
    for _ in range(20):
        with tracing.span("request"):
            pass
    release.set()
    pipeline = tracing._get_pipeline()
    assert pipeline is not None
    pipeline.shutdown()
    assert sum(batches) == 20 and pipeline.dropped_traces == 0
    assert max(batches) <= tracing._Pipeline.BATCH_MAX


def test_background_pipeline_registers_and_unregisters_its_exit_flush(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    registered: list[object] = []
    monkeypatch.setattr(tracing.atexit, "register", registered.append)
    monkeypatch.setattr(tracing.atexit, "unregister", registered.remove)
    tracing.configure(tracing.InMemoryExporter(), background=True)
    assert len(registered) == 1
    tracing.reset()  # shutdown
    assert registered == []


_EXIT_SCRIPT = textwrap.dedent(
    """
    import signal, sys, time
    from rag_app import tracing

    class FileExporter:
        def export(self, spans):
            time.sleep(0.2)  # a slow collector: the flush must still finish
            with open(sys.argv[1], "a") as f:
                f.write("".join(s.name + "\\n" for s in spans))

    tracing.configure(FileExporter(), background=True)
    for _ in range(3):
        with tracing.span("request"):
            pass
    if sys.argv[2] == "sigterm":
        # uvicorn's graceful shutdown: a SIGTERM handler that ends the process normally.
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        signal.raise_signal(signal.SIGTERM)
    """
)


@pytest.mark.parametrize("how", ["normal", "sigterm"])
def test_queued_traces_are_flushed_at_process_exit(tmp_path: Path, how: str) -> None:
    out = tmp_path / "spans.txt"
    env = {**os.environ, "PYTHONPATH": str(BACKEND_SRC)}
    result = subprocess.run(
        [sys.executable, "-c", _EXIT_SCRIPT, str(out), how],
        env=env,
        timeout=60,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-500:]
    assert out.read_text().splitlines() == ["request"] * 3


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX only")
def test_a_forked_child_drops_the_parents_pipeline() -> None:
    tracing.configure(tracing.InMemoryExporter())  # inline: no thread to copy into the fork
    assert tracing._get_pipeline() is not None
    pid = os.fork()
    if pid == 0:  # child
        ok = tracing._configured is False and tracing._pipeline is None
        os._exit(0 if ok else 1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    assert tracing._get_pipeline() is not None  # the parent keeps its own


_FORK_SCRIPT = textwrap.dedent(
    """
    import os, sys, threading
    from rag_app import tracing

    release = threading.Event()

    class FileExporter:
        def export(self, spans):
            release.wait(10)  # keep the first batch in flight so the rest stays queued
            with open(sys.argv[1], "a") as f:
                f.write(f"{os.getpid()} {len(spans)}\\n")

    tracing.configure(FileExporter(), background=True)
    for _ in range(5):
        with tracing.span("request"):
            pass
    pid = os.fork()
    if pid == 0:  # child: a normal exit runs atexit
        ok = tracing._configured is False and tracing._pipeline is None
        sys.exit(0 if ok else 3)
    _, status = os.waitpid(pid, 0)
    print(pid, os.waitstatus_to_exitcode(status), flush=True)
    release.set()
    """
)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX only")
def test_a_forked_child_drops_the_parents_exit_flush(tmp_path: Path) -> None:
    """DA-16-T-4: real fork with the BACKGROUND pipeline and a child ``sys.exit`` (atexit runs):
    the child must not drain the parent's copied queue (duplicate export); the parent still
    exports every trace exactly once."""
    out = tmp_path / "exports.txt"
    env = {**os.environ, "PYTHONPATH": str(BACKEND_SRC)}
    result = subprocess.run(
        [sys.executable, "-c", _FORK_SCRIPT, str(out)],
        env=env,
        timeout=60,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr[-500:]
    child_pid, child_code = result.stdout.split()
    assert child_code == "0"
    lines = [line.split() for line in out.read_text().splitlines()]
    assert all(pid != child_pid for pid, _ in lines), "the child exported the parent's traces"
    assert sum(int(n) for _, n in lines) == 5


_HANG_SCRIPT = textwrap.dedent(
    """
    import sys, time
    from rag_app import tracing

    class HangingExporter:  # a black-holed collector: every POST hangs far past the deadline
        def export(self, spans):
            time.sleep(120)

    tracing._Pipeline.FLUSH_DEADLINE_S = float(sys.argv[1])
    tracing.configure(HangingExporter(), background=True)
    for _ in range(tracing._Pipeline.QUEUE_MAX):  # a full queue
        with tracing.span("request"):
            pass
    print("started", flush=True)
    """
)


def test_the_exit_flush_has_one_total_deadline_even_with_a_hanging_collector() -> None:
    """DA-16-T-1: full queue + every export hanging -> the process still exits right after the
    deadline (before: one POST per remaining batch, each up to the HTTP timeout, ~minutes)."""
    deadline = 1.0
    env = {**os.environ, "PYTHONPATH": str(BACKEND_SRC)}
    proc = subprocess.Popen(
        [sys.executable, "-c", _HANG_SCRIPT, str(deadline)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    try:
        assert proc.stdout.readline().strip() == "started"  # imports done: time only the exit
        start = time.monotonic()
        _, stderr = proc.communicate(timeout=60)
        elapsed = time.monotonic() - start
    finally:
        proc.kill()
    assert proc.returncode == 0, stderr[-500:]
    assert elapsed < deadline + 3.0, elapsed
    assert "exit flush deadline" in stderr
    assert tracing._Pipeline.FLUSH_DEADLINE_S < 10  # inside docker's default stop grace


# --- ids, context propagation, clock -------------------------------------------------------


def test_ids_are_lowercase_hex_of_the_otlp_length_and_never_all_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    values = iter(["0" * 32, "0" * 16])
    real = tracing.secrets.token_hex
    monkeypatch.setattr(tracing.secrets, "token_hex", lambda n: next(values, None) or real(n))
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)
    with tracing.span("request"):
        pass
    (root,) = exporter.spans
    assert len(root.trace_id) == 32 and len(root.span_id) == 16
    assert int(root.trace_id, 16) != 0 and int(root.span_id, 16) != 0
    assert root.trace_id == root.trace_id.lower()


def test_spans_in_asyncio_tasks_attach_to_the_parent() -> None:
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)

    async def stage() -> None:
        with tracing.span("retrieval"):
            await asyncio.sleep(0)

    async def main() -> None:
        await asyncio.gather(stage(), stage())

    with tracing.span("request"):
        asyncio.run(main())
    *children, root = exporter.spans
    assert [c.parent_span_id for c in children] == [root.span_id, root.span_id]
    assert {s.trace_id for s in exporter.spans} == {root.trace_id}


def test_threads_attach_when_the_context_is_copied() -> None:
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)

    def work() -> None:
        with tracing.span("rerank"):
            pass

    with tracing.span("request"), ThreadPoolExecutor(max_workers=1) as pool:
        pool.submit(contextvars.copy_context().run, work).result()
        pool.submit(work).result()  # no context copy: becomes its own root (documented)
    # The orphan is its own root, so it is exported first; then the request trace.
    orphan, copied, root = exporter.spans
    assert copied.parent_span_id == root.span_id and copied.trace_id == root.trace_id
    assert orphan.parent_span_id is None and orphan.trace_id != root.trace_id


def test_durations_use_the_monotonic_clock_not_wall_clock_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _SteppingClock:
        """Wall clock jumps back one hour on every read; the monotonic clock is real."""

        def __init__(self) -> None:
            self.wall = 10_000 * 10**9

        def time_ns(self) -> int:
            self.wall -= 3600 * 10**9
            return self.wall

        perf_counter_ns = staticmethod(time.perf_counter_ns)
        time = staticmethod(time.time)

    monkeypatch.setattr(tracing, "time", _SteppingClock())
    exporter = tracing.InMemoryExporter()
    tracing.configure(exporter)
    with tracing.span("request"):
        time.sleep(0.02)
    (root,) = exporter.spans
    assert 0.015e9 <= root.end_ns - root.start_ns < 1e9


def test_a_span_start_failure_never_breaks_the_block(monkeypatch: pytest.MonkeyPatch) -> None:
    tracing.configure(tracing.InMemoryExporter())

    def boom(*_a: object, **_k: object) -> None:
        raise RuntimeError("x")

    monkeypatch.setattr(tracing, "_start", boom)
    ran = False
    with tracing.span("request"):
        ran = True
    assert ran
