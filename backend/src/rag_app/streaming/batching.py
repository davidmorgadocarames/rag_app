"""~50 ms token batching (T15.13.1): coalesces frequent token deltas into fewer SSE events
without changing what text the client eventually sees -- the UI still renders append-only,
just in slightly larger chunks, bounding the SSE event rate (and this feature's own
EventStore row rate) regardless of how fast the LLM streams individual deltas.

Pure and clock-injectable (no sleeping, no background thread): the caller (``rag_app.
streaming.runner``) decides when to check the clock -- once per pipeline event, the same
granularity it already needs for the cancel-flag check -- so this class never needs its own
timer thread.
"""

from __future__ import annotations

import time
from collections.abc import Callable

DEFAULT_BATCH_SECONDS = 0.05


class TokenBatcher:
    """Buffers text added via :meth:`add`; returns a batch once ``interval_seconds`` have
    elapsed since the last flush (time-based, not size-based -- a slow trickle of single
    characters still gets flushed on a steady ~50 ms cadence, not held forever waiting for
    a size threshold that may never arrive). :meth:`flush` force-releases whatever remains
    (end of stream, a stage boundary, cancellation) -- the LAST thing a caller does with any
    batcher, so no buffered text is ever silently lost."""

    def __init__(
        self,
        *,
        interval_seconds: float = DEFAULT_BATCH_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._interval = interval_seconds
        self._clock = clock
        self._buffer = ""
        self._last_flush = clock()

    def add(self, text: str) -> str | None:
        """Appends ``text`` to the buffer; returns the batch to emit now, or ``None`` to
        keep buffering (nothing to flush yet, or the interval has not elapsed)."""
        self._buffer += text
        now = self._clock()
        if now - self._last_flush >= self._interval:
            return self._drain(now)
        return None

    def flush(self) -> str | None:
        """Force-flushes whatever is buffered, ignoring the interval. ``None`` when the
        buffer is already empty (nothing to do)."""
        if not self._buffer:
            return None
        return self._drain(self._clock())

    def _drain(self, now: float) -> str | None:
        self._last_flush = now
        if not self._buffer:
            return None
        batch, self._buffer = self._buffer, ""
        return batch
