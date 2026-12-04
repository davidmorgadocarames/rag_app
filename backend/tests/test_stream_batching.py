"""TokenBatcher unit tests (T15.13.1, ~50 ms batching) -- a fake, hand-advanced clock, no
real sleeping."""

from __future__ import annotations

from rag_app.streaming.batching import TokenBatcher


class _FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_add_buffers_below_the_interval_and_returns_none() -> None:
    clock = _FakeClock()
    batcher = TokenBatcher(interval_seconds=0.05, clock=clock)
    assert batcher.add("a") is None
    clock.advance(0.01)
    assert batcher.add("b") is None


def test_add_flushes_once_the_interval_elapses() -> None:
    clock = _FakeClock()
    batcher = TokenBatcher(interval_seconds=0.05, clock=clock)
    batcher.add("a")
    clock.advance(0.01)
    batcher.add("b")
    clock.advance(0.05)
    released = batcher.add("c")
    assert released == "abc"


def test_flush_force_releases_whatever_is_buffered() -> None:
    clock = _FakeClock()
    batcher = TokenBatcher(interval_seconds=1.0, clock=clock)
    batcher.add("partial")
    assert batcher.flush() == "partial"


def test_flush_on_an_empty_buffer_returns_none() -> None:
    clock = _FakeClock()
    batcher = TokenBatcher(interval_seconds=0.05, clock=clock)
    assert batcher.flush() is None


def test_nothing_is_ever_lost_across_many_small_adds() -> None:
    clock = _FakeClock()
    batcher = TokenBatcher(interval_seconds=0.05, clock=clock)
    released = ""
    for i in range(200):
        clock.advance(0.001)
        batch = batcher.add(str(i % 10))
        if batch:
            released += batch
    released += batcher.flush() or ""
    assert released == "".join(str(i % 10) for i in range(200))
