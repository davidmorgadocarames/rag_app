"""Timing check for the ``erasure-scale`` gate step (T11.2b.7, ``rag_app.devtools.erasure_scale``).

Unit tests (no database, no child API process) for ``_erasure_timing``, the pure function
the full scale run (100,000 messages, concurrent load, a throwaway database) uses to decide
pass/fail. See that function's own docstring for why it exists: the step used to fail ~2/7
runs at its 200 ms boundary because its only check measured the full round trip of an erasure
request (erasure work *and* the WAL flush of its own COMMIT), and a single Docker-volume
flush on the gate host occasionally stalls 0.3-0.9 s for ANY commit, erasure or not.
"""

from __future__ import annotations

import statistics

from rag_app.devtools.erasure_scale import FLUSH_STALL_MS, REQUEST_LIMIT_MS, _erasure_timing


def _scale_sample(ms: float, commit_ms: float) -> dict[str, float]:
    return {"ms": ms, "commit_ms": commit_ms}


def test_a_real_erasure_slowdown_still_fails() -> None:
    # 3 samples, erasure work alone (ms - commit_ms) at 2x the limit; a normal commit.
    fast_commit = 5.0
    samples = [_scale_sample(2 * REQUEST_LIMIT_MS + fast_commit, fast_commit)] * 3
    timing = _erasure_timing(samples)
    assert timing["max_outside_flush_ms"] >= REQUEST_LIMIT_MS
    assert timing["flush_outliers"] == []


def test_a_slow_flush_with_normal_erasure_work_passes_but_is_reported() -> None:
    """Reproduces the real flake at its default ``--big-users 3``: with 3 samples, a stall on
    2 of them (not just 1) is what tips the OLD check's median over 200 ms -- the exact
    formula confirmed read-only against the base commit
    (``git show <base_sha>:backend/src/rag_app/devtools/erasure_scale.py``): ``median_ms =
    statistics.median([s["ms"] for s in samples]); median_ms < REQUEST_LIMIT_MS``. Two stalls
    out of 3 is not a rare tail event for a host where "a single flush... occasionally
    stalls" (module docstring) -- it is the documented cause of the ~2/7 failure rate this
    block was opened to fix."""
    # host disk stalls straight out of the module docstring's own observed range, on 2 of 3
    # samples; erasure work itself (ms - commit_ms) is a normal 20 ms on all three.
    erasure_work = 20.0
    samples = [
        _scale_sample(erasure_work + 900.0, 900.0),
        _scale_sample(erasure_work + 850.0, 850.0),
        _scale_sample(erasure_work + 6.0, 6.0),
    ]

    old_round_trips = [s["ms"] for s in samples]
    old_check_passed = statistics.median(old_round_trips) < REQUEST_LIMIT_MS
    assert not old_check_passed, "sanity: this data must reproduce the OLD flaky FAIL"

    timing = _erasure_timing(samples)
    assert timing["max_outside_flush_ms"] < REQUEST_LIMIT_MS  # NEW check: PASS
    assert timing["flush_outliers"] == [1, 2]  # reported, never failed on
    assert all(c > FLUSH_STALL_MS for c in (900.0, 850.0))
    # informational only: the full round trip stays visible for diagnosis.
    assert timing["max_round_trip_ms"] >= erasure_work + 900.0


def test_one_outlier_among_otherwise_fast_commits() -> None:
    samples = [
        _scale_sample(30.0, 5.0),
        _scale_sample(30.0, 6.0),
        _scale_sample(30.0 + 400.0, 400.0),
    ]
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == [3]
    assert timing["max_outside_flush_ms"] == 30.0


def test_every_commit_in_the_batch_is_a_slow_flush() -> None:
    samples = [_scale_sample(20.0 + 500.0, 500.0) for _ in range(5)]
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == [1, 2, 3, 4, 5]
    assert timing["max_outside_flush_ms"] == 20.0


def test_empty_dataset_does_not_raise() -> None:
    timing = _erasure_timing([])
    assert timing == {
        "outside_flush": [],
        "flush_outliers": [],
        "median_round_trip_ms": 0.0,
        "max_round_trip_ms": 0.0,
        "max_outside_flush_ms": 0.0,
    }


def test_a_single_sample_n_equals_one() -> None:
    timing = _erasure_timing([_scale_sample(50.0, 10.0)])
    assert timing["max_outside_flush_ms"] == 40.0
    assert timing["median_round_trip_ms"] == 50.0
    assert timing["flush_outliers"] == []


def test_a_missing_commit_sentinel_is_treated_as_zero_not_a_negative_duration() -> None:
    """``commit_ms`` defaults to ``-1.0`` (the server's own sentinel, never observed) -- clock
    jitter or a request that never reached the COMMIT must not turn into a negative "erasure
    work" duration, and must never be flagged as a flush outlier."""
    timing = _erasure_timing([_scale_sample(50.0, -1.0)])
    assert timing["outside_flush"] == [50.0]
    assert timing["flush_outliers"] == []
