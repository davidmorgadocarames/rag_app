"""Timing check for the ``erasure-scale`` gate step (T11.2b.7, ``rag_app.devtools.erasure_scale``).

Unit tests (no database, no child API process) for ``_erasure_timing``, the pure function
the full scale run (100,000 messages, concurrent load, a throwaway database) uses to decide
pass/fail. See that function's own docstring for why it exists and for both changes it makes
from the old single check: excluding each request's own COMMIT flush (host disk latency, not
erasure work) AND using the median, not the max, over the batch (one noisy sample's own
baseline cost under concurrent load is not a regression either -- confirmed by a real
``gate.sh --only erasure-scale`` run where no flush stalled at all, yet a max-based check
still failed by a few ms).

A follow-up fix (``--big-users`` raised from 3 to 10, plus a secondary tail rule) closes a
pre-existing gap: at N=3 the median only reflects a regression that hits at least 2 of the 3
sampled users, so a regression affecting a minority of erasures could pass the median almost
every run. The tests below cover both changes together (they are coupled -- the tail rule
would collapse to a max-based check at the old, smaller N): a deterministic ~30%-of-requests
slowdown is caught, a uniform slowdown still fails, normal noise passes, and the N-boundary/
exclusion edge cases (exactly 1 vs 2 tail samples, flush-stall exclusion, N=1, empty).
"""

from __future__ import annotations

import statistics

from rag_app.devtools.erasure_scale import (
    FLUSH_STALL_MS,
    REQUEST_LIMIT_MS,
    TAIL_LIMIT_MS,
    TAIL_MULTIPLIER,
    _erasure_timing,
)


def _scale_sample(ms: float, commit_ms: float) -> dict[str, float]:
    return {"ms": ms, "commit_ms": commit_ms}


def test_a_real_erasure_slowdown_still_fails() -> None:
    # 3 samples, erasure work alone (ms - commit_ms) at 2x the limit; a normal commit.
    fast_commit = 5.0
    samples = [_scale_sample(2 * REQUEST_LIMIT_MS + fast_commit, fast_commit)] * 3
    timing = _erasure_timing(samples)
    assert timing["median_outside_flush_ms"] >= REQUEST_LIMIT_MS
    assert timing["flush_outliers"] == []


def test_a_slow_flush_with_normal_erasure_work_passes_but_is_reported() -> None:
    """Reproduces the flush-stall half of the real flake at its default ``--big-users 3``:
    with 3 samples, a stall on 2 of them (not just 1) is what tips the OLD check's median
    over 200 ms -- the exact formula confirmed read-only against the base commit
    (``git show <base_sha>:backend/src/rag_app/devtools/erasure_scale.py``): ``median_ms =
    statistics.median([s["ms"] for s in samples]); median_ms < REQUEST_LIMIT_MS``. Two stalls
    out of 3 is not a rare tail event for a host where "a single flush... occasionally
    stalls" (module docstring) -- it is the documented cause of part of the ~2/7 failure rate
    this block was opened to fix."""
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
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS  # NEW check: PASS
    assert timing["flush_outliers"] == [1, 2]  # reported, never failed on
    assert all(c > FLUSH_STALL_MS for c in (900.0, 850.0))
    # informational only: the full round trip stays visible for diagnosis.
    assert timing["max_round_trip_ms"] >= erasure_work + 900.0


def test_one_noisy_sample_with_no_flush_stall_passes_under_the_median() -> None:
    """Reproduces the OTHER half of the real flake, found running ``gate.sh --only
    erasure-scale`` for real while building this fix: no COMMIT stalled at all (all three
    under 17 ms, far below ``FLUSH_STALL_MS``), yet one sample's own round trip was close
    enough to the 200 ms limit (the test's own concurrent load -- 8 workers, each doing an
    argon2 login -- competing with the co-located Postgres for CPU, per ``LISTINGS_PER_LOGIN``'s
    own comment) that subtracting only the flush and still taking the MAX across the batch
    failed by a few ms. The real numbers from that run (ms, commit_ms): (158.1, 15.8),
    (217.6, 16.9), (200.1, 11.3) -- reproduced here with the same shape."""
    samples = [
        _scale_sample(158.1, 15.8),
        _scale_sample(217.6, 16.9),
        _scale_sample(200.1, 11.3),
    ]
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == []  # no flush stalled -- not what tipped it
    assert timing["max_outside_flush_ms"] > REQUEST_LIMIT_MS  # a max-based check still fails
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS  # the median check passes


def test_one_outlier_among_otherwise_fast_commits() -> None:
    samples = [
        _scale_sample(30.0, 5.0),
        _scale_sample(30.0, 6.0),
        _scale_sample(30.0 + 400.0, 400.0),
    ]
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == [3]
    assert timing["median_outside_flush_ms"] == 25.0  # [25.0, 24.0, 30.0], median 25.0
    assert timing["max_outside_flush_ms"] == 30.0


def test_every_commit_in_the_batch_is_a_slow_flush() -> None:
    samples = [_scale_sample(20.0 + 500.0, 500.0) for _ in range(5)]
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == [1, 2, 3, 4, 5]
    assert timing["median_outside_flush_ms"] == 20.0
    assert timing["max_outside_flush_ms"] == 20.0


def test_empty_dataset_does_not_raise() -> None:
    timing = _erasure_timing([])
    assert timing == {
        "outside_flush": [],
        "flush_outliers": [],
        "tail_outliers": [],
        "tail_count": 0,
        "median_round_trip_ms": 0.0,
        "max_round_trip_ms": 0.0,
        "median_outside_flush_ms": 0.0,
        "max_outside_flush_ms": 0.0,
    }


def test_a_single_sample_n_equals_one() -> None:
    timing = _erasure_timing([_scale_sample(50.0, 10.0)])
    assert timing["median_outside_flush_ms"] == 40.0
    assert timing["max_outside_flush_ms"] == 40.0
    assert timing["median_round_trip_ms"] == 50.0
    assert timing["flush_outliers"] == []
    assert timing["tail_outliers"] == []
    assert timing["tail_count"] == 0


# --- secondary tail rule (alongside the median, never replacing it) ---------------------


def test_a_partial_30_percent_regression_is_caught_by_the_tail_rule_at_the_new_n() -> None:
    """DA-erasure-scale-flake-1's own worked example (same block file as this fix): a
    regression hitting only ~30% of erasures (e.g. a missing index making a minority of
    erasures 5x slower) passed the OLD N=3 median check in ~4 of 5 runs (P(>= 2 of 3 hit)
    ~= 21.6%). At the new, larger sample (10 big users), 3 of 10 (30%) at 5x the limit still
    PASS the median (7 of 10 are normal, so the median sits on a normal sample) -- but the
    tail rule (at most 1 sample's erasure work over 1.5x the limit) FAILS, because 3 > 1. The
    median alone would have missed this regression at the new N too; the tail rule is what
    catches it."""
    fast_commit = 5.0
    slow = _scale_sample(5 * REQUEST_LIMIT_MS + fast_commit, fast_commit)
    normal = _scale_sample(20.0 + fast_commit, fast_commit)
    samples = [slow] * 3 + [normal] * 7
    timing = _erasure_timing(samples)
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS  # median alone: still PASSES
    assert timing["tail_count"] == 3
    assert timing["tail_count"] > 1  # tail rule: FAILS -- this is the gap it closes


def test_a_uniform_slowdown_at_the_new_n_still_fails_both_rules() -> None:
    """No regression in the existing median coverage: a uniform slowdown across every sample
    still fails the median (as it always did) AND the new tail rule (every sample is over the
    tail bound too)."""
    fast_commit = 5.0
    samples = [_scale_sample(2 * REQUEST_LIMIT_MS + fast_commit, fast_commit)] * 10
    timing = _erasure_timing(samples)
    assert timing["median_outside_flush_ms"] >= REQUEST_LIMIT_MS
    assert timing["tail_count"] == 10
    assert timing["tail_count"] > 1


def test_normal_noise_at_the_new_n_passes_both_rules() -> None:
    """10 samples of realistic concurrent-load noise (a few close to, but under, the limit;
    none anywhere near the 1.5x tail bound) -- the same noise shape the median fix was built
    to tolerate, now at the new sample size, passes both rules."""
    samples = [
        _scale_sample(158.1, 15.8),
        _scale_sample(217.6, 16.9),
        _scale_sample(200.1, 11.3),
        _scale_sample(40.0, 5.0),
        _scale_sample(55.0, 6.0),
        _scale_sample(45.0, 4.0),
        _scale_sample(60.0, 7.0),
        _scale_sample(50.0, 5.0),
        _scale_sample(48.0, 6.0),
        _scale_sample(52.0, 5.0),
    ]
    timing = _erasure_timing(samples)
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS
    assert timing["tail_count"] == 0


def test_exactly_one_sample_over_the_tail_bound_passes_the_tail_rule() -> None:
    """The rule's own stated tolerance: AT MOST 1 sample over 1.5x the limit still passes."""
    fast_commit = 5.0
    samples = [_scale_sample(20.0 + fast_commit, fast_commit)] * 9 + [
        _scale_sample(TAIL_LIMIT_MS + fast_commit + 1.0, fast_commit)
    ]
    timing = _erasure_timing(samples)
    assert timing["tail_count"] == 1
    assert (timing["tail_count"] <= 1) is True  # the rule itself: PASS
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS


def test_exactly_two_samples_over_the_tail_bound_fails_the_tail_rule() -> None:
    fast_commit = 5.0
    samples = [_scale_sample(20.0 + fast_commit, fast_commit)] * 8 + [
        _scale_sample(TAIL_LIMIT_MS + fast_commit + 1.0, fast_commit)
    ] * 2
    timing = _erasure_timing(samples)
    assert timing["tail_count"] == 2
    assert (timing["tail_count"] <= 1) is False  # the rule itself: FAIL
    assert timing["median_outside_flush_ms"] < REQUEST_LIMIT_MS  # median unaffected: still PASS


def test_a_flush_stall_sample_is_excluded_from_the_tail_rule_too() -> None:
    """The tail rule is computed from ``outside_flush`` -- the SAME values the median already
    excludes the COMMIT flush from -- so a single host-disk flush stall (reported as a flush
    outlier, never failed on) must not also count toward the tail rule just because its own
    round trip happens to be large."""
    samples = [_scale_sample(20.0 + 900.0, 900.0)] + [_scale_sample(20.0 + 5.0, 5.0)] * 9
    timing = _erasure_timing(samples)
    assert timing["flush_outliers"] == [1]
    assert timing["tail_outliers"] == []
    assert timing["tail_count"] == 0


def test_tail_limit_is_one_and_a_half_times_the_request_limit() -> None:
    assert TAIL_MULTIPLIER == 1.5
    assert TAIL_LIMIT_MS == REQUEST_LIMIT_MS * 1.5


def test_a_missing_commit_sentinel_is_treated_as_zero_not_a_negative_duration() -> None:
    """``commit_ms`` defaults to ``-1.0`` (the server's own sentinel, never observed) -- clock
    jitter or a request that never reached the COMMIT must not turn into a negative "erasure
    work" duration, and must never be flagged as a flush outlier."""
    timing = _erasure_timing([_scale_sample(50.0, -1.0)])
    assert timing["outside_flush"] == [50.0]
    assert timing["flush_outliers"] == []
