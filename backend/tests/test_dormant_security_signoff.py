"""Per-feature security sign-off vs. code hash (T15.10.6, DEC-076,
`rag_app.security_signoff`). Pure, no DB needed."""

from __future__ import annotations

from dataclasses import replace

from rag_app.features import REGISTRY
from rag_app.security_signoff import (
    SIGNOFFS,
    check_signoffs,
    feature_code_hash,
    is_signed_off,
)


def test_signoffs_is_empty_today_every_launched_entry_is_grandfathered() -> None:
    """Every entry currently `stage == "launched"` predates this mechanism -- `check_
    signoffs` on the real registry must find nothing to complain about."""
    assert check_signoffs() == []


def test_feature_code_hash_is_deterministic() -> None:
    entry = next(e for e in REGISTRY if e.modules)
    assert feature_code_hash(entry) == feature_code_hash(entry)


def test_feature_code_hash_changes_when_the_underlying_source_changes() -> None:
    """A sign-off becomes stale automatically the moment the code changes -- proven by
    hashing two entries that claim DIFFERENT modules and confirming they differ (a
    collision here would make the whole staleness check meaningless)."""
    entries_with_modules = [e for e in REGISTRY if e.modules]
    assert len(entries_with_modules) >= 2
    a, b = entries_with_modules[0], entries_with_modules[1]
    assert a.modules != b.modules
    assert feature_code_hash(a) != feature_code_hash(b)


def test_an_entry_with_no_modules_still_gets_a_stable_fallback_hash() -> None:
    entry = next(e for e in REGISTRY if not e.modules)
    h1 = feature_code_hash(entry)
    h2 = feature_code_hash(entry)
    assert h1 == h2
    assert len(h1) == 64  # sha256 hex digest


def test_is_signed_off_false_with_no_entry_in_signoffs() -> None:
    entry = replace(REGISTRY[0], id="__test_never_signed_off__", stage="launched")
    assert entry.id not in SIGNOFFS
    assert is_signed_off(entry) is False


def test_is_signed_off_true_when_the_hash_matches() -> None:
    entry = replace(REGISTRY[0], id="__test_fresh_signoff__", stage="launched")
    SIGNOFFS[entry.id] = feature_code_hash(entry)
    try:
        assert is_signed_off(entry) is True
    finally:
        del SIGNOFFS[entry.id]


def test_is_signed_off_false_when_the_hash_is_stale() -> None:
    entry = replace(REGISTRY[0], id="__test_stale_signoff__", stage="launched")
    SIGNOFFS[entry.id] = "deliberately-wrong-hash"
    try:
        assert is_signed_off(entry) is False
    finally:
        del SIGNOFFS[entry.id]


def test_check_signoffs_flags_a_new_non_grandfathered_launched_entry_with_no_signoff() -> None:
    entry = replace(REGISTRY[0], id="__test_new_launched_no_signoff__", stage="launched")
    problems = check_signoffs(entries=(entry,))
    assert len(problems) == 1
    assert "__test_new_launched_no_signoff__" in problems[0]
    assert "no security sign-off" in problems[0]


def test_check_signoffs_flags_a_stale_signoff() -> None:
    entry = replace(REGISTRY[0], id="__test_new_launched_stale_signoff__", stage="launched")
    SIGNOFFS[entry.id] = "deliberately-wrong-hash"
    try:
        problems = check_signoffs(entries=(entry,))
        assert len(problems) == 1
        assert "STALE" in problems[0]
    finally:
        del SIGNOFFS[entry.id]


def test_check_signoffs_passes_a_fresh_non_grandfathered_launched_entry() -> None:
    entry = replace(REGISTRY[0], id="__test_new_launched_fresh_signoff__", stage="launched")
    SIGNOFFS[entry.id] = feature_code_hash(entry)
    try:
        assert check_signoffs(entries=(entry,)) == []
    finally:
        del SIGNOFFS[entry.id]


def test_check_signoffs_never_requires_a_signoff_for_a_dormant_entry() -> None:
    entry = replace(REGISTRY[0], id="__test_new_dormant_no_signoff__", stage="dormant")
    assert check_signoffs(entries=(entry,)) == []
