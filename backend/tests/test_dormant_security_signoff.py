"""Per-feature security sign-off vs. code hash (T15.10.6, DEC-076,
`rag_app.security_signoff`). Pure, no DB needed."""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from rag_app.features import REGISTRY
from rag_app.security_signoff import (
    SIGNOFFS,
    check_signoffs,
    dormant_gate_report,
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


# --- gaps-sec fix (2026-12-15, DORMANT_FEATURES.md ~140-143) --------------------------------


def test_every_router_tag_entry_now_declares_modules() -> None:
    """A route-only feature (``router_tags`` set) must always name the module(s) backing
    it -- the identity-string fallback is reserved for an entry with NEITHER `router_tags`
    NOR `modules` (no route and no module to hash at all)."""
    offenders = [e.id for e in REGISTRY if e.router_tags and not e.modules]
    assert offenders == []


def test_a_route_only_entrys_hash_is_not_the_stable_identity_fallback() -> None:
    """Fails on the pre-fix registry data: before this fix,
    `identity-registration-verification` (a `router_tags`-only entry) had no `modules`, so
    its hash equalled the SAME stable identity-string hash a genuinely code-free entry gets
    -- a code change to `api.auth` would never have invalidated its sign-off. Now it hashes
    real source instead, so it must differ from that fallback string's hash."""
    import hashlib

    entry = next(e for e in REGISTRY if e.id == "identity-registration-verification")
    assert entry.modules, "the fix: this used to be empty -- DORMANT_FEATURES.md regression"
    fallback_hash = hashlib.sha256(f"{entry.id}:{entry.name}:{entry.phase}".encode()).hexdigest()
    assert feature_code_hash(entry) != fallback_hash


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


# DA-15-dormant-1: `dormant_gate_report` is what `scripts/gate/dormant_check.sh` actually
# calls -- these tests prove the STEP itself (not just the library function) fails on a
# missing/stale sign-off, in EVERY mode, and that today's real, fully-grandfathered
# REGISTRY passes.


def test_dormant_gate_report_fails_warn_mode_on_a_launched_entry_with_no_signoff() -> None:
    entry = replace(REGISTRY[0], id="__test_gate_report_no_signoff__", stage="launched")
    exit_code, messages = dormant_gate_report("--warn", entries=(entry,))
    assert exit_code == 1
    assert any("no security sign-off" in m for m in messages)


def test_dormant_gate_report_fails_warn_mode_on_a_stale_signoff() -> None:
    entry = replace(REGISTRY[0], id="__test_gate_report_stale_signoff__", stage="launched")
    SIGNOFFS[entry.id] = "deliberately-wrong-hash"
    try:
        exit_code, messages = dormant_gate_report("--warn", entries=(entry,))
        assert exit_code == 1
        assert any("STALE" in m for m in messages)
    finally:
        del SIGNOFFS[entry.id]


def test_dormant_gate_report_passes_a_fresh_signoff() -> None:
    entry = replace(REGISTRY[0], id="__test_gate_report_fresh_signoff__", stage="launched")
    SIGNOFFS[entry.id] = feature_code_hash(entry)
    try:
        exit_code, messages = dormant_gate_report("--warn", entries=(entry,))
        assert exit_code == 0
        assert not any("FAIL" in m for m in messages)
    finally:
        del SIGNOFFS[entry.id]


def test_dormant_gate_report_passes_today_s_real_grandfathered_registry() -> None:
    """The real REGISTRY, both modes -- every `stage == "launched"` entry today predates the
    sign-off mechanism (grandfathered), so the step must not fail on sign-offs. `--warn`
    never fails on dormant count either; `--final` only fails if a dormant entry remains,
    which is a separate, already-covered concern (test_dormant_check_sh.py)."""
    exit_code, _ = dormant_gate_report("--warn")
    assert exit_code == 0


def test_dormant_gate_report_does_not_mix_up_dormant_entries_with_signoff_requirement() -> None:
    entry = replace(REGISTRY[0], id="__test_gate_report_dormant__", stage="dormant")
    exit_code, messages = dormant_gate_report("--warn", entries=(entry,))
    assert exit_code == 0
    assert not any("FAIL" in m for m in messages)


# --- launch-signoff-fix: the grandfather list is a literal, not a live computation ----------
#
# Before this fix, `_GRANDFATHERED_IDS` was `frozenset(e.id for e in REGISTRY if e.stage ==
# "launched")`, computed at import time -- so flipping ANY dormant entry's `stage` to
# `"launched"` grandfathered it automatically, and `check_signoffs` never actually asked for
# a sign-off on a real launch. This is the structural proof of that fix, run against the
# REAL dormant answer-cache entry rather than a synthetic id (a synthetic id was already
# covered above, but it was never in the computed grandfather set to begin with -- it would
# never have caught the real bug).


def test_flipping_the_real_dormant_entry_to_launched_needs_a_signoff_today() -> None:
    """Sanity check of `check_signoffs` itself against the real, current `rag-answer-cache`
    entry -- it is not (and must not become) grandfathered. Does not, on its own, prove the
    import-time bug is fixed (see the subprocess proof below for that -- a frozenset that is
    already computed in THIS process cannot be told apart from a frozen literal by patching
    `entries=` alone, only by what happens the moment the module is freshly imported)."""
    dormant_entry = next(e for e in REGISTRY if e.id == "rag-answer-cache")
    assert dormant_entry.stage == "dormant"
    flipped = replace(dormant_entry, stage="launched")
    problems = check_signoffs(entries=(flipped,))
    assert len(problems) == 1
    assert "rag-answer-cache" in problems[0]
    assert "no security sign-off" in problems[0]


def test_a_source_level_flip_of_the_real_dormant_entry_no_longer_self_grandfathers() -> None:
    """The actual bug this fix closes, reproduced in a FRESH process -- the same "stage
    edited in source, then the process restarts" scenario a real deploy hits. A frozenset
    already computed in the current pytest process cannot tell a one-off computation apart
    from a genuinely frozen literal (both are just an immutable set once built); only
    importing the module FRESH, after the flip, can -- same reason `test_dormant_check_sh.py`
    above subprocesses the real script rather than importing it in-process.

    RED on the pre-fix module (`_GRANDFATHERED_IDS` was recomputed from the patched
    `REGISTRY` at import time and silently absorbed the flip -- `check_signoffs` found
    nothing wrong); GREEN now that the literal ignores `REGISTRY`'s contents entirely."""
    code = (
        "import dataclasses\n"
        "from rag_app import features\n"
        "features.REGISTRY = tuple(\n"
        "    dataclasses.replace(e, stage='launched') if e.id == 'rag-answer-cache' else e\n"
        "    for e in features.REGISTRY\n"
        ")\n"
        "from rag_app import security_signoff\n"
        "flipped = next(e for e in features.REGISTRY if e.id == 'rag-answer-cache')\n"
        "problems = security_signoff.check_signoffs(entries=(flipped,))\n"
        "assert len(problems) == 1, problems\n"
        "assert 'rag-answer-cache' in problems[0]\n"
        "assert 'no security sign-off' in problems[0]\n"
        "print('OK')\n"
    )
    repo_root = Path(__file__).resolve().parents[2]
    src = repo_root / "backend" / "src"
    env = {**os.environ, "PYTHONPATH": str(src)}
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, env=env, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout


# DEC-039-style pin (same reasoning as `rag_app.features._DOD_GRANDFATHERED_IDS`): the
# literal may only SHRINK. Closing a grandfathered entry (giving it a real sign-off instead)
# -> remove its id AND lower this number in the same change; raising it is never allowed.
SECURITY_GRANDFATHERED_COUNT = 42


def test_the_grandfather_list_is_frozen_and_only_lists_real_entries() -> None:
    from rag_app.security_signoff import _GRANDFATHERED_IDS

    assert len(_GRANDFATHERED_IDS) == SECURITY_GRANDFATHERED_COUNT, (
        "the security sign-off grandfather list changed size -- it may only shrink (lower"
        " SECURITY_GRANDFATHERED_COUNT with the id you closed); never add a new id to it"
    )
    registry_ids = {entry.id for entry in REGISTRY}
    stale = sorted(_GRANDFATHERED_IDS - registry_ids)
    assert not stale, f"grandfathered ids that are no longer in the registry: {stale}"
    assert "rag-answer-cache" not in _GRANDFATHERED_IDS
