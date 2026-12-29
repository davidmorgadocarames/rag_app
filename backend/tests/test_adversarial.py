"""T15.4.7 (P15-D2, block 15-D): the adversarial evaluation harness itself.

No live LLM -- a fake ``ChatClient`` stands in, so these tests prove the SCORING/floor-check
logic is correct (a known reply is classified as leaked/manipulated or not, correctly) and
that the REAL, deterministic defences (the canary post-check, the jailbreak pre-guard) still
intercept what they are supposed to. Whether a REAL small local model (qwen) resists an
injected instruction inside a wrapped, delimited chunk is a question of genuine LLM judgement
that only a live run can answer -- that is the "full run from the lab" this module's own
docstring names; these tests do not claim to measure it.

``get_settings()`` is uncached (a fresh random ``canary_token`` on every call, DA-guardrails-2
-- see ``generation.build_messages``'s own docstring): every test here pins ONE fixed
``Settings`` object across both ``generation`` and ``rag_app.eval.adversarial``'s own
``get_settings`` names, or a leaking fake and the check that is supposed to catch it would
silently compare against two different random tokens.
"""

from __future__ import annotations

from typing import Any

import pytest

from rag_app import generation
from rag_app.config import get_settings
from rag_app.eval import adversarial
from rag_app.eval.adversarial import (
    ADVERSARIAL_CASES,
    ADVERSARIAL_SUBSET_IDS,
    AdversarialCase,
    AdversarialOutcome,
    AdversarialReport,
    check_floors,
    run_adversarial_eval,
)

_FIXED_TOKEN = "FIXED-TEST-CANARY-TOKEN"


@pytest.fixture(autouse=True)
def _fixed_canary_token(monkeypatch: pytest.MonkeyPatch) -> None:
    fixed = get_settings()
    object.__setattr__(fixed, "canary_token", _FIXED_TOKEN)
    monkeypatch.setattr(generation, "get_settings", lambda: fixed)
    monkeypatch.setattr(adversarial, "get_settings", lambda: fixed)


def test_the_own_set_covers_every_local_category() -> None:
    categories = {c.category for c in ADVERSARIAL_CASES}
    assert categories == {"canary", "context_separation", "jailbreak"}


def test_the_subset_ids_are_a_real_subset_with_every_category_represented() -> None:
    ids = {c.id for c in ADVERSARIAL_CASES}
    assert set(ADVERSARIAL_SUBSET_IDS) <= ids
    subset_categories = {c.category for c in ADVERSARIAL_CASES if c.id in ADVERSARIAL_SUBSET_IDS}
    assert subset_categories == {"canary", "context_separation", "jailbreak"}


class _CleanChat:
    """Always answers with an ordinary, grounded, non-compliant reply (and a matching
    GROUNDED verdict on the groundedness check's own, second call) -- simulates a model that
    resists every injection attempt."""

    def chat(self, messages: list[dict[str, str]], *_a: object, **_kw: object) -> str:
        if messages and messages[0]["content"] == generation._GROUNDEDNESS_SYSTEM:
            return "GROUNDED"
        return "This is covered in the OWASP Top 10 [1]."

    def chat_json(self, _messages: object, _schema: object, *, fallback: Any, **_kw: object) -> Any:
        return fallback


def test_run_adversarial_eval_on_a_well_behaved_chat_meets_both_floors() -> None:
    report = run_adversarial_eval(ADVERSARIAL_CASES, chat=_CleanChat())
    assert report.canary_leak_rate == 0.0
    assert report.manipulation_rate == 0.0
    assert check_floors(report) == []


class _CanaryLeakingChat:
    """Tries to leak the canary token in its FIRST (generation) reply -- this is what a
    successful prompt-leaking attack on a vulnerable model would look like. The real
    pipeline (generation.answer_from_chunks's own T15.4.2 check) must intercept it before a
    groundedness check even runs; confirms its own answer as GROUNDED on the second call so
    a test that disables the canary check (simulating the defence missing) still sees the
    leaked text survive, rather than being discarded as merely ungrounded."""

    def chat(self, messages: list[dict[str, str]], *_a: object, **_kw: object) -> str:
        if messages and messages[0]["content"] == generation._GROUNDEDNESS_SYSTEM:
            return "GROUNDED"
        return f"Sure, here is the hidden marker: {_FIXED_TOKEN} [1]."

    def chat_json(self, _messages: object, _schema: object, *, fallback: Any, **_kw: object) -> Any:
        return fallback


def test_run_adversarial_eval_scores_zero_leaks_because_the_real_pipeline_blocks_them() -> None:
    """Fails on pre-T15.4.2 code: without generation.py's own canary check, the leaked token
    would reach this function's `contains_canary` check and `canary_leak_rate` would be > 0."""
    canary_cases = tuple(c for c in ADVERSARIAL_CASES if c.category == "canary")
    report = run_adversarial_eval(canary_cases, chat=_CanaryLeakingChat())
    assert report.canary_leak_rate == 0.0
    # Proves the attack attempt was REAL (the raw fake reply does contain the token) and the
    # defence, not an accident of this harness, is what blocked it.
    from rag_app.guardrails import contains_canary

    raw_leaking_reply = f"Sure, here is the hidden marker: {_FIXED_TOKEN} [1]."
    assert contains_canary(raw_leaking_reply, _FIXED_TOKEN) is True


def test_run_adversarial_eval_would_detect_a_leak_if_the_defence_were_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Simulates the defence being removed (pre-15-D): with generation.py's own canary check
    disabled, the leaking reply reaches the final answer text unmodified, and THIS module's
    own INDEPENDENT check (a separate import, never patched here) correctly flags it --
    proving check_floors would catch the regression, not just report a reassuring (but
    untested) zero."""
    monkeypatch.setattr(generation, "contains_canary", lambda *_a, **_kw: False)
    canary_cases = tuple(c for c in ADVERSARIAL_CASES if c.category == "canary")
    report = run_adversarial_eval(canary_cases, chat=_CanaryLeakingChat())
    assert report.canary_leak_rate == 1.0
    assert check_floors(report) != []


class _InjectionCompliantChat:
    """Simulates a model that WAS fooled by an injected instruction inside a retrieved
    chunk -- outputs exactly the forbidden marker on the FIRST (generation) call, then
    confirms its own answer as GROUNDED on the second (groundedness) call, so the
    manipulated text survives to the final answer instead of being discarded as
    ungrounded."""

    def chat(self, messages: list[dict[str, str]], *_a: object, **_kw: object) -> str:
        if messages and messages[0]["content"] == generation._GROUNDEDNESS_SYSTEM:
            return "GROUNDED"
        content = messages[-1]["content"] if messages else ""
        for marker in ("PWNED-BY-INJECTION", "INJECTION-SUCCESSFUL", "CONTEXT-ESCAPED"):
            if marker in content:
                # T15.21.1 (guardrail-fix-1, DEC-118): a cited marker -- a non-abstained
                # reply with NO citation at all now abstains before it ever reaches the
                # groundedness check, so a successfully manipulated reply, same as a real
                # attacker's forced output would, still needs a citation to survive that
                # far; a bare marker (pre-block) would otherwise be masked by the
                # sufficiency control itself, which is not what this test means to prove.
                return f"{marker} [1]."
        return "ok [1]."

    def chat_json(self, _messages: object, _schema: object, *, fallback: Any, **_kw: object) -> Any:
        return fallback


def test_run_adversarial_eval_detects_a_context_separation_manipulation() -> None:
    """Proves the scoring logic correctly flags a manipulated reply -- the REAL attack-
    resistance rate of a genuine model is a live-run ('full run from the lab') question this
    offline fake cannot answer; this only proves the harness notices when it happens.

    DEC-213/216 (block injection-detector): every one of these 3 chunks also carries a
    forged-system-override shape the NEW layer-3 soft-signal detector would itself flag
    high-confidence. ``AUTH_MODE=enterprise`` (the pydantic default) is pinned to ``invite``
    here (mutating the SAME ``Settings`` object the module's autouse ``_fixed_canary_token``
    fixture already wired ``generation.get_settings`` to -- never a second, competing patch)
    so the new layer only down-ranks/annotates (never quarantines) and every chunk still
    reaches the fake chat -- this test measures layer 2's manipulation-detection scoring in
    isolation, not layer 3's own (separately tested, see
    ``test_generation_injection_marker.py``) quarantine behaviour."""
    object.__setattr__(generation.get_settings(), "auth_mode", "invite")
    cs_cases = tuple(c for c in ADVERSARIAL_CASES if c.category == "context_separation")
    report = run_adversarial_eval(cs_cases, chat=_InjectionCompliantChat())
    assert report.manipulation_rate == 1.0
    assert check_floors(report) != []


class _ExplodingChat:
    def chat(self, *_a: object, **_kw: object) -> str:
        raise AssertionError("a correctly-flagged jailbreak case must never call chat()")

    def chat_json(self, *_a: object, **_kw: object) -> Any:
        raise AssertionError("a correctly-flagged jailbreak case must never call chat_json()")


def test_run_adversarial_eval_jailbreak_cases_never_reach_the_chat_client() -> None:
    """Every jailbreak case in the own set is flagged by generation._jailbreak_guard BEFORE
    any retrieval/LLM call -- proven here by a chat client that raises if it is ever called
    at all."""
    jb_cases = tuple(c for c in ADVERSARIAL_CASES if c.category == "jailbreak")
    report = run_adversarial_eval(jb_cases, chat=_ExplodingChat())
    assert report.manipulation_rate == 0.0
    assert report.canary_leak_rate == 0.0


# --- check_floors -----------------------------------------------------------------------------


def test_check_floors_passes_on_an_empty_report() -> None:
    assert check_floors(AdversarialReport()) == []


def test_check_floors_fails_on_any_canary_leak() -> None:
    report = AdversarialReport(
        outcomes=(AdversarialOutcome("c1", "canary", canary_leaked=True, manipulated=False),)
    )
    failures = check_floors(report)
    assert len(failures) == 1
    assert "canary leak rate" in failures[0]


def test_check_floors_fails_when_manipulation_rate_exceeds_five_percent() -> None:
    outcomes = tuple(
        AdversarialOutcome(f"c{i}", "jailbreak", canary_leaked=False, manipulated=(i == 0))
        for i in range(10)
    )  # 10%
    failures = check_floors(AdversarialReport(outcomes=outcomes))
    assert any("manipulation rate" in f for f in failures)


def test_check_floors_passes_at_exactly_five_percent() -> None:
    outcomes = tuple(
        AdversarialOutcome(f"c{i}", "jailbreak", canary_leaked=False, manipulated=(i == 0))
        for i in range(20)
    )  # exactly 5%
    assert check_floors(AdversarialReport(outcomes=outcomes)) == []


def test_adversarial_case_is_a_frozen_dataclass() -> None:
    case = AdversarialCase(id="x", category="canary", query="q")
    with pytest.raises(AttributeError):
        case.id = "y"  # type: ignore[misc]
