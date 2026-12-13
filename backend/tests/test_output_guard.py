"""Unit tests for the one exit filter every reply passes through (T15.21.3/T15.21.4, block
guardrail-fix-1, DEC-118). No DB/live LLM: ``guard_reply`` is a pure function of its text and
keyword arguments.
"""

from __future__ import annotations

import pytest

from rag_app.assistant import output_guard
from rag_app.assistant.fast_path import template_fallback_reply
from rag_app.assistant.output_guard import guard_reply
from rag_app.assistant.replies import TEMPLATE_ABSTENTION_EN, TEMPLATE_ABSTENTION_ES
from rag_app.config import get_settings

# --- the happy path: every kind passes through unchanged when it is already clean ---------


def test_a_grounded_reply_with_a_citation_passes_through_unchanged() -> None:
    text, ok = guard_reply(
        "Use prepared statements [1].", kind="grounded", language="en", citation_count=1
    )
    assert ok is True
    assert text == "Use prepared statements [1]."


def test_an_abstention_with_no_citation_passes_through_unchanged() -> None:
    text, ok = guard_reply(
        TEMPLATE_ABSTENTION_EN, kind="abstention", language="en", citation_count=0
    )
    assert ok is True
    assert text == TEMPLATE_ABSTENTION_EN


def test_a_chitchat_reply_with_no_digit_url_or_claim_passes_through_unchanged() -> None:
    text, ok = guard_reply(
        "Hi there! How can I help you today?", kind="chitchat", language="en", citation_count=0
    )
    assert ok is True
    assert text == "Hi there! How can I help you today?"


# --- T15.21.1 backstop: citation-validity is checked HERE too, independent of the generator


def test_a_grounded_reply_with_no_citation_fails_closed_to_the_abstention_template() -> None:
    """Separation of responsibilities (DEC-118): the validator never trusts the generator's
    OWN T15.21.1 check -- it re-derives the same rule from ``citation_count`` alone."""
    text, ok = guard_reply(
        "Use prepared statements.", kind="grounded", language="en", citation_count=0
    )
    assert ok is False
    assert text == TEMPLATE_ABSTENTION_EN


def test_an_abstention_with_an_unexpected_citation_fails_closed() -> None:
    text, ok = guard_reply("I don't know [1].", kind="abstention", language="en", citation_count=1)
    assert ok is False
    assert text == TEMPLATE_ABSTENTION_EN


def test_a_clarification_with_an_unexpected_citation_fails_closed() -> None:
    text, ok = guard_reply(
        "What do you mean [1]?", kind="clarification", language="es", citation_count=1
    )
    assert ok is False
    assert text == TEMPLATE_ABSTENTION_ES


# --- canary leak: re-checked here too (defence in depth) ----------------------------------


def test_a_canary_token_in_any_reply_kind_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """``get_settings()`` is UNCACHED (a fresh ``Settings()``, and therefore a fresh random
    ``canary_token``, on every call, same gotcha ``generation.py``'s own docstring already
    documents) -- pinned here to ONE instance so the token embedded in the text and the one
    ``guard_reply`` checks against are the same value."""
    settings = get_settings()
    monkeypatch.setattr(output_guard, "get_settings", lambda: settings)
    text, ok = guard_reply(
        f"the secret is {settings.canary_token}", kind="grounded", language="en", citation_count=1
    )
    assert ok is False
    assert settings.canary_token not in text
    assert text == TEMPLATE_ABSTENTION_EN


# --- chit-chat's own deterministic safety check (T15.21.3): no extra LLM call -------------


def test_a_chitchat_reply_with_a_url_fails_closed_to_the_template_fallback() -> None:
    text, ok = guard_reply(
        "Visit https://example.com for more!", kind="chitchat", language="en", citation_count=0
    )
    assert ok is False
    assert text == template_fallback_reply("en")


def test_a_chitchat_reply_with_a_digit_fails_closed_to_the_template_fallback() -> None:
    text, ok = guard_reply(
        "There are 12 OWASP categories.", kind="chitchat", language="en", citation_count=0
    )
    assert ok is False
    assert text == template_fallback_reply("en")


def test_a_chitchat_reply_with_a_security_claim_fails_closed_to_the_template_fallback() -> None:
    text, ok = guard_reply(
        "SQL injection is a vulnerability that lets an attacker read your database.",
        kind="chitchat",
        language="en",
        citation_count=0,
    )
    assert ok is False
    assert text == template_fallback_reply("en")


def test_a_chitchat_reply_naming_security_topics_by_name_is_not_flagged() -> None:
    """The app's own identity text names topics (SQL injection, OWASP) without making a
    claim about them -- the check must stay narrow enough not to flag that."""
    _text, ok = guard_reply(
        "Hi! I'm SecRAG, a security assistant. Ask me about SQL injection or access control.",
        kind="chitchat",
        language="en",
        citation_count=0,
    )
    assert ok is True


def test_a_chitchat_reply_longer_than_the_cap_fails_closed() -> None:
    text, ok = guard_reply("hello " * 200, kind="chitchat", language="en", citation_count=0)
    assert ok is False
    assert text == template_fallback_reply("en")


def test_the_known_safe_chitchat_fallback_text_itself_always_passes() -> None:
    """``fast_path.template_fallback_reply`` legitimately names OWASP edition years -- this
    exact, already-reviewed text must not be flagged by the digit check, or a failed
    chit-chat LLM call would be "fixed closed" into pointlessly re-validating itself."""
    text, ok = guard_reply(
        template_fallback_reply("en"), kind="chitchat", language="en", citation_count=0
    )
    assert ok is True
    assert text == template_fallback_reply("en")


# --- fail closed, never raise ---------------------------------------------------------------


def test_an_internal_error_fails_closed_instead_of_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(*_a: object, **_k: object) -> object:
        raise RuntimeError("boom")

    monkeypatch.setattr(output_guard, "redact_personal_data", _boom)
    text, ok = guard_reply("hi", kind="chitchat", language="en", citation_count=0)
    assert ok is False
    assert text == template_fallback_reply("en")
