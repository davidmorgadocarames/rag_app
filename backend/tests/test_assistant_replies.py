"""Unit tests for the conversational replies module (T14.3.1/T14.3.3/T14.3.4, block 14-D1;
rewritten by T15.21.2, block guardrail-fix-1, DEC-118).

No DB/live LLM, and -- since T15.21.2 -- no ``ChatClient`` fake either: every reply here is
now a pure, deterministic function of ``language`` (+ ``related_topics`` for the
abstention). Every test below fails on the pre-T15.21.2 code, which required a ``chat``
argument and could call an LLM.
"""

from __future__ import annotations

import pytest

from rag_app.assistant.replies import (
    CLARIFYING_REPLY_EN,
    CLARIFYING_REPLY_ES,
    TEMPLATE_ABSTENTION_EN,
    TEMPLATE_ABSTENTION_ES,
    TEMPLATE_OFFTOPIC_EN,
    TEMPLATE_OFFTOPIC_ES,
    clarifying_reply,
    generate_abstention_reply,
    generate_offtopic_reply,
)

# --- clarifying_reply (T15.21.2): a FIXED question, never the router's own free text ------


def test_clarifying_reply_is_the_fixed_english_template() -> None:
    assert clarifying_reply("en") == CLARIFYING_REPLY_EN


def test_clarifying_reply_is_the_fixed_spanish_template() -> None:
    assert clarifying_reply("es") == CLARIFYING_REPLY_ES


def test_clarifying_reply_ignores_any_other_language_and_defaults_to_english() -> None:
    assert clarifying_reply("fr") == CLARIFYING_REPLY_EN


# --- generate_offtopic_reply (T15.21.2): a FIXED template, no LLM call at all -------------


def test_generate_offtopic_reply_is_the_fixed_english_template() -> None:
    assert generate_offtopic_reply("en") == TEMPLATE_OFFTOPIC_EN


def test_generate_offtopic_reply_is_the_fixed_spanish_template() -> None:
    assert generate_offtopic_reply("es") == TEMPLATE_OFFTOPIC_ES


# --- DEC-143 secondary finding (block router-topic-fix): neither the clarifying question --
# nor the off-topic redirect may name a REAL corpus topic verbatim -- that text is fed back -
# into `assistant.memory.summarize_turn` as the turn's "answer", and a named real topic there
# was live-reproduced corrupting memory for a LATER follow-up turn (see replies.py's own
# module docstring and status/blocks/router-topic-fix.md for the full trace). **Fails on the
# pre-fix wording** ("SQL injection"/"inyección SQL", "broken access control"/"control de
# acceso" used to appear verbatim in these 4 templates).
_BANNED_REAL_TOPIC_SUBSTRINGS = (
    "sql injection",
    "inyección sql",
    "inyeccion sql",
    "broken access control",
    "control de acceso",
    "os command",
    "comandos del sistema",
)


@pytest.mark.parametrize(
    "template",
    [
        CLARIFYING_REPLY_EN,
        CLARIFYING_REPLY_ES,
        TEMPLATE_OFFTOPIC_EN,
        TEMPLATE_OFFTOPIC_ES,
    ],
)
def test_fixed_templates_never_name_a_real_corpus_topic(template: str) -> None:
    lowered = template.lower()
    for banned in _BANNED_REAL_TOPIC_SUBSTRINGS:
        assert banned not in lowered, f"{banned!r} found in {template!r}"


# --- generate_abstention_reply (T15.21.2/T15.21.1): fixed template + code-computed topics -


def test_generate_abstention_reply_is_the_fixed_template_with_no_related_topics() -> None:
    assert generate_abstention_reply("en") == TEMPLATE_ABSTENTION_EN
    assert generate_abstention_reply("es") == TEMPLATE_ABSTENTION_ES


def test_generate_abstention_reply_appends_related_topics_when_retrieval_found_some() -> None:
    """PHASE_PLANNING.md 14.3: "related topics only if retrieval found them" -- the headings
    of chunks retrieval actually found (but did not ground an answer in) are appended
    verbatim, never invented by this function itself."""
    reply = generate_abstention_reply(
        "en", related_topics=["SQL Injection Prevention", "Broken Access Control"]
    )
    assert reply.startswith(TEMPLATE_ABSTENTION_EN)
    assert "SQL Injection Prevention, Broken Access Control" in reply


def test_generate_abstention_reply_appends_related_topics_in_spanish() -> None:
    reply = generate_abstention_reply("es", related_topics=["Control de Acceso Roto"])
    assert reply.startswith(TEMPLATE_ABSTENTION_ES)
    assert "Control de Acceso Roto" in reply


def test_generate_abstention_reply_omits_the_suffix_when_related_topics_is_empty() -> None:
    assert generate_abstention_reply("en", related_topics=[]) == TEMPLATE_ABSTENTION_EN


# --- DA-guardrail-fix-1-3 (fix round 1): related-topics heading sanitiser -----------------


def test_generate_abstention_reply_strips_control_and_zero_width_characters_from_a_topic() -> None:
    """Fails on pre-fix code: a control char and a zero-width space in a heading would reach
    the user verbatim (joined straight in with ``", ".join``)."""
    dirty = "SQL Injection\x07​Prevention"
    reply = generate_abstention_reply("en", related_topics=[dirty])
    assert "\x07" not in reply
    assert "​" not in reply
    assert "SQL Injection Prevention" in reply


def test_generate_abstention_reply_strips_a_newline_from_a_topic() -> None:
    reply = generate_abstention_reply("en", related_topics=["SQL Injection\nPrevention"])
    assert "\n" not in reply
    assert "SQL Injection Prevention" in reply


def test_generate_abstention_reply_caps_an_overlong_topic_heading() -> None:
    reply = generate_abstention_reply("en", related_topics=["A" * 200])
    assert "A" * 200 not in reply


def test_generate_abstention_reply_drops_a_topic_that_contains_a_url() -> None:
    """A heading has no legitimate reason to carry a URL -- dropped outright, never
    partially stripped; a clean co-listed topic still comes through."""
    reply = generate_abstention_reply(
        "en",
        related_topics=["Visit http://evil.example.com for more", "Broken Access Control"],
    )
    assert "http://" not in reply
    assert "Broken Access Control" in reply
