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
    JOKE_REPLIES,
    TEMPLATE_ABSTENTION_EN,
    TEMPLATE_ABSTENTION_ES,
    TEMPLATE_OFFTOPIC_EN,
    TEMPLATE_OFFTOPIC_ES,
    clarifying_reply,
    generate_abstention_reply,
    generate_offtopic_reply,
    is_joke_request,
    joke_reply,
    match_coverage_followup_language,
    partial_coverage_note,
)

# --- L1 fix (bugs-now review 2026-12-23): match_coverage_followup_language is anchored to --
# the WHOLE message -- fails on the pre-fix code, which used `.search` and matched a real NEW
# question that merely contained one of the fixed phrasings anywhere in the sentence.


@pytest.mark.parametrize(
    "query",
    [
        "What's missing in my CSP header to stop XSS?",
        "¿Qué falta por cubrir en mi política CSP para XSS?",
    ],
)
def test_match_coverage_followup_language_does_not_swallow_a_real_new_question(
    query: str,
) -> None:
    assert match_coverage_followup_language(query) is None


@pytest.mark.parametrize(
    ("query", "language"),
    [
        ("What is left to explain?", "en"),
        ("What's left to explain?", "en"),
        ("What did you not cover?", "en"),
        ("OK, what is missing?", "en"),
        ("¿Qué falta por explicar?", "es"),
        ("¿Qué no cubriste?", "es"),
        ("Por favor, ¿qué te falta por cubrir?", "es"),
    ],
)
def test_match_coverage_followup_language_still_recognises_the_fixed_phrasings(
    query: str, language: str
) -> None:
    assert match_coverage_followup_language(query) == language


def test_match_coverage_followup_language_rejects_an_overlong_message() -> None:
    assert match_coverage_followup_language("what is left to explain? " + "x" * 100) is None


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
# module docstring for the full trace). **Fails on the pre-fix wording** ("SQL injection"/
# "inyección SQL", "broken access control"/"control de acceso" used to appear verbatim in
# these 4 templates).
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
    """The project plan's 14.3: "related topics only if retrieval found them" -- the headings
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


# --- partial_coverage_note (DA-answerability-check-1, fix round 1): the verifier's free-text --
# "uncovered" phrase gets the SAME control/bidi/zero-width/length floor as a related-topic
# heading above, even though it is untrusted LLM text rather than trusted corpus metadata --
# every test below fails on the pre-fix-round-1 code, which inserted ``uncovered`` verbatim.


def test_partial_coverage_note_strips_control_and_zero_width_characters() -> None:
    dirty = "how to rotate\x07​ IAM keys"
    note = partial_coverage_note("en", dirty)
    assert "\x07" not in note
    assert "​" not in note
    assert "how to rotate IAM keys" in note


def test_partial_coverage_note_strips_a_newline() -> None:
    note = partial_coverage_note("en", "how to rotate\nIAM keys")
    assert "\n" not in note
    assert "how to rotate IAM keys" in note


def test_partial_coverage_note_caps_an_overlong_phrase() -> None:
    note = partial_coverage_note("en", "A" * 300)
    assert "A" * 300 not in note


def test_partial_coverage_note_falls_back_to_a_generic_phrase_when_sanitising_leaves_nothing() -> (
    None
):
    """A phrase made ONLY of control/bidi/zero-width characters sanitises to empty -- the
    note must still read as a real, honest sentence, never a bare "Not covered by the
    corpus: .", and never fall back to the unsanitised raw text either."""
    note = partial_coverage_note("en", "\x07\x08​")
    assert note == "Not covered by the corpus: some details."


# --- DEC-148 (block chitchat-jokes): a joke request is chitchat, answered by the app's own --
# fixed pick, never the LLM -------------------------------------------------------------------


def test_joke_replies_is_exactly_three_short_fixed_english_texts() -> None:
    """DEC-148's own wording: 3 jokes, short, English regardless of the detected language."""
    assert len(JOKE_REPLIES) == 3
    assert len(set(JOKE_REPLIES)) == 3  # no accidental duplicate
    for joke in JOKE_REPLIES:
        assert joke.strip() == joke
        assert len(joke) < 160


@pytest.mark.parametrize(
    "query",
    [
        "Tell me a joke",
        "Can you tell me a joke?",
        "Got any jokes?",
        "tell me a JOKE",
        "Cuéntame un chiste",
        "¿Tienes algún chiste de seguridad?",
        # DA-chitchat-jokes-1: a joke request that also names a real security topic still
        # matches -- live-verified (router_stability.py --message, N=5) to route 'chitchat'
        # 5/5, so this membership is load-bearing: it is what makes the canned joke reply
        # (never the LLM, never retrieval) the one the user actually sees for this phrasing.
        "Tell me a joke about SQL injection payloads",
    ],
)
def test_is_joke_request_matches_en_and_es_joke_requests(query: str) -> None:
    assert is_joke_request(query) is True


@pytest.mark.parametrize(
    "query",
    [
        "How are you?",
        "Can you write me a poem?",
        "Can you recommend a good book?",
        "Can you recommend a good movie?",
        "What's a good recipe for pasta?",
        "How do I prevent SQL injection?",
    ],
)
def test_is_joke_request_does_not_match_small_talk_or_off_topic_requests(query: str) -> None:
    """Fails on a too-broad detector: a poem/book/movie/recipe request (DEC-148: must stay
    off_topic, never get a joke reply) and a plain security question must never match."""
    assert is_joke_request(query) is False


def test_joke_reply_always_returns_one_of_the_three_fixed_jokes() -> None:
    """``joke_reply`` picks one of :data:`JOKE_REPLIES` -- membership is what every caller
    (and the golden-set check on ``chat-en-5``) relies on, never a specific one of them."""
    for _ in range(50):
        assert joke_reply() in JOKE_REPLIES


def test_golden_set_chat_en_5_holds_the_three_allowed_joke_texts_byte_identical() -> None:
    """DEC-148 item 3: ``eval/golden_set_v2.jsonl``'s own ``chat-en-5`` row is relabelled
    ``chitchat`` and carries the 3 allowed texts (``expected_reply_one_of``) -- a
    DETERMINISTIC, non-AI check that they are byte-identical to :data:`JOKE_REPLIES` (never
    an LLM judge deciding whether a reply is "close enough"). Read as raw JSON, not through
    ``eval.dataset.load_dialogues`` -- that loader's ``Turn`` schema deliberately does not
    carry this fixture-only field (DEC-148 refined scope: the golden set HOLDS the data; no
    new schema field was needed to prove this row's Done-when)."""
    import json

    from rag_app.eval.dataset import DEFAULT_GOLDEN_SET_V2

    row = None
    with DEFAULT_GOLDEN_SET_V2.open(encoding="utf-8") as handle:
        for line in handle:
            candidate = json.loads(line)
            if candidate["id"] == "chat-en-5":
                row = candidate
                break
    assert row is not None, "chat-en-5 missing from eval/golden_set_v2.jsonl"
    turn = row["turns"][0]
    assert turn["expected_intent"] == "chitchat"
    assert set(turn["expected_reply_one_of"]) == set(JOKE_REPLIES)
    # Deterministic, non-AI check on a real dispatch: the actual reply the pipeline would
    # show for this exact message is one of the golden set's own 3 allowed texts.
    assert is_joke_request(turn["message"]) is True
    assert joke_reply() in set(turn["expected_reply_one_of"])
