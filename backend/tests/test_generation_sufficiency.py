"""T-answerability-check (DEC-151 block 2, phase 17): the verifier now also judges whether the
retrieved CONTEXT actually answers the QUESTION (not just whether the model's claims are backed
by it) -- fixing the nginx/AWS IAM/malware/Cisco real defects the cascade review (2026-12-18,
corpus v2 eval) found: every chunk a reply like that cites IS genuinely real and on-topic
(``grounded`` was already True), the context simply never answers the specific procedure asked
for. Also covers the partial-coverage answer
(DEC-094: answer the covered part, state clearly what is not covered) and the deterministic
"what is left to explain?" follow-up (user amendment Q5), which reuses the EXISTING
conversation-memory ``last_turn`` mechanism -- no new persistence.

None of these tests need a live LLM or database.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from rag_app import generation
from rag_app.assistant import replies
from rag_app.llm import Usage
from rag_app.retrieval import RetrievedChunk


def _chunk(heading: str = "h") -> RetrievedChunk:
    return RetrievedChunk(
        chunk_uid="c1", heading=heading, text="t", version="2021", effective_date=None, score=1.0
    )


# --- _parse_groundedness_verdict (unit level) ------------------------------------------------


@pytest.mark.parametrize(
    "raw,grounded,sufficiency,uncovered",
    [
        # Backward compatible: a bare pre-existing verdict (every pre-existing test fake and
        # every exam-only prepared-groundedness fixture) must parse exactly as before this
        # block -- sufficiency is a strict no-op for them.
        ("GROUNDED", True, "sufficient", None),
        ("NOT_GROUNDED", False, "sufficient", None),
        ("GROUNDED SUFFICIENT", True, "sufficient", None),
        ("GROUNDED INSUFFICIENT", True, "insufficient", None),
        ("NOT_GROUNDED INSUFFICIENT", False, "insufficient", None),
        (
            "GROUNDED PARTIAL UNCOVERED: how to rotate IAM keys",
            True,
            "partial",
            "how to rotate IAM keys",
        ),
        # Fix round 1 (idle `gate.sh --full` regression, reproduced live against the real
        # dev-DB corpus, qwen2.5:7b): the model very often skips the literal "UNCOVERED:"
        # keyword and continues straight after PARTIAL instead -- the EXACT, reproducible
        # `sqli-prevent` verdict text. Must still parse to "partial" with the real gap
        # phrase, not silently downgrade to a full abstention.
        (
            "GROUNDED PARTIAL: Missing specific examples or steps for implementing "
            "parameterized queries or prepared statements.",
            True,
            "partial",
            "Missing specific examples or steps for implementing parameterized queries or "
            "prepared statements",
        ),
        # Same fallback, no colon at all (also observed live, same item).
        (
            "GROUNDED PARTIAL Missing specific mention of parameterized queries or prepared "
            "statements.",
            True,
            "partial",
            "Missing specific mention of parameterized queries or prepared statements",
        ),
        # A PARTIAL verdict with no parseable UNCOVERED line AND nothing at all after the
        # word PARTIAL still downgrades to insufficient -- DEC-094 requires STATING clearly
        # what is not covered; this function cannot honestly build a partial-coverage note
        # with nothing to put in it.
        ("GROUNDED PARTIAL", True, "insufficient", None),
        # Fix round 2 (DA-answerability-check-2): the model writes the UNCOVERED marker
        # itself but hits its token ceiling before any real content follows. Before fix
        # round 2 these all captured the literal word "UNCOVERED" as the gap phrase, which
        # would have shown users a bare "Not covered by the corpus: UNCOVERED." sentence --
        # must downgrade to a full insufficient/below_threshold abstention instead, same as
        # a bare "GROUNDED PARTIAL" above.
        ("GROUNDED PARTIAL UNCOVERED:", True, "insufficient", None),
        ("GROUNDED PARTIAL UNCOVERED", True, "insufficient", None),
        ("GROUNDED PARTIAL  UNCOVERED  :   ", True, "insufficient", None),
        ("GROUNDED PARTIAL: UNCOVERED", True, "insufficient", None),
        ("GROUNDED PARTIAL - UNCOVERED:", True, "insufficient", None),
        # Fix round 3 (DA-answerability-check-3, block `coverage-followup-eval`): round 2's
        # strip was too eager -- a plain run of whitespace (no colon/dash at all) after the
        # marker word also counted as a "separator", so a REAL gap phrase that happens to
        # start with the bare word "Uncovered" (no punctuation right after it) silently lost
        # that leading word. Must now keep it in full, since there is real content after it.
        (
            "GROUNDED PARTIAL: Uncovered ports scanning procedure",
            True,
            "partial",
            "Uncovered ports scanning procedure",
        ),
        (
            "GROUNDED PARTIAL: Uncovered areas include rate limiting",
            True,
            "partial",
            "Uncovered areas include rate limiting",
        ),
        # Marker-only, lowercase, no separator at all after it -- still the round 2 fail-safe
        # (nothing real follows), unaffected by round 3's tighter rule.
        ("GROUNDED PARTIAL uncovered", True, "insufficient", None),
        # M2 fix: realistic shapes a 7B judge with a 48-token budget plausibly writes that
        # used to parse the WRONG way (fail open) because only the literal underscored
        # "NOT_GROUNDED" counted as negative and "GROUNDED" was then checked as a plain
        # substring. Each must now fail closed.
        ("NOT GROUNDED", False, "sufficient", None),
        ("Not grounded", False, "sufficient", None),
        ("UNGROUNDED", False, "sufficient", None),
        ("NOT GROUNDED NOT SUFFICIENT", False, "insufficient", None),
        ("GROUNDED NOT SUFFICIENT", True, "insufficient", None),
        # Follow-up fail-closed pass: the check above still missed a negation split by a
        # word or a line break, double spaces, a self-answered question, and a bare
        # qualifier with no "NOT" at all. "NOT_GROUNDED SUFFICIENT" above already proves a
        # "NOT" that only ever negated GROUNDED must leave an independent, adjacent
        # SUFFICIENT verdict untouched -- the same must hold for these.
        ("NOT\nGROUNDED SUFFICIENT", False, "sufficient", None),
        ("NOT  GROUNDED", False, "sufficient", None),  # double space
        ("NOT FULLY GROUNDED SUFFICIENT", False, "sufficient", None),
        ("GROUNDED? No. SUFFICIENT", False, "sufficient", None),
        ("GROUNDED, NOT ENOUGH", True, "insufficient", None),
        ("PARTIALLY GROUNDED", False, "insufficient", None),
        ("partially grounded", False, "insufficient", None),  # lowercase
        # DA-bpa-1 reopened (fix round 2): the scoped negation patterns above still missed
        # markdown emphasis/quote marks breaking the gap right next to "NOT" or the keyword,
        # a negation spelled some other way than "NOT", and a bare "no" answer with no "?"
        # at all -- each used to parse GROUNDED (and, for the "NEITHER ... NOR" case, also
        # SUFFICIENT) as positive.
        ("**NOT** GROUNDED", False, "sufficient", None),
        ('NOT "GROUNDED"', False, "sufficient", None),
        ("GROUNDED: NO", False, "sufficient", None),
        ("ISN'T GROUNDED", False, "sufficient", None),
        ("UN-GROUNDED", False, "sufficient", None),
        ("NEITHER GROUNDED NOR SUFFICIENT", False, "insufficient", None),
    ],
)
def test_parse_groundedness_verdict(
    raw: str, grounded: bool, sufficiency: str, uncovered: str | None
) -> None:
    result = generation._parse_groundedness_verdict(raw)
    assert result.grounded is grounded
    assert result.sufficiency == sufficiency
    assert result.uncovered == uncovered


# --- the real fix: nginx/AWS IAM/malware/Cisco (insufficient -> below_threshold) ------------


class _FakeChatSyncVerdict:
    """Non-streaming ``chat()``: first call answers, second call is the raw groundedness
    verdict text -- same idiom as ``test_generation.py``'s ``_FakeChatSync``, parametrized on
    the exact verdict string so a test can force any combination this block's parser
    understands."""

    def __init__(self, answer_text: str, verdict: str) -> None:
        self._answer_text = answer_text
        self._verdict = verdict
        self.calls = 0

    def chat(self, *_a: object, **_kw: object) -> str:
        self.calls += 1
        return self._answer_text if self.calls == 1 else self._verdict

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        return fallback


def test_answer_from_chunks_abstains_below_threshold_when_context_is_insufficient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The nginx/AWS IAM/Cisco real defect (cascade items 2-6): every cited chunk is real and
    on-topic (grounded=True) but the context never answers the actual procedural question --
    the fix is a full abstention with ``below_threshold`` (not a silently-answered reply).
    FAILS on pre-fix code: ``check_groundedness`` used to return a bare ``True`` for a
    "GROUNDED INSUFFICIENT" raw reply (only the first word mattered), so the answer would have
    been returned to the user unabstained."""
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _FakeChatSyncVerdict(
        "Configure a reverse proxy to enforce a max body size [1].", "GROUNDED INSUFFICIENT"
    )

    answer = generation.answer_question(
        None,  # type: ignore[arg-type]
        "How do I set up nginx as a reverse proxy?",
        chat=chat,  # type: ignore[arg-type]
        use_rerank=False,
    )

    assert answer.abstained is True
    assert answer.abstention_reason == "below_threshold"


def test_answer_from_chunks_malware_style_mismatch_maps_to_below_threshold_not_contradictory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEC-151 point 3: the malware item's reason-code mismatch (``contradictory_evidence``
    instead of the golden set's own ``below_threshold`` expectation) is the SAME root cause as
    nginx/IAM/Cisco -- insufficiency takes priority over "not grounded" when mapping to a
    reason code. FAILS on pre-fix code: a bare ``False`` from ``check_groundedness`` always
    mapped to ``contradictory_evidence``, with no sufficiency axis to override it."""
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _FakeChatSyncVerdict(
        "Check npm package integrity regularly [1].", "NOT_GROUNDED INSUFFICIENT"
    )

    answer = generation.answer_question(
        None,  # type: ignore[arg-type]
        "How do I detect malware on a Linux server?",
        chat=chat,  # type: ignore[arg-type]
        use_rerank=False,
    )

    assert answer.abstained is True
    assert answer.abstention_reason == "below_threshold"


def test_answer_from_chunks_still_abstains_contradictory_evidence_when_sufficient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression guard: a genuinely NOT_GROUNDED-but-SUFFICIENT verdict (the context DOES
    answer the question, the claim just contradicts it) must still map to
    ``contradictory_evidence``, unchanged from before this block -- insufficiency is a NEW,
    independent failure mode, never a replacement for the existing one."""
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _FakeChatSyncVerdict("Parameterized queries stop it [1].", "NOT_GROUNDED SUFFICIENT")

    answer = generation.answer_question(
        None,  # type: ignore[arg-type]
        "How do I prevent SQL injection?",
        chat=chat,  # type: ignore[arg-type]
        use_rerank=False,
    )

    assert answer.abstained is True
    assert answer.abstention_reason == "contradictory_evidence"


def test_answer_from_chunks_partial_coverage_states_what_is_not_covered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DEC-151 point 2 (DEC-094): a PARTIAL verdict answers the covered part (the model's own
    cited text, unchanged) and APPENDS a clear, deterministic statement of what is not
    covered -- never an abstention. FAILS on pre-fix code: there was no PARTIAL concept at
    all, so this reply would have been returned verbatim with no gap statement."""
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    chat = _FakeChatSyncVerdict(
        "Avoid building OS command strings directly; use parameterized APIs instead [1].",
        "GROUNDED PARTIAL UNCOVERED: built-in library functions",
    )

    answer = generation.answer_question(
        None,  # type: ignore[arg-type]
        "How do I defend against OS command injection?",
        chat=chat,  # type: ignore[arg-type]
        use_rerank=False,
    )

    assert answer.abstained is False
    assert "parameterized APIs instead [1]." in answer.text
    assert replies.partial_coverage_note("en", "built-in library functions") in answer.text


# --- streaming twin ---------------------------------------------------------------------------


class _FakeChatStreamVerdict:
    """Streaming twin of ``_FakeChatSyncVerdict``: ``chat_stream`` yields the answer once,
    then the raw groundedness verdict text on the second call."""

    def __init__(self, answer_text: str, verdict: str) -> None:
        self._answer_text = answer_text
        self._verdict = verdict
        self.calls = 0

    def chat_stream(self, *_a: object, usage: Usage | None = None, **_kw: object) -> Iterator[str]:
        self.calls += 1
        text = self._answer_text if self.calls == 1 else self._verdict
        yield text
        if usage is not None:
            usage.add(Usage(prompt_tokens=10, completion_tokens=len(text.split())))

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        return fallback


def _run_stream(chat: object, query: str, monkeypatch: pytest.MonkeyPatch) -> generation.Answer:
    monkeypatch.setattr(generation, "hybrid_search", lambda *_a, **_k: [_chunk()])
    monkeypatch.setattr(generation, "embed_query", lambda *_a, **_k: [0.0])
    results = list(
        generation.answer_question_stream(
            None,  # type: ignore[arg-type]
            query,
            chat=chat,  # type: ignore[arg-type]
            use_rerank=False,
        )
    )
    final = [r for r in results if isinstance(r, generation.StreamResult)]
    assert len(final) == 1
    return final[0].answer


def test_answer_question_stream_abstains_below_threshold_when_context_is_insufficient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Streaming twin of the nginx/AWS IAM fix above. FAILS on pre-fix code for the same
    reason: ``_check_groundedness_counted`` used to return a bare ``True``."""
    chat = _FakeChatStreamVerdict(
        "Rotate access keys using your provider's secrets manager [1].", "GROUNDED INSUFFICIENT"
    )

    answer = _run_stream(chat, "How do I rotate AWS IAM access keys?", monkeypatch)

    assert answer.abstained is True
    assert answer.abstention_reason == "below_threshold"


def test_answer_question_stream_partial_coverage_states_what_is_not_covered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Streaming twin of the partial-coverage fix above."""
    chat = _FakeChatStreamVerdict(
        "Avoid building OS command strings directly [1].",
        "GROUNDED PARTIAL UNCOVERED: built-in library functions",
    )

    answer = _run_stream(chat, "How do I defend against OS command injection?", monkeypatch)

    assert answer.abstained is False
    assert "Avoid building OS command strings directly [1]." in answer.text
    assert replies.partial_coverage_note("en", "built-in library functions") in answer.text


# --- "what is left to explain?" follow-up (user amendment Q5) -------------------------------


def test_match_coverage_followup_language_recognises_en_and_es_phrasings() -> None:
    assert replies.match_coverage_followup_language("What is left to explain?") == "en"
    assert replies.match_coverage_followup_language("What's left to explain?") == "en"
    assert replies.match_coverage_followup_language("What did you not cover?") == "en"
    assert replies.match_coverage_followup_language("¿Qué falta por explicar?") == "es"
    assert replies.match_coverage_followup_language("¿Qué no cubriste?") == "es"
    assert replies.match_coverage_followup_language("How do I prevent SQL injection?") is None


def test_extract_uncovered_note_reads_back_the_partial_coverage_line() -> None:
    last_turn = (
        "User: How do I defend against OS command injection?\n"
        "Assistant: Avoid building OS command strings directly [1].\n\n"
        + replies.partial_coverage_note("en", "built-in library functions")
    )
    assert replies.extract_uncovered_note(last_turn) == "built-in library functions"


def test_extract_uncovered_note_returns_none_without_a_partial_coverage_line() -> None:
    last_turn = "User: How do I prevent SQL injection?\nAssistant: Use prepared statements [1]."
    assert replies.extract_uncovered_note(last_turn) is None


class _ChatThatMustNeverBeCalled:
    """Proves the coverage-followup short-circuit spends no LLM call at all -- any call
    fails the test immediately, rather than silently returning a plausible-looking fake
    answer that could mask the short-circuit never firing."""

    def chat(self, *_a: object, **_kw: object) -> str:
        raise AssertionError("no LLM call should happen for a coverage-followup turn")

    def chat_stream(self, *_a: object, **_kw: object) -> Iterator[str]:
        raise AssertionError("no LLM call should happen for a coverage-followup turn")
        yield ""  # pragma: no cover - unreachable, satisfies the generator protocol

    def chat_json(
        self, _messages: object, _schema: object, *, fallback: object, **_kw: object
    ) -> object:
        raise AssertionError("no LLM call should happen for a coverage-followup turn")


@pytest.mark.parametrize(
    "query,language,expected_fragment",
    [
        ("What is left to explain?", "en", "how to rotate IAM keys"),
        ("¿Qué falta por explicar?", "es", "como rotar claves IAM"),
    ],
)
def test_answer_question_stream_answers_the_coverage_followup_deterministically(
    query: str, language: str, expected_fragment: str
) -> None:
    """DEC-151 point 2, user amendment Q5, en + es: a follow-up asking what was left out is
    answered by LISTING the uncovered part from the PREVIOUS turn's own partial-coverage
    note -- found via the EXISTING ``last_turn`` conversation-memory mechanism, never
    retrieval, never an LLM call. FAILS on pre-fix code: this short-circuit, and the
    ``partial_coverage_note``/``extract_uncovered_note`` marker pair it depends on, did not
    exist at all -- the message would have gone through full RAG and (with no relevant
    chunks for a meta-question about the assistant's own reply) most likely abstained."""
    last_turn = (
        "User: How do I rotate AWS IAM access keys?\n"
        "Assistant: Use your provider's secrets manager [1].\n\n"
        + replies.partial_coverage_note(language, expected_fragment)
    )
    results = list(
        generation.answer_question_stream(
            None,  # type: ignore[arg-type]
            query,
            chat=_ChatThatMustNeverBeCalled(),  # type: ignore[arg-type]
            last_turn=last_turn,
        )
    )
    final = [r for r in results if isinstance(r, generation.StreamResult)]
    assert len(final) == 1
    answer = final[0].answer
    assert answer.abstained is False
    assert expected_fragment in answer.text
    assert final[0].intent == "coverage_followup"


def test_answer_question_stream_coverage_followup_falls_through_without_last_turn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No ``last_turn`` at all (e.g. the very first turn of a conversation) -- the matched
    phrasing alone is never enough; the turn falls through to the normal pipeline."""
    assert generation._coverage_followup_answer("What is left to explain?", None, None) is None


def test_coverage_followup_answer_returns_none_when_previous_turn_was_not_partial() -> None:
    """A matched phrasing with a REAL last_turn that was not a partial-coverage answer (no
    uncovered-note marker in it) -- nothing to list, falls through to the normal pipeline
    rather than inventing a reply."""
    last_turn = "User: How do I prevent SQL injection?\nAssistant: Use prepared statements [1]."
    assert generation._coverage_followup_answer("What is left to explain?", last_turn, None) is None


def test_coverage_followup_answer_returns_none_on_an_unrelated_question() -> None:
    """An ordinary security question must never be mistaken for the coverage-followup
    phrasing, even with a real partial-coverage last_turn available."""
    last_turn = (
        "User: How do I rotate AWS IAM access keys?\n"
        "Assistant: Use your provider's secrets manager [1].\n\n"
        + replies.partial_coverage_note("en", "how to rotate IAM keys")
    )
    assert (
        generation._coverage_followup_answer("How do I prevent SQL injection?", last_turn, None)
        is None
    )
