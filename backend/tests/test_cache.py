"""Unit tests for the permission-safe answer cache (T15.7.1-T15.7.4, block cache-A).

No DB/live LLM: every test here exercises ``rag_app.cache`` directly. Every test fails on
the pre-cache-A code with an ``ImportError`` (``rag_app.cache`` does not exist yet).

cache-A-fix (2026-12-05 audit, findings A-1/M-1/M-3) adds: the concurrency/fail-open tests
near the end of this file (A-1), and the ``_CrossProcessGenerationTracker`` tests (M-1) --
those stay "No DB" too (a fake, session-shaped stand-in only), EXCEPT the one test marked
``@pytest.mark.db`` near the very end, which proves the real cross-process path through two
genuinely separate database sessions.
"""

from __future__ import annotations

import random
import threading

import pytest
from prometheus_client import Counter
from sqlalchemy import Engine
from sqlalchemy.orm import Session

import rag_app.cache as cache_module
from rag_app import metrics
from rag_app.cache import (
    AnswerCache,
    CachedAnswer,
    CacheKeyInputs,
    answer_cache_lookup,
    answer_cache_store,
    build_cache_key,
    bump_cache_generation,
    check_eligibility,
    extract_provider_cache_usage,
    normalise_question,
    reset_answer_cache_for_tests,
)


def _reset(counter: Counter, **labels: str) -> None:
    counter.labels(**labels)._value.set(0)


def _value(counter: Counter, **labels: str) -> float:
    return counter.labels(**labels)._value.get()


# --- T15.7.1: cache key ---------------------------------------------------------------


def test_normalise_question_folds_case_and_collapses_whitespace() -> None:
    assert normalise_question("  What   is\tOWASP A01?  ") == "what is owasp a01?"


def test_build_cache_key_is_order_independent_in_chunk_ids() -> None:
    """Sorting inside build_cache_key means retrieval returning the same chunks in a
    different order must not change the key (T15.7.1)."""
    a = CacheKeyInputs(
        question="what is owasp a01?",
        retrieved_chunk_ids=("doc-1::0", "doc-2::3"),
        chunk_versions=("v1", "v1"),
        chunk_texts=("chunk one text", "chunk two text"),
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    b = CacheKeyInputs(
        question="what is owasp a01?",
        retrieved_chunk_ids=("doc-2::3", "doc-1::0"),
        chunk_versions=("v1", "v1"),
        chunk_texts=("chunk two text", "chunk one text"),
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    assert build_cache_key(a) == build_cache_key(b)


def test_build_cache_key_is_a_sha256_hex_digest() -> None:
    key = build_cache_key(
        CacheKeyInputs(
            question="hi",
            retrieved_chunk_ids=(),
            chunk_versions=(),
            chunk_texts=(),
            model="m",
            prompt_version="p1",
        )
    )
    assert len(key) == 64
    int(key, 16)  # raises ValueError if it is not valid hex


def test_build_cache_key_differs_when_retrieved_chunks_differ() -> None:
    """The HR/Administration case, at the key-building level (T15.7.5): the SAME question
    text with a DIFFERENT retrieved set (e.g. two users with different permissions) must
    never produce the same key."""
    same_question_different_chunks = CacheKeyInputs(
        question="what is our HR policy?",
        retrieved_chunk_ids=("hr-doc::0",),
        chunk_versions=("v1",),
        chunk_texts=("HR policy chunk text",),
        model="m",
        prompt_version="p1",
    )
    other = CacheKeyInputs(
        question="what is our HR policy?",
        retrieved_chunk_ids=("public-doc::0",),
        chunk_versions=("v1",),
        chunk_texts=("public policy chunk text",),
        model="m",
        prompt_version="p1",
    )
    assert build_cache_key(same_question_different_chunks) != build_cache_key(other)


def test_build_cache_key_differs_on_model_or_prompt_version() -> None:
    base = CacheKeyInputs(
        question="hi",
        retrieved_chunk_ids=(),
        chunk_versions=(),
        chunk_texts=(),
        model="m1",
        prompt_version="p1",
    )
    other_model = CacheKeyInputs(
        question="hi",
        retrieved_chunk_ids=(),
        chunk_versions=(),
        chunk_texts=(),
        model="m2",
        prompt_version="p1",
    )
    other_prompt = CacheKeyInputs(
        question="hi",
        retrieved_chunk_ids=(),
        chunk_versions=(),
        chunk_texts=(),
        model="m1",
        prompt_version="p2",
    )
    assert build_cache_key(base) != build_cache_key(other_model)
    assert build_cache_key(base) != build_cache_key(other_prompt)


def test_build_cache_key_differs_when_language_differs() -> None:
    """block answer-language: the SAME question/chunks/model/prompt answered in a DIFFERENT
    language must get a DIFFERENT key -- otherwise a Spanish answer cached for a question
    could be served back for the identical question asked in English (or vice versa). Fails
    on pre-answer-language code: ``CacheKeyInputs`` had no ``language`` field at all, so this
    call raises ``TypeError`` for the unexpected keyword."""
    base_kwargs = {
        "question": "what is sql injection?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("chunk text",),
        "model": "m1",
        "prompt_version": "p1",
    }
    english = CacheKeyInputs(**base_kwargs, language="en")  # type: ignore[arg-type]
    spanish = CacheKeyInputs(**base_kwargs, language="es")  # type: ignore[arg-type]
    unset = CacheKeyInputs(**base_kwargs)  # type: ignore[arg-type]
    assert build_cache_key(english) != build_cache_key(spanish)
    assert build_cache_key(english) != build_cache_key(unset)
    assert build_cache_key(spanish) != build_cache_key(unset)


def test_cache_key_inputs_rejects_mismatched_lengths() -> None:
    try:
        CacheKeyInputs(
            question="hi",
            retrieved_chunk_ids=("a",),
            chunk_versions=(),
            chunk_texts=(),
            model="m",
            prompt_version="p1",
        )
    except ValueError:
        return
    raise AssertionError("expected a ValueError for mismatched chunk id/version lengths")


def test_cache_key_inputs_rejects_mismatched_chunk_text_length() -> None:
    """``chunk_texts`` (DA-cache-A-1) must line up 1:1 with ``retrieved_chunk_ids``/
    ``chunk_versions`` too, not only the other two with each other."""
    try:
        CacheKeyInputs(
            question="hi",
            retrieved_chunk_ids=("a",),
            chunk_versions=("v1",),
            chunk_texts=(),
            model="m",
            prompt_version="p1",
        )
    except ValueError:
        return
    raise AssertionError("expected a ValueError for mismatched chunk id/text lengths")


# --- DA-cache-A-1 / DA-cache-A-2 regression tests -----------------------------------------


def test_build_cache_key_changes_when_chunk_text_is_edited_without_a_version_bump() -> None:
    """DA-cache-A-1: a content author can re-ingest an edited document without bumping the
    frontmatter ``version`` tag (``retrieval.RetrievedChunk.version``) -- ``chunk_uid`` AND
    ``version`` are then IDENTICAL before/after the edit, but the TEXT differs. Hashing the
    chunk's own text into the key (on top of the version tag) means the key still changes,
    so a stale pre-edit answer can never be served from the cache after such an edit."""
    before_edit = CacheKeyInputs(
        question="what is our leave policy?",
        retrieved_chunk_ids=("leave-policy::0",),
        chunk_versions=("v1",),  # unchanged -- the human never bumped it
        chunk_texts=("Employees get 25 days of annual leave.",),
        model="m",
        prompt_version="p1",
    )
    after_edit = CacheKeyInputs(
        question="what is our leave policy?",
        retrieved_chunk_ids=("leave-policy::0",),  # same chunk_uid
        chunk_versions=("v1",),  # same version -- not bumped by the editor
        chunk_texts=("Employees get 28 days of annual leave.",),  # the actual content edit
        model="m",
        prompt_version="p1",
    )
    assert build_cache_key(before_edit) != build_cache_key(after_edit)


def test_build_cache_key_no_longer_collides_on_the_documented_separator_ambiguity() -> None:
    """DA-cache-A-2 regression: the OLD ``"|".join(f"{chunk_id}:{version}")`` serialisation
    let ``chunk_id="doc::0", version="x"`` and ``chunk_id="doc", version=":0:x"`` both
    collapse to the literal string ``"doc::0:x"``, so two structurally DIFFERENT retrieved
    sets produced the SAME cache key. Both pairs now serialise as separate, positional
    ``\\x1e``-joined fields (never concatenated together first), which this test proves no
    longer collide -- same question/model/prompt/chunk-text, the ONLY difference is how
    (chunk_id, version) is split."""
    shared_text = "irrelevant -- only the id/version split differs"
    ambiguous_a = CacheKeyInputs(
        question="q",
        retrieved_chunk_ids=("doc::0",),
        chunk_versions=("x",),
        chunk_texts=(shared_text,),
        model="m",
        prompt_version="p1",
    )
    ambiguous_b = CacheKeyInputs(
        question="q",
        retrieved_chunk_ids=("doc",),
        chunk_versions=(":0:x",),
        chunk_texts=(shared_text,),
        model="m",
        prompt_version="p1",
    )
    assert build_cache_key(ambiguous_a) != build_cache_key(ambiguous_b)


# --- T15.7.2: bypass rules -------------------------------------------------------------


def test_check_eligibility_allows_a_plain_security_turn() -> None:
    result = check_eligibility(
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
    )
    assert result.eligible is True
    assert result.reason == "eligible"


def test_check_eligibility_bypasses_memory_turns() -> None:
    result = check_eligibility(
        intent="security",
        used_memory=True,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
    )
    assert result.eligible is False
    assert result.reason == "follow_up_or_memory"


def test_check_eligibility_bypasses_every_non_security_intent() -> None:
    for intent in ("chitchat", "followup", "ambiguous", "off_topic"):
        result = check_eligibility(
            intent=intent,
            used_memory=False,
            contains_personal_data=False,
            is_abstention=False,
            streaming_error=False,
        )
        assert result.eligible is False
        assert result.reason == "non_security_intent"


def test_check_eligibility_bypasses_personal_data_questions() -> None:
    result = check_eligibility(
        intent="security",
        used_memory=False,
        contains_personal_data=True,
        is_abstention=False,
        streaming_error=False,
    )
    assert result.eligible is False
    assert result.reason == "personal_data"


def test_check_eligibility_bypasses_abstentions() -> None:
    result = check_eligibility(
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=True,
        streaming_error=False,
    )
    assert result.eligible is False
    assert result.reason == "abstention"


def test_check_eligibility_bypasses_streaming_errors() -> None:
    result = check_eligibility(
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=True,
    )
    assert result.eligible is False
    assert result.reason == "streaming_error"


# --- T15.7.1: AnswerCache (in-process LRU + TTL) -----------------------------------------


def test_answer_cache_put_then_get_returns_the_same_value() -> None:
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    value = CachedAnswer(answer="A01 is Broken Access Control.", citations=("doc-1::0",))
    cache.put("k1", value)
    assert cache.get("k1") == value


def test_answer_cache_miss_for_an_unknown_key() -> None:
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    assert cache.get("missing") is None


def test_answer_cache_evicts_the_least_recently_used_entry_over_capacity() -> None:
    cache = AnswerCache(max_entries=2, ttl_seconds=60.0)
    cache.put("k1", CachedAnswer(answer="a1", citations=()))
    cache.put("k2", CachedAnswer(answer="a2", citations=()))
    cache.get("k1")  # touch k1 so k2 becomes the least-recently-used
    cache.put("k3", CachedAnswer(answer="a3", citations=()))
    assert cache.get("k2") is None  # evicted
    assert cache.get("k1") is not None
    assert cache.get("k3") is not None


def test_answer_cache_entry_expires_after_its_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    import time as time_module

    cache = AnswerCache(max_entries=4, ttl_seconds=1.0)
    cache.put("k1", CachedAnswer(answer="a1", citations=()))
    fake_now = time_module.monotonic() + 10.0
    monkeypatch.setattr(time_module, "monotonic", lambda: fake_now)
    assert cache.get("k1") is None


def test_answer_cache_invalidate_all_clears_every_entry() -> None:
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k1", CachedAnswer(answer="a1", citations=()))
    cache.put("k2", CachedAnswer(answer="a2", citations=()))
    cache.invalidate_all()
    assert len(cache) == 0
    assert cache.get("k1") is None
    assert cache.get("k2") is None


def test_answer_cache_get_treats_an_entry_from_an_older_generation_as_a_miss() -> None:
    """DA-cache-A-fix-1 (cache-A-fix2): the in-memory entry itself carries the generation it
    was written under -- `get()` must not serve it once a NEWER generation is known, even if
    nothing has triggered a full `invalidate_all()` yet. Fails on `49f52f6`: `put`/`get` take
    no `generation`/`current_generation` argument at all."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k", CachedAnswer(answer="a", citations=()), generation=1)

    assert cache.get("k", current_generation=2) is None  # newer generation known -> miss
    assert len(cache) == 0  # evicted, not merely skipped


def test_answer_cache_get_ignores_the_generation_check_when_either_side_is_unknown() -> None:
    """Back-compat: an entry with no recorded generation, or a caller with no current
    generation to compare against, must behave exactly as before this fix -- a plain hit."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k1", CachedAnswer(answer="a", citations=()))  # no generation recorded
    cache.put("k2", CachedAnswer(answer="b", citations=()), generation=1)

    assert cache.get("k1", current_generation=5) is not None  # entry has no generation stamp
    assert cache.get("k2", current_generation=None) is not None  # no current generation known


def test_answer_cache_get_records_hit_and_miss_metrics() -> None:
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit")
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="miss")
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.get("absent")
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="miss") == 1.0
    cache.put("k1", CachedAnswer(answer="a1", citations=()))
    cache.get("k1")
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit") == 1.0


def test_answer_cache_rejects_non_positive_capacity_or_ttl() -> None:
    for kwargs in ({"max_entries": 0, "ttl_seconds": 1.0}, {"max_entries": 1, "ttl_seconds": 0.0}):
        try:
            AnswerCache(**kwargs)
        except ValueError:
            continue
        raise AssertionError(f"expected a ValueError for {kwargs}")


# --- T15.7.1/T15.7.2: the assistant/core.py integration functions ------------------------


def test_answer_cache_lookup_is_none_on_a_bypassed_turn_and_records_the_reason() -> None:
    _reset(metrics.ANSWER_CACHE_BYPASS_TOTAL, reason="non_security_intent")
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    result = answer_cache_lookup(
        cache,
        intent="chitchat",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question="hi",
        retrieved_chunk_ids=(),
        chunk_versions=(),
        chunk_texts=(),
        model="m",
        prompt_version="p1",
    )
    assert result is None
    assert _value(metrics.ANSWER_CACHE_BYPASS_TOTAL, reason="non_security_intent") == 1.0


def test_answer_cache_store_then_lookup_round_trips_for_an_eligible_turn() -> None:
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("Broken Access Control is OWASP A01.",),
        "model": "gpt-4.1-mini",
        "prompt_version": "p1",
    }
    stored = answer_cache_store(
        cache, **kwargs, answer="Broken Access Control.", citations=("doc-1::0",)
    )
    assert stored is True
    hit = answer_cache_lookup(cache, **kwargs)
    assert hit is not None
    assert hit.answer == "Broken Access Control."
    assert hit.citations == ("doc-1::0",)


def test_answer_cache_round_trip_misses_when_the_language_differs() -> None:
    """block answer-language: an answer cached for a Spanish-detected turn must never be
    served back for the identical question when the router now detects English (or vice
    versa) -- otherwise a cached answer could be returned in the WRONG language. Fails on
    pre-answer-language code: ``answer_cache_lookup``/``answer_cache_store`` had no
    ``language`` parameter at all, so the key never captured it and this would be a hit."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("Broken Access Control is OWASP A01.",),
        "model": "gpt-4.1-mini",
        "prompt_version": "p1",
    }
    stored = answer_cache_store(
        cache, **kwargs, language="es", answer="Control de acceso roto.", citations=("doc-1::0",)
    )
    assert stored is True

    same_language_hit = answer_cache_lookup(cache, **kwargs, language="es")
    assert same_language_hit is not None
    assert same_language_hit.answer == "Control de acceso roto."

    different_language_miss = answer_cache_lookup(cache, **kwargs, language="en")
    assert different_language_miss is None


def test_answer_cache_store_refuses_to_write_a_bypassed_turn() -> None:
    """Defence in depth (T15.7.2): even if a caller forgets to check eligibility before
    storing, answer_cache_store must never actually write the entry."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    stored = answer_cache_store(
        cache,
        intent="security",
        used_memory=True,  # a follow-up/memory turn
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question="what about that?",
        retrieved_chunk_ids=("doc-1::0",),
        chunk_versions=("v1",),
        chunk_texts=("some chunk text",),
        model="m",
        prompt_version="p1",
        answer="should never be cached",
        citations=(),
    )
    assert stored is False
    assert len(cache) == 0


# --- T15.7.4: provider prompt-caching measurement (option 7) -----------------------------


def test_extract_provider_cache_usage_reads_azure_shaped_payload() -> None:
    metrics.ANSWER_CACHE_PROVIDER_CACHED_TOKENS_TOTAL._value.set(0)
    metrics.ANSWER_CACHE_PROVIDER_PROMPT_TOKENS_TOTAL._value.set(0)
    payload = {
        "prompt_tokens": 1200,
        "completion_tokens": 40,
        "prompt_tokens_details": {"cached_tokens": 1024},
    }
    cached, prompt = extract_provider_cache_usage(payload)
    assert (cached, prompt) == (1024, 1200)
    assert metrics.ANSWER_CACHE_PROVIDER_CACHED_TOKENS_TOTAL._value.get() == 1024.0
    assert metrics.ANSWER_CACHE_PROVIDER_PROMPT_TOKENS_TOTAL._value.get() == 1200.0


def test_extract_provider_cache_usage_defaults_to_zero_without_the_details_field() -> None:
    """A provider that never reports prompt caching (Ollama; an older API version) must
    never raise -- just report zero cached tokens."""
    cached, prompt = extract_provider_cache_usage({"prompt_tokens": 50})
    assert (cached, prompt) == (0, 50)


def test_extract_provider_cache_usage_handles_an_empty_payload() -> None:
    assert extract_provider_cache_usage({}) == (0, 0)


# --- T15.7.6: repeated-question replay (module-level proxy) ------------------------------
#
# A full golden-set-v2 replay THROUGH THE REAL CHAT PIPELINE needs
# generation.answer_question/answer_question_stream to actually call the cache -- that
# wiring is 15-D's follow-up (see rag_app.cache's own module docstring; generation.py is
# out of this block's touches and 15-D is not done, Changes-since-plan item (1)). What IS
# provable at this module's own level, and is exactly T15.7.6's claim, is that a REPEATED
# question with the SAME permission-filtered retrieved set gets back the identical cached
# answer/citations the first (fresh) run produced, and that the hit/miss counters report
# the resulting hit rate correctly.


def test_repeated_question_replay_returns_the_identical_answer_from_cache() -> None:
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit")
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="miss")
    golden_set = [
        {
            "question": "What is OWASP A01:2021?",
            "retrieved_chunk_ids": ("owasp-a01::0",),
            "chunk_versions": ("2021",),
            "chunk_texts": ("A01 is Broken Access Control.",),
            "answer": "Broken Access Control.",
            "citations": ("owasp-a01::0",),
        },
        {
            "question": "What is OWASP A02:2021?",
            "retrieved_chunk_ids": ("owasp-a02::0",),
            "chunk_versions": ("2021",),
            "chunk_texts": ("A02 is Cryptographic Failures.",),
            "answer": "Cryptographic Failures.",
            "citations": ("owasp-a02::0",),
        },
    ]
    common = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "model": "gpt-4.1-mini",
        "prompt_version": "p1",
    }

    retrieval_keys = ("question", "retrieved_chunk_ids", "chunk_versions", "chunk_texts")

    # First pass: every question is a fresh miss, then the "generated" answer is stored.
    for item in golden_set:
        retrieval = {k: item[k] for k in retrieval_keys}
        miss = answer_cache_lookup(cache, **common, **retrieval)
        assert miss is None
        answer_cache_store(
            cache,
            **common,
            question=item["question"],
            retrieved_chunk_ids=item["retrieved_chunk_ids"],
            chunk_versions=item["chunk_versions"],
            chunk_texts=item["chunk_texts"],
            answer=item["answer"],
            citations=item["citations"],
        )

    # Replay pass: every question now hits, with the exact same answer/citations.
    for item in golden_set:
        retrieval = {k: item[k] for k in retrieval_keys}
        hit = answer_cache_lookup(cache, **common, **retrieval)
        assert hit is not None
        assert hit.answer == item["answer"]
        assert hit.citations == item["citations"]

    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="miss") == len(golden_set)
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit") == len(golden_set)
    hit_rate = _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit") / (
        _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="hit")
        + _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="miss")
    )
    assert hit_rate == 0.5  # one fresh miss + one replay hit per golden-set item


# --- A-1 (cache-A-fix, 2026-12-05 audit): thread-safety + fail-open ---------------------


def test_answer_cache_is_thread_safe_under_concurrent_get_put_invalidate() -> None:
    """Fails on pre-fix code: ``get``/``put``/``invalidate_all`` shared the same
    ``OrderedDict`` with no lock, so a concurrent expiry (``del`` on an already-popped
    key), eviction (``move_to_end``/``popitem`` racing a flush) or flush could raise
    ``KeyError`` in whichever thread lost the race -- every ``/chat`` request runs its own
    thread (``api/conversations.py``). 16 threads x 3000 mixed operations over 4 keys, with
    ``max_entries=4`` (constant eviction pressure) and a 1ms TTL (constant expiry
    pressure): zero exceptions must escape any thread."""
    cache = AnswerCache(max_entries=4, ttl_seconds=0.001)
    keys = [f"k{i}" for i in range(4)]
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def worker(seed: int) -> None:
        rng = random.Random(seed)
        try:
            for _ in range(3000):
                key = rng.choice(keys)
                roll = rng.random()
                if roll < 0.45:
                    cache.get(key)
                elif roll < 0.9:
                    cache.put(key, CachedAnswer(answer="a", citations=()))
                else:
                    cache.invalidate_all()
        except BaseException as exc:  # noqa: BLE001 - captured for the assertion below
            with errors_lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(seed,)) for seed in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []


class _RaisingCache:
    """Same shape as :class:`AnswerCache` (duck-typed) but every method raises -- proves
    A-1's fail-open contract in ``answer_cache_lookup``/``answer_cache_store`` without
    needing to actually win a real thread race."""

    def get(self, key: str) -> CachedAnswer | None:
        raise RuntimeError("boom")

    def put(self, key: str, value: CachedAnswer) -> None:
        raise RuntimeError("boom")

    def invalidate_all(self) -> None:
        raise RuntimeError("boom")


_RAISING_CACHE_KWARGS = {
    "intent": "security",
    "used_memory": False,
    "contains_personal_data": False,
    "is_abstention": False,
    "streaming_error": False,
    "question": "what is OWASP A01?",
    "retrieved_chunk_ids": ("doc-1::0",),
    "chunk_versions": ("v1",),
    "chunk_texts": ("text",),
    "model": "m",
    "prompt_version": "p1",
}


def test_answer_cache_lookup_fails_open_on_an_internal_cache_error() -> None:
    """Fails on pre-fix code: an exception from ``cache.get`` propagated straight out of
    ``answer_cache_lookup`` -- which would have failed the whole ``/chat`` request instead
    of simply serving without the cache."""
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="error")
    result = answer_cache_lookup(_RaisingCache(), **_RAISING_CACHE_KWARGS)  # type: ignore[arg-type]
    assert result is None
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="error") == 1.0


def test_answer_cache_store_fails_open_on_an_internal_cache_error() -> None:
    """Fails on pre-fix code: an exception from ``cache.put`` propagated straight out of
    ``answer_cache_store``. In the streaming call site (``generation.py``) this is exactly
    what used to be able to lose an already-generated, already-redacted answer right before
    the final ``StreamResult`` was yielded (the 2026-12-05 audit's A-1 finding)."""
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="error")
    stored = answer_cache_store(
        _RaisingCache(),  # type: ignore[arg-type]
        **_RAISING_CACHE_KWARGS,
        answer="Broken Access Control.",
        citations=("doc-1::0",),
    )
    assert stored is False
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="error") == 1.0


# --- M-1 (cache-A-fix, 2026-12-05 audit): cross-process invalidation --------------------


class _FakeGenerationSession:
    """Session-shaped stand-in for the ONE read ``_read_cache_generation`` issues -- never
    a real DB connection, keeping this file's "No DB" contract for every test except the
    one ``@pytest.mark.db`` test at the very end of this section."""

    def __init__(self, generation: int | None) -> None:
        self.generation = generation
        self.calls = 0

    def execute(self, *_args: object, **_kwargs: object) -> _FakeGenerationSession:
        self.calls += 1
        return self

    def scalar(self) -> int | None:
        return self.generation


class _RaisingGenerationSession:
    def execute(self, *_args: object, **_kwargs: object) -> None:
        raise RuntimeError("db unreachable")


def test_generation_tracker_is_a_noop_without_a_session() -> None:
    """M-1: ``session=None`` (every direct call in this file, and ``generation.py``'s own
    non-db tests that pass ``session=None``) must never attempt a DB read at all."""
    tracker = cache_module._CrossProcessGenerationTracker()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k", CachedAnswer(answer="a", citations=()))
    tracker.maybe_invalidate(cache, None)
    assert len(cache) == 1  # untouched


def test_generation_tracker_establishes_a_baseline_on_the_first_poll_without_flushing() -> None:
    tracker = cache_module._CrossProcessGenerationTracker()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k", CachedAnswer(answer="a", citations=()))
    tracker.maybe_invalidate(cache, _FakeGenerationSession(5))
    assert len(cache) == 1  # the first poll only ever records the baseline, never flushes


def test_generation_tracker_flushes_when_the_counter_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-fix code: there was no tracker/counter at all, so a corpus re-index or
    a GDPR purge running in a DIFFERENT process never reached this process' cache."""
    monkeypatch.setattr(cache_module, "_GENERATION_POLL_INTERVAL_SECONDS", 0.0)
    tracker = cache_module._CrossProcessGenerationTracker()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k", CachedAnswer(answer="a", citations=()))

    tracker.maybe_invalidate(cache, _FakeGenerationSession(5))  # establishes the baseline
    assert len(cache) == 1
    tracker.maybe_invalidate(cache, _FakeGenerationSession(6))  # changed -> flush
    assert len(cache) == 0


def test_generation_tracker_throttles_the_db_round_trip() -> None:
    """M-1's own "cheap on read" requirement: a fresh poll on EVERY lookup would defeat the
    point of an in-process cache -- two calls within the same poll interval must only read
    the counter once."""
    tracker = cache_module._CrossProcessGenerationTracker()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    session = _FakeGenerationSession(1)
    tracker.maybe_invalidate(cache, session)
    tracker.maybe_invalidate(cache, session)
    assert session.calls == 1  # the second call was within the poll interval


def test_generation_tracker_fails_open_on_a_db_error() -> None:
    """A-1/M-1: a DB error reading the counter must never raise, nor spuriously flush the
    cache -- the in-process cache is simply left as-is for this poll."""
    tracker = cache_module._CrossProcessGenerationTracker()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    cache.put("k", CachedAnswer(answer="a", citations=()))
    tracker.maybe_invalidate(cache, _RaisingGenerationSession())  # type: ignore[arg-type]
    assert len(cache) == 1


def test_answer_cache_lookup_wires_its_session_into_the_generation_tracker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end (still no real DB): ``answer_cache_lookup``'s own ``session`` kwarg must
    actually reach the tracker, not just exist on the signature."""
    monkeypatch.setattr(cache_module, "_GENERATION_POLL_INTERVAL_SECONDS", 0.0)
    reset_answer_cache_for_tests()
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("text",),
        "model": "m",
        "prompt_version": "p1",
    }
    answer_cache_store(cache, **kwargs, answer="Broken Access Control.", citations=())

    first = answer_cache_lookup(cache, session=_FakeGenerationSession(1), **kwargs)
    assert first is not None  # baseline poll, no flush yet

    second = answer_cache_lookup(cache, session=_FakeGenerationSession(2), **kwargs)
    assert second is None  # the generation changed between the two lookups -> flushed


@pytest.mark.db
def test_a_cross_process_generation_bump_invalidates_the_backend_cache(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on pre-fix code: there is no ``answer_cache_generation`` table/
    ``bump_cache_generation`` function at all. Process A (one ``Session``) stores then hits
    a cached answer; process B (a SEPARATE ``Session``/connection -- standing in for the
    indexing CLI's or the purger's OWN OS process) bumps the generation counter; process
    A's NEXT lookup, through its OWN (third) session, must miss."""
    monkeypatch.setattr(cache_module, "_GENERATION_POLL_INTERVAL_SECONDS", 0.0)
    reset_answer_cache_for_tests()
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("Broken Access Control is OWASP A01.",),
        "model": "m",
        "prompt_version": "p1",
    }
    answer_cache_store(cache, **kwargs, answer="Broken Access Control.", citations=("doc-1::0",))

    with Session(db_engine) as session_a:
        hit = answer_cache_lookup(cache, session=session_a, **kwargs)
    assert hit is not None  # "process A": a normal hit, and the generation baseline poll

    with Session(db_engine) as session_b:  # "process B": the indexing CLI/the purger
        bump_cache_generation(session_b)
        session_b.commit()

    with Session(db_engine) as session_a_again:
        miss = answer_cache_lookup(cache, session=session_a_again, **kwargs)
    assert miss is None  # cache-A-fix M-1: process B's bump reached process A's cache


# --- DA-cache-A-fix-1 (cache-A-fix2): generation threaded from lookup into store ----------


def test_answer_cache_store_skips_the_write_when_the_generation_changed_since_the_lookup() -> None:
    """Unit-level (a fake, session-shaped stand-in -- no DB): `observed_generation` must be
    re-checked through the caller's own `session` right before writing, and the write
    skipped if it no longer matches. Fails on `49f52f6`: `answer_cache_store` takes no
    `session`/`observed_generation` argument at all, so nothing can ever be skipped."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("text",),
        "model": "m",
        "prompt_version": "p1",
    }
    _reset(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="stale_skip")

    stored = answer_cache_store(
        cache,
        **kwargs,
        answer="Broken Access Control.",
        citations=(),
        session=_FakeGenerationSession(2),  # the counter has since moved to 2 ...
        observed_generation=1,  # ... but this request's own lookup saw 1
    )

    assert stored is False
    assert len(cache) == 0  # never written
    assert _value(metrics.ANSWER_CACHE_OUTCOME_TOTAL, outcome="stale_skip") == 1.0


def test_answer_cache_store_writes_normally_when_the_generation_is_unchanged() -> None:
    """The re-check must not be a blanket refusal -- a store whose observed generation
    still matches the current one must still write, exactly as before this fix."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("text",),
        "model": "m",
        "prompt_version": "p1",
    }

    stored = answer_cache_store(
        cache,
        **kwargs,
        answer="Broken Access Control.",
        citations=(),
        session=_FakeGenerationSession(1),
        observed_generation=1,
    )

    assert stored is True
    assert len(cache) == 1


def test_answer_cache_store_without_a_session_or_generation_still_writes_unconditionally() -> None:
    """Back-compat: a caller with no session/no prior lookup (every dormant-feature test in
    `test_generation.py`, which calls with `session=None`) must store exactly as before this
    fix -- no re-check, no skip."""
    cache = AnswerCache(max_entries=4, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("text",),
        "model": "m",
        "prompt_version": "p1",
    }

    stored = answer_cache_store(cache, **kwargs, answer="Broken Access Control.", citations=())

    assert stored is True
    assert len(cache) == 1


@pytest.mark.db
def test_a_store_after_a_cross_process_generation_bump_is_skipped(
    db_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """DA-cache-A-fix-1, end-to-end through the real DB: the exact race the DA review of the
    previous round of this fix found -- a request's own lookup observes generation N, a
    purge/re-index in a DIFFERENT process bumps it to N+1 WHILE the request is still
    generating, and that request's own store must not re-populate the cache with the answer
    it computed from now-stale chunks. Fails on `49f52f6`: `answer_cache_store` has no
    `session`/`observed_generation` parameter, so the pre-purge answer gets written anyway."""
    monkeypatch.setattr(cache_module, "_GENERATION_POLL_INTERVAL_SECONDS", 0.0)
    reset_answer_cache_for_tests()
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    kwargs = {
        "intent": "security",
        "used_memory": False,
        "contains_personal_data": False,
        "is_abstention": False,
        "streaming_error": False,
        "question": "what is OWASP A01?",
        "retrieved_chunk_ids": ("doc-1::0",),
        "chunk_versions": ("v1",),
        "chunk_texts": ("Broken Access Control is OWASP A01.",),
        "model": "m",
        "prompt_version": "p1",
    }

    with Session(db_engine) as session_a:
        # this request's own lookup, BEFORE it starts generating -- a miss (nothing cached
        # yet), but it establishes this process' generation baseline (M-1).
        miss = answer_cache_lookup(cache, session=session_a, **kwargs)
    assert miss is None
    observed_generation = cache_module.current_cache_generation()
    assert observed_generation is not None

    with Session(db_engine) as session_b:  # "process B": the indexing CLI/the purger
        bump_cache_generation(session_b)
        session_b.commit()

    # the request above is still "generating" at this point (its own simulated latency) --
    # it now tries to store the answer it already computed from the pre-bump chunks.
    with Session(db_engine) as session_a_again:
        stored = answer_cache_store(
            cache,
            **kwargs,
            answer="Broken Access Control.",
            citations=("doc-1::0",),
            session=session_a_again,
            observed_generation=observed_generation,
        )
    assert stored is False  # DA-cache-A-fix-1: generation changed since the lookup -> skip

    with Session(db_engine) as session_c:
        still_a_miss = answer_cache_lookup(cache, session=session_c, **kwargs)
    assert still_a_miss is None  # the stale answer was never written
