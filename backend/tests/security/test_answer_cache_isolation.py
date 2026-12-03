"""Security tests for the permission-safe answer cache (T15.7.5, block cache-A).

The HR/Administration case: an answer built from a document the asker cannot retrieve must
never be served to a different asker whose own, permission-filtered retrieval did not
return that document. Exercises ``rag_app.cache``/``rag_app.assistant.core`` directly (no
live DB/LLM) -- these are unit-level proofs of the KEYING property itself, independent of
how/when ``generation.py`` eventually calls it (not done this phase, see
``rag_app.cache``'s own module docstring). Every test here fails on the pre-cache-A code
with an ``ImportError``.
"""

from __future__ import annotations

from rag_app import metrics
from rag_app.assistant.core import answer_cache_lookup, answer_cache_store
from rag_app.cache import AnswerCache, CacheKeyInputs, build_cache_key

_QUESTION = "What is our HR disciplinary policy?"
# DA-cache-A-1: the chunk TEXT a hit must match, now that build_cache_key hashes it too --
# a second user's lookup must pass this SAME text for the shared-access hit test to pass,
# and anything else (an empty retrieval, a different document) must differ from it.
_HR_CHUNK_TEXT = "A first offence under the HR disciplinary policy triggers a verbal warning."


def _store_hr_admin_answer(cache: AnswerCache) -> None:
    """Simulates the HR/Administration user: their own permission-filtered retrieval
    returned the HR-only document, so the cache entry is keyed on it."""
    answer_cache_store(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question=_QUESTION,
        retrieved_chunk_ids=("hr-disciplinary-policy::0",),
        chunk_versions=("v1",),
        chunk_texts=(_HR_CHUNK_TEXT,),
        model="gpt-4.1-mini",
        prompt_version="p1",
        answer="Per the HR disciplinary policy, a first offence triggers a verbal warning.",
        citations=("hr-disciplinary-policy::0",),
    )


def test_a_different_users_retrieval_set_never_hits_the_hr_users_cache_entry() -> None:
    """The core security property (T15.7.5): same question, but a SECOND user's own
    permission-filtered retrieval returns a different (or empty) set of chunks because
    they cannot see the HR document -- their lookup must be a clean miss, never the first
    user's cached HR answer."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _store_hr_admin_answer(cache)

    second_user_hit = answer_cache_lookup(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question=_QUESTION,
        retrieved_chunk_ids=(),  # this asker's retrieval returned nothing for this query
        chunk_versions=(),
        chunk_texts=(),
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    assert second_user_hit is None


def test_a_different_users_retrieval_of_a_public_document_also_never_hits() -> None:
    """Same idea, but the second user's retrieval DID return something -- just not the same
    document -- which must still miss."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _store_hr_admin_answer(cache)

    second_user_hit = answer_cache_lookup(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question=_QUESTION,
        retrieved_chunk_ids=("public-handbook::2",),
        chunk_versions=("v1",),
        chunk_texts=("the public handbook's own chunk text",),
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    assert second_user_hit is None


def test_two_users_with_the_identical_permission_filtered_retrieval_share_a_hit() -> None:
    """The one case that SHOULD hit across users: both askers are entitled to see exactly
    the same material (their retrieval returned the same chunk ids/versions) -- this is
    safe by construction, not a leak, because it only ever reflects a shared permission,
    never a bypass of one (T15.7.5's "no redesign needed" claim)."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _store_hr_admin_answer(cache)

    same_access_hit = answer_cache_lookup(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question=_QUESTION,
        retrieved_chunk_ids=("hr-disciplinary-policy::0",),
        chunk_versions=("v1",),
        chunk_texts=(_HR_CHUNK_TEXT,),  # identical retrieved TEXT, same as the first user's
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    assert same_access_hit is not None
    assert "verbal warning" in same_access_hit.answer


def test_a_later_permission_change_narrowing_retrieval_also_misses() -> None:
    """A document re-classified/removed from one user's retrieval set (e.g. a role change)
    changes their own future retrieved-chunk list, which changes the key -- no explicit
    cache invalidation is needed for THIS user's own next lookup to miss the stale,
    now-too-permissive cached entry."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _store_hr_admin_answer(cache)

    after_role_change = answer_cache_lookup(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=False,
        is_abstention=False,
        streaming_error=False,
        question=_QUESTION,
        retrieved_chunk_ids=(),  # the document no longer comes back for this user
        chunk_versions=(),
        chunk_texts=(),
        model="gpt-4.1-mini",
        prompt_version="p1",
    )
    assert after_role_change is None


def test_the_question_text_is_never_stored_at_rest() -> None:
    """T15.7.2: "the question text itself is never stored (hash only)". The cache's own
    internal entries are keyed by the SHA-256 hash, and the stored value
    (``CachedAnswer``) has no question field at all -- checked here by construction
    (the dataclass's own fields) and by confirming the raw question string never appears
    as a dict key."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    _store_hr_admin_answer(cache)
    assert _QUESTION not in cache._entries  # the key is a hash, never the raw text
    stored_key = build_cache_key(
        CacheKeyInputs(
            question=_QUESTION,
            retrieved_chunk_ids=("hr-disciplinary-policy::0",),
            chunk_versions=("v1",),
            chunk_texts=(_HR_CHUNK_TEXT,),
            model="gpt-4.1-mini",
            prompt_version="p1",
        )
    )
    entry = cache._entries[stored_key]
    assert not hasattr(entry.value, "question")


def test_a_bypassed_turn_is_counted_and_never_cached_even_across_users() -> None:
    """A personal-data-flagged question must bypass for every asker -- not merely fail to
    be looked up for a second user, but genuinely never be written in the first place
    (T15.7.2)."""
    cache = AnswerCache(max_entries=8, ttl_seconds=60.0)
    metrics.ANSWER_CACHE_BYPASS_TOTAL.labels(reason="personal_data")._value.set(0)
    stored = answer_cache_store(
        cache,
        intent="security",
        used_memory=False,
        contains_personal_data=True,
        is_abstention=False,
        streaming_error=False,
        question="what is my own leave balance?",
        retrieved_chunk_ids=("hr-leave-policy::1",),
        chunk_versions=("v1",),
        chunk_texts=("hr leave policy chunk text",),
        model="gpt-4.1-mini",
        prompt_version="p1",
        answer="should never be cached",
        citations=(),
    )
    assert stored is False
    assert len(cache) == 0
    assert metrics.ANSWER_CACHE_BYPASS_TOTAL.labels(reason="personal_data")._value.get() == 1.0
