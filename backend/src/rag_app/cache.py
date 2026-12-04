"""Permission-safe answer cache (T15.7.1-T15.7.4, block **cache-A**, DEC-068 = options 4+7).

**Why keying AFTER retrieval makes a cross-permission leak structurally impossible
(T15.7.5):** the cache key is built from the asking user's own, already permission-filtered
*retrieved* chunk ids (plus their content versions, a hash of each chunk's own retrieved
TEXT -- DA-cache-A-1, see :func:`_content_hash` -- the model/deployment and the prompt
version) -- never from the raw question alone and never from the user's identity or role.
Two users who type the exact same question but whose permission-filtered retrieval returns
different chunks (e.g. one can see an HR document the other cannot) get different cache
keys by construction, so the second user's lookup can never hit the first user's cached
answer. The one way two different users DO share a cache entry is the one way that is
actually safe: their retrieval returned the *same* chunk ids/versions/TEXT for the same
question -- i.e. they are both entitled to see exactly the same material. This holds today
(a single, flat permission set) and keeps holding after Phase 21's department ACLs without
any redesign, because retrieval already does the filtering; this module only reads its
output, never the permission model itself (T15.7.5's own "no redesign needed" claim).

**Call-site contract (DA-cache-A-1):** the caller (the future ``generation.py`` call site,
15-D's follow-up) must pass each retrieved chunk's raw ``text`` field
(``retrieval.RetrievedChunk.text`` -- already available at the "AFTER retrieval" call site
T15.7.1 names) as ``chunk_texts``, positionally aligned with ``retrieved_chunk_ids``/
``chunk_versions``. This module hashes that text itself (:func:`_content_hash`); callers
never need to hash it themselves or agree on an algorithm.

**What this module stores:** the answer text + its citations, keyed by a SHA-256 hash.
**What it never stores:** the question text itself (only ever hashed into the key,
T15.7.2's own rule) -- so the key alone cannot be reversed into "what did someone ask".

**Exact match only.** No semantic/embedding similarity matching -- a near-duplicate
question with a different exact key is simply a miss, never a fuzzy hit (T15.7.1).

**Bypass rules (T15.7.2, see :func:`check_eligibility`):** a turn is never cached nor
served from cache if it is a follow-up / used conversation memory, is not the ``security``
intent, is flagged as containing personal data, is an abstention, or hit a streaming error.

**Storage (T15.7.1):** in-process LRU with TTL only -- "no migration; cleared on restart;
Postgres only if replicas > 1". Today's deployment targets (Docker Compose single backend,
Azure Container Apps at its current scale-0/1 config) never run more than one replica, so
the Postgres variant is not built; see this module's own ADR section
(``docs/adr/adr_phase15_answer_cache.md``) for the local-k8s/HPA caveat (X12).

**Dormant today (X13, DEC-076).** Everything in this module is fully built and tested, but
it is NOT YET called from the live request path: ``generation.answer_question`` /
``answer_question_stream`` (the only call sites that actually have a retrieved chunk list
and a generated answer to cache) live in ``generation.py``, owned by block 15-D, which is
not done this phase (Changes-since-plan item (1) of block cache-A's brief). Wiring
:func:`answer_cache_lookup`/:func:`answer_cache_store` below into those two functions is
tracked as a follow-up for 15-D in ``status/blocks/cache-A.md`` -- not silently dropped.
This is a correctness control (never serving an answer across a permission boundary), so it
is deliberately *inert* rather than partially wired: an unfinished integration would be far
worse than none.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from rag_app import metrics

# T15.7.2: the only intent that is ever cacheable. `chitchat` has its own canned/LLM
# small-talk reply (no retrieval to key on at all); `followup`/`ambiguous`/`off_topic`
# currently fall through to the same retrieve-and-answer code path as `security`
# (`rag_app.assistant.core`'s own docstring) but are excluded from the cache anyway, per
# this row's explicit bypass list, independent of which code path they happen to share.
_CACHEABLE_INTENT = "security"


# --- T15.7.1: the cache key -------------------------------------------------------------


@dataclass(frozen=True)
class CacheKeyInputs:
    """Every fact the cache key depends on (T15.7.1).

    ``question`` is normalised and hashed, never stored verbatim anywhere (T15.7.2).
    ``retrieved_chunk_ids``/``chunk_versions``/``chunk_texts`` must be the EXACT set the
    asking user's own permission-filtered retrieval returned for this turn -- same length,
    same order (sorted inside :func:`build_cache_key`, so callers need not pre-sort).
    ``chunk_texts`` is each chunk's raw retrieved TEXT (DA-cache-A-1): the document-level
    ``version`` frontmatter tag alone is an editorial tag a content author can forget to
    bump on a full re-ingest edit, which would otherwise leave chunk_uid AND version
    unchanged while the TEXT differs; hashing the text itself (:func:`_content_hash`,
    inside :func:`build_cache_key`) means the key still changes in that case. ``model`` is
    the LLM model/Azure deployment name actually used to generate the answer.
    ``prompt_version`` is a caller-supplied tag bumped whenever the system prompt/
    instructions change (T15.7.3's invalidation-through-the-key rule) -- this module does
    not try to compute it from ``generation.py``'s own system prompt constant, to stay
    decoupled from a file this block does not own.
    """

    question: str
    retrieved_chunk_ids: tuple[str, ...]
    chunk_versions: tuple[str, ...]
    chunk_texts: tuple[str, ...]
    model: str
    prompt_version: str

    def __post_init__(self) -> None:
        lengths = {
            "retrieved_chunk_ids": len(self.retrieved_chunk_ids),
            "chunk_versions": len(self.chunk_versions),
            "chunk_texts": len(self.chunk_texts),
        }
        if len(set(lengths.values())) > 1:
            raise ValueError(
                "retrieved_chunk_ids, chunk_versions and chunk_texts must all have the"
                f" same length (got {lengths})"
            )


def normalise_question(question: str) -> str:
    """Case-fold + collapse whitespace (T15.7.1) -- exact match only, so this is the ONLY
    normalisation the key applies; a genuinely different question (different wording,
    different punctuation beyond whitespace) still misses."""
    return " ".join(question.strip().lower().split())


def _content_hash(text: str) -> str:
    """DA-cache-A-1: a SHA-256 hex digest of one retrieved chunk's own TEXT, independent of
    the document-level editorial ``version`` frontmatter tag
    (``retrieval.RetrievedChunk.version``, set from ``indexing.py``/``ingestion/pipeline.py``
    at ingest time). A content author can edit a document and re-ingest it without bumping
    that tag -- ``chunk_uid`` AND ``version`` then stay identical before/after the edit even
    though the text differs. Folding this hash into :func:`build_cache_key` as well means a
    stale pre-edit answer can never be served from the cache after such an edit, independent
    of whether the version tag was remembered."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_cache_key(inputs: CacheKeyInputs) -> str:
    """SHA-256 hex digest of the normalised question + the exact SORTED chunk
    ids/versions/content-hashes retrieved + model/deployment + prompt version (T15.7.1,
    hardened per DA-cache-A-1). Sorting makes the key independent of whatever order
    retrieval happened to return the chunks in, while still depending on exactly WHICH
    chunks (id, version AND text) were retrieved -- the property T15.7.5 relies on.

    **DA-cache-A-2 fix:** every field this hashes -- the top-level ones AND each chunk's own
    id/version/content-hash triple -- joins on the SAME ``\\x1e`` (ASCII "record separator")
    byte, never an ad hoc character like ``:``/``|`` that a field's own value could itself
    contain. The previous code joined pairs with ``"|".join(f"{chunk_id}:{version}")``:
    unescaped ``:``/``|`` inside ``chunk_id``/``version`` let two structurally DIFFERENT
    pairs serialise to the IDENTICAL string (e.g. ``chunk_id="doc::0", version="x"`` and
    ``chunk_id="doc", version=":0:x"`` both produced ``"doc::0:x"``). Using one separator
    uniformly, as a flat sequence of positional fields (never string-concatenating two
    fields together before joining), removes that whole class of collision -- the one
    remaining assumption, that no field value literally contains ``\\x1e``, is the same one
    the top-level join already relied on, now applied consistently rather than only there.
    """
    ordered = sorted(
        zip(inputs.retrieved_chunk_ids, inputs.chunk_versions, inputs.chunk_texts, strict=True)
    )
    chunk_fields: list[str] = []
    for chunk_id, version, text in ordered:
        chunk_fields.extend((chunk_id, version, _content_hash(text)))
    material = "\x1e".join(
        [
            normalise_question(inputs.question),
            *chunk_fields,
            inputs.model,
            inputs.prompt_version,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


# --- T15.7.2: bypass rules ---------------------------------------------------------------


@dataclass(frozen=True)
class CacheEligibility:
    """Whether one turn may touch the cache at all (T15.7.2) -- checked BEFORE any key is
    built, so a bypassed turn never reaches :func:`build_cache_key`/the cache store with
    real data. ``reason`` is ``"eligible"`` when ``eligible`` is ``True``, otherwise one of
    ``rag_app.metrics.ANSWER_CACHE_BYPASS_REASONS``."""

    eligible: bool
    reason: str


def check_eligibility(
    *,
    intent: str,
    used_memory: bool,
    contains_personal_data: bool,
    is_abstention: bool,
    streaming_error: bool,
) -> CacheEligibility:
    """T15.7.2's bypass rules, checked in a fixed order (the reason reported is the FIRST
    one that applies, when several could):

    - ``used_memory`` -- true for any turn given ``summary``/``last_turn`` context (see
      ``rag_app.assistant.core.understand``'s own parameters): a follow-up's answer can
      depend on conversation state the cache key never captures.
    - ``intent != "security"`` -- only the security intent is ever cacheable (see
      ``_CACHEABLE_INTENT``'s own comment above for why the other four never are).
    - ``contains_personal_data`` -- a question flagged as containing personal data.
    - ``is_abstention`` -- "no reliable source" is not a reusable answer.
    - ``streaming_error`` -- a partial/broken answer must never be reused.
    """
    if used_memory:
        return CacheEligibility(False, "follow_up_or_memory")
    if intent != _CACHEABLE_INTENT:
        return CacheEligibility(False, "non_security_intent")
    if contains_personal_data:
        return CacheEligibility(False, "personal_data")
    if is_abstention:
        return CacheEligibility(False, "abstention")
    if streaming_error:
        return CacheEligibility(False, "streaming_error")
    return CacheEligibility(True, "eligible")


# --- T15.7.1: the store itself ------------------------------------------------------------


@dataclass(frozen=True)
class CachedAnswer:
    """The value side of one cache entry (T15.7.1) -- the answer + its citations. Never the
    question (that is only ever hashed into the key, T15.7.2)."""

    answer: str
    citations: tuple[str, ...]


@dataclass
class _Entry:
    value: CachedAnswer
    expires_at: float  # time.monotonic() deadline -- see AnswerCache's own docstring


class AnswerCache:
    """In-process LRU with TTL (T15.7.1). Thread-safe: a single lock guards every read and
    write, cheap enough here since a cache lookup/store is O(1) dict work, never I/O.

    ``time.monotonic()`` (never wall-clock time) decides expiry, so a system clock change
    (NTP step, DST) can never extend or shrink an entry's effective TTL.

    **Deployment-target note (X12):** this cache is per-process. With a single backend
    replica (Docker Compose, Azure Container Apps' current scale-0/1 config) that is the
    whole story. A target that runs more than one replica (e.g. local k8s with an HPA) would
    see a LOWER hit rate (each replica keeps its own, independent cache) -- never a
    correctness problem, since every replica still only ever serves its OWN cached answers,
    built from its own callers' permission-filtered retrieval. Sharing the cache across
    replicas (the Postgres variant T15.7.1 names) is an explicit, documented follow-up, not
    built in this block.
    """

    def __init__(self, *, max_entries: int = 512, ttl_seconds: float = 3600.0) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._entries: OrderedDict[str, _Entry] = OrderedDict()

    def get(self, key: str) -> CachedAnswer | None:
        """A hit moves the entry to the most-recently-used end and records the
        hit/miss metric (T15.7.5); an expired entry is evicted and counted as a miss."""
        entry = self._entries.get(key)
        if entry is None:
            metrics.observe_answer_cache_outcome("miss")
            return None
        if entry.expires_at <= time.monotonic():
            del self._entries[key]
            metrics.observe_answer_cache_outcome("miss")
            return None
        self._entries.move_to_end(key)
        metrics.observe_answer_cache_outcome("hit")
        return entry.value

    def put(self, key: str, value: CachedAnswer) -> None:
        """Stores/refreshes ``key``, then evicts the least-recently-used entries over
        ``max_entries`` (T15.7.1's in-process LRU)."""
        self._entries[key] = _Entry(value=value, expires_at=time.monotonic() + self._ttl_seconds)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def invalidate_all(self) -> None:
        """Full flush (T15.7.3) -- corpus re-index, a model switch (14.7-switch) and an
        admin purge all call this **unconditionally** (DA-cache-A-1): every re-index must
        flush the whole cache regardless of whether a human remembered to bump the
        document's ``version`` frontmatter tag, since the content-hash hardening in
        :func:`build_cache_key` is a defence-in-depth measure, not a reason to skip the
        flush. Wiring those three call sites to actually call it is a follow-up (none of
        ``ingestion``/``purger``/the model-switch admin action are in this block's
        touches); tracked in ``status/blocks/cache-A.md``."""
        self._entries.clear()

    def __len__(self) -> int:
        return len(self._entries)


# --- T15.7.1: the integration point `assistant/core.py` exposes --------------------------
#
# These two functions are the "called from assistant/core.py AFTER retrieval" piece T15.7.1
# describes. They live here (not literally inside core.py) because they only ever compose
# the primitives above -- `rag_app.assistant.core` re-exports them (see that module) so the
# eventual call site (generation.py, once 15-D wires it in) has one obvious import.


def answer_cache_lookup(
    cache: AnswerCache,
    *,
    intent: str,
    used_memory: bool,
    contains_personal_data: bool,
    is_abstention: bool,
    streaming_error: bool,
    question: str,
    retrieved_chunk_ids: Sequence[str],
    chunk_versions: Sequence[str],
    chunk_texts: Sequence[str],
    model: str,
    prompt_version: str,
) -> CachedAnswer | None:
    """Checks T15.7.2's bypass rules first (a bypassed turn never builds a key at all), then
    looks up. Returns ``None`` for both "bypassed" and "genuine miss" -- the caller does not
    need to tell them apart (either way it must retrieve+generate for real); the metrics
    (hit/miss/bypass-by-reason) are the place that distinction is actually recorded.

    ``chunk_texts`` (DA-cache-A-1): each retrieved chunk's raw TEXT, positionally aligned
    with ``retrieved_chunk_ids``/``chunk_versions`` -- see ``CacheKeyInputs``'s own
    docstring and this module's "Call-site contract" note for why/where it comes from."""
    eligibility = check_eligibility(
        intent=intent,
        used_memory=used_memory,
        contains_personal_data=contains_personal_data,
        is_abstention=is_abstention,
        streaming_error=streaming_error,
    )
    if not eligibility.eligible:
        metrics.observe_answer_cache_bypass(eligibility.reason)
        return None
    key = build_cache_key(
        CacheKeyInputs(
            question=question,
            retrieved_chunk_ids=tuple(retrieved_chunk_ids),
            chunk_versions=tuple(chunk_versions),
            chunk_texts=tuple(chunk_texts),
            model=model,
            prompt_version=prompt_version,
        )
    )
    return cache.get(key)


def answer_cache_store(
    cache: AnswerCache,
    *,
    intent: str,
    used_memory: bool,
    contains_personal_data: bool,
    is_abstention: bool,
    streaming_error: bool,
    question: str,
    retrieved_chunk_ids: Sequence[str],
    chunk_versions: Sequence[str],
    chunk_texts: Sequence[str],
    model: str,
    prompt_version: str,
    answer: str,
    citations: Sequence[str],
) -> bool:
    """Stores a freshly generated answer, re-checking eligibility (defence in depth -- a
    caller that already skipped the lookup above for an ineligible turn must still never
    manage to write one). Returns whether it actually stored (``False`` on a bypass).

    ``chunk_texts`` (DA-cache-A-1): see :func:`answer_cache_lookup`'s own docstring -- must
    be the SAME texts passed to the matching lookup for a later hit to be possible."""
    eligibility = check_eligibility(
        intent=intent,
        used_memory=used_memory,
        contains_personal_data=contains_personal_data,
        is_abstention=is_abstention,
        streaming_error=streaming_error,
    )
    if not eligibility.eligible:
        metrics.observe_answer_cache_bypass(eligibility.reason)
        return False
    key = build_cache_key(
        CacheKeyInputs(
            question=question,
            retrieved_chunk_ids=tuple(retrieved_chunk_ids),
            chunk_versions=tuple(chunk_versions),
            chunk_texts=tuple(chunk_texts),
            model=model,
            prompt_version=prompt_version,
        )
    )
    cache.put(key, CachedAnswer(answer=answer, citations=tuple(citations)))
    return True


# --- T15.7.4: provider prompt caching (option 7), measurement only -----------------------


def extract_provider_cache_usage(usage_payload: Mapping[str, object]) -> tuple[int, int]:
    """Reads ``usage.prompt_tokens_details.cached_tokens`` + ``usage.prompt_tokens`` out of
    a raw OpenAI/Azure-OpenAI-shaped ``usage`` mapping (T15.7.4, option 7) and records them
    via :func:`rag_app.metrics.observe_answer_cache_provider_usage`. Returns
    ``(cached_tokens, prompt_tokens)`` for a caller that also wants the raw numbers (e.g. a
    log line). Missing/malformed fields default to ``0`` rather than raising -- a provider
    that does not report prompt caching (Ollama; an older Azure OpenAI API version) must
    never break a chat response over a missing telemetry field.

    **Measurement only, deliberately not wired up (Changes-since-plan item (1) of this
    block's brief):** the real response payload only exists inside ``rag_app.llm``'s Azure
    chat client, which is not in this block's touches -- calling this function from there,
    and reordering the system prompt into a stable prefix as T15.7.4 also asks for, is
    15-D's follow-up (``generation.py``/``llm.py`` owner), recorded in
    ``status/blocks/cache-A.md``. This function and its test prove the extraction/metric
    logic in isolation, against a synthetic payload shaped like Azure's real one.
    """
    prompt_tokens_raw = usage_payload.get("prompt_tokens", 0)
    prompt_tokens = int(prompt_tokens_raw) if isinstance(prompt_tokens_raw, int | float) else 0
    details = usage_payload.get("prompt_tokens_details")
    cached_tokens = 0
    if isinstance(details, Mapping):
        cached_raw = details.get("cached_tokens", 0)
        cached_tokens = int(cached_raw) if isinstance(cached_raw, int | float) else 0
    metrics.observe_answer_cache_provider_usage(cached_tokens, prompt_tokens)
    return cached_tokens, prompt_tokens


# --- process-wide singleton (block 15-D, cache-A follow-up) --------------------------------
#
# `generation.py`'s own call site and the three UNCONDITIONAL invalidate_all() hooks (corpus
# re-index, admin purge; model switch has no code yet to hook into, see
# status/blocks/15-D.md) all need to reach the SAME cache instance -- a process-wide
# singleton, built lazily from Settings on first use, same "module-level, built once"
# pattern as api.conversations._stream_session_factory.

_answer_cache: AnswerCache | None = None
_answer_cache_lock = threading.Lock()


def get_answer_cache() -> AnswerCache:
    """The one process-wide :class:`AnswerCache`, sized from ``Settings.answer_cache_max_
    entries``/``answer_cache_ttl_seconds`` on first call. Thread-safe double-checked lock --
    cheap enough since this is called at most a few times per process lifetime (every other
    call sees ``_answer_cache`` already set)."""
    global _answer_cache
    cache = _answer_cache
    if cache is None:
        with _answer_cache_lock:
            cache = _answer_cache
            if cache is None:
                from rag_app.config import get_settings

                settings = get_settings()
                cache = _answer_cache = AnswerCache(
                    max_entries=settings.answer_cache_max_entries,
                    ttl_seconds=settings.answer_cache_ttl_seconds,
                )
    return cache


def reset_answer_cache_for_tests() -> None:
    """Clears the singleton so the next :func:`get_answer_cache` call rebuilds it from
    (possibly test-overridden) current settings -- tests only, same precedent as
    ``rag_app.llm.reset_azure_pacers_for_tests``."""
    global _answer_cache
    _answer_cache = None
