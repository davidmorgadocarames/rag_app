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

**cache-A-fix (2026-12-05 audit, findings A-1/M-1/M-3) -- what changed:**

- **A-1.** :class:`AnswerCache` now actually has the lock its own docstring always claimed
  ("a single lock guards every read and write") -- see :meth:`AnswerCache.__init__`. Without
  it, a concurrent expiry/eviction/flush could race two threads into deleting/popping the
  SAME already-gone key and raise ``KeyError`` (every ``/chat`` request runs its own thread,
  ``api/conversations.py``). :func:`answer_cache_lookup`/:func:`answer_cache_store` also now
  catch ANY exception from the cache itself (not just a theoretical race -- any future bug)
  and fail OPEN: log a warning, record ``metrics.observe_answer_cache_outcome("error")``,
  and behave as a plain miss/not-stored. A cache error can therefore never fail the user's
  request, and -- as a direct consequence, with no separate code path needed -- the
  streaming call site's ``answer_cache_store`` (``generation.py``, after the answer is
  redacted, before the final ``StreamResult`` is yielded) can no longer raise and lose an
  already-generated answer either.
- **M-1.** ``invalidate_all()`` only ever clears the CALLING process' own in-memory cache --
  harmless for ``generation.py``'s own call sites (the backend clearing its own cache), but
  the indexing CLI and the purger each call it from a DIFFERENT OS process than the backend
  that actually serves cached answers, so a corpus re-index or a GDPR purge never reached
  the backend at all. :func:`bump_cache_generation` (called by both of those, migration
  ``0017_answer_cache_generation``) now bumps a one-row DB counter; :func:`answer_cache_lookup`
  polls it (through the caller's OWN already-open ``session`` -- never a fresh connection,
  see :class:`_CrossProcessGenerationTracker`'s own docstring for why) at most once every
  :data:`_GENERATION_POLL_INTERVAL_SECONDS` and flushes the in-process cache the first time
  the number changes.
- **M-3.** ``Settings`` (``config.py``) now refuses to start when
  ``ANSWER_CACHE_MAX_ENTRIES``/``ANSWER_CACHE_TTL_SECONDS`` are non-positive AND the cache
  is enabled -- previously that misconfiguration only surfaced the FIRST time something
  called :func:`get_answer_cache` (the indexing CLI's/purger's own unconditional
  ``invalidate_all()``), i.e. AFTER real data had already been written/purged. Both of those
  call sites also now wrap their cache calls in their own ``try/except`` (defence in depth):
  neither can crash because of the answer cache, whatever its configuration, ever again.

**cache-A-fix2 (DA-cache-A-fix-1/-2) -- the residual race the DA review found:** M-1's own
tracker only ever flushed on a *lookup*; nothing stopped THIS request's own
``answer_cache_store`` from writing an answer it had already generated from pre-purge/
pre-reindex chunks if the generation bumped WHILE it was still generating (bounded only by
generation latency, not the 5s poll). Fixed two ways: (1) :func:`answer_cache_lookup`'s
caller now captures the generation it observed (:func:`current_cache_generation`) and
threads it into :func:`answer_cache_store` as ``observed_generation``; before writing,
the store re-checks the counter through its OWN caller-supplied ``session`` (same
no-new-connection rule as the lookup) and skips the write (``outcome="stale_skip"``) if it
has since changed. (2) Defence in depth, independent of (1): every in-memory
:class:`_Entry` now also carries the generation it was written under, and :meth:`AnswerCache.get`
treats an entry whose generation is older than the generation the caller currently knows
about as a miss (and evicts it) -- this catches a stale write that slipped past (1) for any
reason (no session available, a transaction isolation level that cannot see the bump yet)
without waiting for the next full :meth:`AnswerCache.invalidate_all`. Worst-case residual
exposure after this fix: bounded by :data:`_GENERATION_POLL_INTERVAL_SECONDS` (5s) only --
no longer the unbounded "until the next flush, possibly never, falling back to the TTL"
window the DA review found (see ``docs/adr/adr_phase15_answer_cache.md``'s own "M-1"
section for the explicit numbers, DA-cache-A-fix-2).

See ``docs/adr/adr_phase15_answer_cache.md`` for the full write-up and the boundaries this
leaves (DEBT-085: no stampede/singleflight protection, per-pod cache in k8s, no Phase-21 e2e
test yet).
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from sqlalchemy import Connection, text
from sqlalchemy.orm import Session

from rag_app import metrics

logger = logging.getLogger("rag_app.cache")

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

    ``language`` (block answer-language): the router-detected answer language
    (``"en"``/``"es"`` -- ``generation.py`` now passes its own system prompt's
    ``_language_instruction()`` an identical value, so two different languages genuinely
    produce two different answers for the SAME question/chunks/model). Deliberately a
    SEPARATE field from ``prompt_version`` rather than folded into it: ``prompt_version``
    stays the base-prompt-text version (unchanged by language), ``language`` is the
    orthogonal dimension that was missing before this block -- without it, a cached Spanish
    answer could be served back for the identical question asked (by the same or another
    user) when the router detected English, or vice versa. ``None`` (a caller that predates
    this block, or that never detected a language -- e.g. ``eval.benchmark``'s v1 golden-set
    run) is its own distinct key value, never collapsed onto ``"en"``/``"es"``.
    """

    question: str
    retrieved_chunk_ids: tuple[str, ...]
    chunk_versions: tuple[str, ...]
    chunk_texts: tuple[str, ...]
    model: str
    prompt_version: str
    language: str | None = None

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
    ids/versions/content-hashes retrieved + model/deployment + prompt version + answer
    language (T15.7.1, hardened per DA-cache-A-1; ``language`` added by block
    answer-language). Sorting makes the key independent of whatever order retrieval happened
    to return the chunks in, while still depending on exactly WHICH chunks (id, version AND
    text) were retrieved -- the property T15.7.5 relies on.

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
    for chunk_id, version, chunk_text in ordered:
        chunk_fields.extend((chunk_id, version, _content_hash(chunk_text)))
    material = "\x1e".join(
        [
            normalise_question(inputs.question),
            *chunk_fields,
            inputs.model,
            inputs.prompt_version,
            inputs.language or "",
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
    # DA-cache-A-fix-1 (cache-A-fix2): the cross-process generation this entry was written
    # under, or `None` when the caller never had one to pass (no session, dormant-feature
    # tests). See `AnswerCache.get`'s own comment for why this exists alongside, not
    # instead of, the full `invalidate_all()` the tracker already calls.
    generation: int | None = None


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
        # A-1 (2026-12-05 audit): this is the lock the docstring above always claimed to
        # have. `get`/`put`/`invalidate_all`/`__len__` are all O(1) `dict` work, never I/O,
        # so holding it for the whole body of each is cheap -- there is no reason to narrow
        # the critical section further, and narrowing it would reopen exactly the race this
        # fixes (e.g. a `get`/`put` interleaving between a length check and the eviction
        # that is supposed to follow it).
        self._lock = threading.Lock()

    def get(self, key: str, *, current_generation: int | None = None) -> CachedAnswer | None:
        """A hit moves the entry to the most-recently-used end and records the
        hit/miss metric (T15.7.5); an expired entry is evicted and counted as a miss.

        ``current_generation`` (DA-cache-A-fix-1, cache-A-fix2): the cross-process
        generation the CALLER currently believes is current (``cache.current_cache_
        generation()``, after it has already called `_CrossProcessGenerationTracker.
        maybe_invalidate`). An entry whose own ``generation`` is older is treated as a
        miss and evicted -- defence in depth alongside the tracker's own full
        ``invalidate_all()``: it catches a stale entry that was written WITHOUT the
        benefit of `answer_cache_store`'s own re-check (no session available, or a
        transaction snapshot that could not yet see the bump) without waiting for the
        next full flush. ``None`` on either side (the default) never evicts anything --
        exactly today's pre-cache-A-fix2 behaviour, so every caller that does not pass a
        generation at all is unaffected."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                metrics.observe_answer_cache_outcome("miss")
                return None
            if entry.expires_at <= time.monotonic():
                # A-1: `.pop(key, None)` -- NEVER `del self._entries[key]`. Two threads can
                # both read the SAME expired entry before either one evicts it (the dict
                # read above is itself lock-protected, but two SEPARATE calls to `get` with
                # the same key are two separate critical sections); `del` on an already-gone
                # key raises `KeyError`, `.pop(key, None)` is a silent, correct no-op.
                self._entries.pop(key, None)
                metrics.observe_answer_cache_outcome("miss")
                return None
            if (
                entry.generation is not None
                and current_generation is not None
                and entry.generation < current_generation
            ):
                self._entries.pop(key, None)
                metrics.observe_answer_cache_outcome("miss")
                return None
            self._entries.move_to_end(key)
            metrics.observe_answer_cache_outcome("hit")
            return entry.value

    def put(self, key: str, value: CachedAnswer, *, generation: int | None = None) -> None:
        """Stores/refreshes ``key``, then evicts the least-recently-used entries over
        ``max_entries`` (T15.7.1's in-process LRU). ``generation`` (DA-cache-A-fix-1,
        cache-A-fix2): the cross-process generation this entry was written under -- see
        :meth:`get`'s own docstring."""
        with self._lock:
            self._entries[key] = _Entry(
                value=value,
                expires_at=time.monotonic() + self._ttl_seconds,
                generation=generation,
            )
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def invalidate_all(self) -> None:
        """Full flush (T15.7.3) -- corpus re-index, a model switch (14.7-switch) and an
        admin purge all call this **unconditionally** (DA-cache-A-1): every re-index must
        flush the whole cache regardless of whether a human remembered to bump the
        document's ``version`` frontmatter tag, since the content-hash hardening in
        :func:`build_cache_key` is a defence-in-depth measure, not a reason to skip the
        flush. cache-A-fix (M-1) additionally makes this reach EVERY backend process/pod,
        not just the one that happens to call this method directly -- see
        :func:`bump_cache_generation`/:class:`_CrossProcessGenerationTracker`."""
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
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
    language: str | None = None,
    session: Session | None = None,
) -> CachedAnswer | None:
    """Checks T15.7.2's bypass rules first (a bypassed turn never builds a key at all), then
    looks up. Returns ``None`` for "bypassed", "genuine miss" AND "the cache itself errored"
    (DA-cache-A-fix-1) -- the caller does not need to tell any of those apart (every one of
    them means "retrieve+generate for real"); the metrics (hit/miss/error/bypass-by-reason)
    are the place that distinction is actually recorded.

    ``chunk_texts`` (DA-cache-A-1): each retrieved chunk's raw TEXT, positionally aligned
    with ``retrieved_chunk_ids``/``chunk_versions`` -- see ``CacheKeyInputs``'s own
    docstring and this module's "Call-site contract" note for why/where it comes from.

    ``language`` (block answer-language): see ``CacheKeyInputs.language``'s own docstring --
    forwarded unchanged into the key so a hit can only ever be served back in the SAME
    language the asking turn's own answer would be generated in.

    ``session`` (M-1, DA-cache-A-fix): the caller's own, already-open DB session (``None``
    is fine -- see :class:`_CrossProcessGenerationTracker`'s own docstring for why that is
    deliberately a silent no-op rather than opening a fresh connection here), used ONLY to
    cheaply check whether another process (the indexing CLI, the purger) has bumped the
    cross-process generation counter since this process last looked.

    **A-1 fail-open:** any exception past this point (building the key, the cache itself)
    is caught, logged and counted as ``metrics.observe_answer_cache_outcome("error")`` --
    a cache bug must never turn into a failed chat request."""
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
    try:
        generation = _generation_tracker.maybe_invalidate(cache, session)
        key = build_cache_key(
            CacheKeyInputs(
                question=question,
                retrieved_chunk_ids=tuple(retrieved_chunk_ids),
                chunk_versions=tuple(chunk_versions),
                chunk_texts=tuple(chunk_texts),
                model=model,
                prompt_version=prompt_version,
                language=language,
            )
        )
        return cache.get(key, current_generation=generation)
    except Exception:  # noqa: BLE001 - A-1 fail-open: never fail the user's request
        logger.warning("answer cache lookup failed; serving without the cache", exc_info=True)
        metrics.observe_answer_cache_outcome("error")
        return None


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
    language: str | None = None,
    session: Session | None = None,
    observed_generation: int | None = None,
) -> bool:
    """Stores a freshly generated answer, re-checking eligibility (defence in depth -- a
    caller that already skipped the lookup above for an ineligible turn must still never
    manage to write one). Returns whether it actually stored (``False`` on a bypass, a
    stale-generation skip (DA-cache-A-fix-1, see below) OR an internal cache error,
    DA-cache-A-fix-1 -- the caller cannot tell those apart and does not need to; either way
    the already-generated answer it was about to cache is still its own, independent return
    value, untouched here).

    ``chunk_texts`` (DA-cache-A-1): see :func:`answer_cache_lookup`'s own docstring -- must
    be the SAME texts passed to the matching lookup for a later hit to be possible.

    ``language`` (block answer-language): see ``CacheKeyInputs.language``'s own docstring --
    must be the SAME value the matching lookup used, for the same reason ``chunk_texts`` must
    match.

    ``session``/``observed_generation`` (DA-cache-A-fix-1, cache-A-fix2): ``observed_
    generation`` is the cross-process generation the matching :func:`answer_cache_lookup`
    call observed (:func:`current_cache_generation`, read right after that call) -- the
    caller threads it through so THIS function can re-check, through its OWN caller-supplied
    ``session`` (never a fresh connection, same rule as the lookup's own tracker), whether
    the generation has changed WHILE the answer was being generated (the race the DA review
    of the previous round of this fix found: a purge/re-index bumping the counter after the
    lookup but before this store). If it has, the write is skipped
    (``outcome="stale_skip"``) rather than re-populating the cache with an answer generated
    from now-stale chunks. Either argument being ``None`` (no session was ever available, or
    the caller never ran a lookup first) skips this re-check entirely and stores
    unconditionally, same as before this fix -- the per-entry generation stamp on
    :class:`AnswerCache` is the independent backstop for exactly that case.

    **A-1 fail-open (DA-cache-A-fix-1):** any exception building the key or writing to the
    cache is caught, logged and counted as ``metrics.observe_answer_cache_outcome("error")``
    rather than raised. This is also what makes the streaming call site in ``generation.py``
    safe: that code calls this function AFTER the answer is already fully generated and
    redacted, right before yielding the final ``StreamResult`` -- this function can no
    longer raise, so it can no longer prevent that yield and lose an already-generated
    answer the user is owed."""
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
    try:
        store_generation = observed_generation
        if session is not None and observed_generation is not None:
            current = _read_cache_generation(session)
            if current is not None:
                if current != observed_generation:
                    logger.info(
                        "answer cache: generation changed since this request's own lookup"
                        " (%s -> %s); skipping the store (DA-cache-A-fix-1)",
                        observed_generation,
                        current,
                    )
                    metrics.observe_answer_cache_outcome("stale_skip")
                    return False
                store_generation = current
        key = build_cache_key(
            CacheKeyInputs(
                question=question,
                retrieved_chunk_ids=tuple(retrieved_chunk_ids),
                chunk_versions=tuple(chunk_versions),
                chunk_texts=tuple(chunk_texts),
                model=model,
                prompt_version=prompt_version,
                language=language,
            )
        )
        cache.put(
            key,
            CachedAnswer(answer=answer, citations=tuple(citations)),
            generation=store_generation,
        )
        return True
    except Exception:  # noqa: BLE001 - A-1 fail-open: never fail the user's request
        logger.warning(
            "answer cache store failed; the generated answer is unaffected", exc_info=True
        )
        metrics.observe_answer_cache_outcome("error")
        return False


# --- M-1: cross-process invalidation (DA-cache-A-fix, migration 0017) -------------------


#: Throttle for the DB round trip :class:`_CrossProcessGenerationTracker` makes on a cache
#: lookup -- "cheap on read" (M-1's own wording), never a round trip on EVERY single lookup.
#: A module-level constant (not captured into the tracker at construction) so a test can
#: `monkeypatch.setattr(cache_module, "_GENERATION_POLL_INTERVAL_SECONDS", 0.0)` to force an
#: immediate re-poll without waiting for real wall-clock time to pass.
_GENERATION_POLL_INTERVAL_SECONDS = 5.0


class _CrossProcessGenerationTracker:
    """M-1 (2026-12-05 audit): the indexing CLI (``python -m rag_app.indexing``) and the
    purger (its own container/CronJob, role ``secrag_purger``) each run in a DIFFERENT OS
    process than the backend that actually serves cached answers. Their own
    ``get_answer_cache().invalidate_all()`` call (T15.7.3) only ever clears THEIR OWN
    process' cache -- never the backend's. :func:`bump_cache_generation` gives both of them
    a way to also bump a one-row DB counter (``answer_cache_generation``, migration
    ``0017_answer_cache_generation``); this tracker is how the BACKEND notices.

    **Deliberately never opens its own database connection.** It only ever reads the
    counter through the CALLER's own, already-open ``session`` (:meth:`maybe_invalidate`'s
    ``session`` argument -- ``generation.py``'s two call sites already have one open for
    retrieval). A ``None`` session (every direct unit-test call into
    :func:`answer_cache_lookup`, and ``generation.py``'s own non-``db`` tests that pass
    ``session=None``) is a silent no-op, not an error: opening a FRESH connection here would
    be its own per-request cost, AND -- the actual reason this module takes a session rather
    than building its own engine -- would reach a REAL database from code paths several
    non-``db``-marked unit tests exercise directly (this module's own historical "no DB at
    all" design, ``backend/tests/test_cache.py``'s module docstring), tripping
    ``backend/tests/conftest.py``'s DA-B-3 live-database guard for tests that were never
    meant to need the harness.

    Polled at most once every :data:`_GENERATION_POLL_INTERVAL_SECONDS` real seconds
    (``time.monotonic()``), thread-safe (its own lock -- separate from ``AnswerCache``'s
    own, never held at the same time as it, so there is no lock-ordering risk). A DB error
    reading the counter fails OPEN (same A-1 contract as the rest of this module): logged,
    the in-process cache is simply left as-is for this poll.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._known_generation: int | None = None
        self._last_polled_at: float = float("-inf")

    def reset_for_tests(self) -> None:
        """Companion to :func:`reset_answer_cache_for_tests` -- a fresh ``AnswerCache``
        singleton should also start with no memory of a previously-seen generation."""
        with self._lock:
            self._known_generation = None
            self._last_polled_at = float("-inf")

    @property
    def known_generation(self) -> int | None:
        """The generation this process currently believes is current -- whatever the most
        recent (possibly throttled, possibly a long time ago) call to
        :meth:`maybe_invalidate` last confirmed. ``None`` before any poll has ever
        succeeded. Read-only; never itself triggers a DB read (cache-A-fix2,
        :func:`current_cache_generation`'s own docstring)."""
        with self._lock:
            return self._known_generation

    def maybe_invalidate(self, cache: AnswerCache, session: Session | None) -> int | None:
        """Returns the generation this process now believes is current (the same value
        :attr:`known_generation` would read right after this call returns) -- cache-A-fix2,
        DA-cache-A-fix-1: callers (:func:`answer_cache_lookup`) capture it so it can later be
        threaded into :func:`answer_cache_store` as ``observed_generation``."""
        if session is None:
            return self.known_generation
        now = time.monotonic()
        with self._lock:
            if now - self._last_polled_at < _GENERATION_POLL_INTERVAL_SECONDS:
                return self._known_generation
            self._last_polled_at = now
        current = _read_cache_generation(session)
        if current is None:
            return self.known_generation  # the read itself already logged a warning
        with self._lock:
            previous = self._known_generation
            self._known_generation = current
        # `previous is None` means this is the FIRST poll this process has ever made --
        # there is nothing to compare against yet, so it only ever establishes the
        # baseline, never flushes a cache that has not actually seen a stale write.
        if previous is not None and current != previous:
            cache.invalidate_all()
            logger.info(
                "answer cache: cross-process generation changed (%s -> %s); flushed",
                previous,
                current,
            )
        return current


def _read_cache_generation(session: Session) -> int | None:
    """One ``SELECT`` through the caller's own session (M-1) -- ``None`` on any error
    (missing table on a database migrated before 0017, a transient DB hiccup, ...), which
    :class:`_CrossProcessGenerationTracker` treats as "could not tell, leave the cache
    as-is" rather than a reason to flush or to raise."""
    try:
        value = session.execute(
            text("SELECT generation FROM answer_cache_generation WHERE id = 1")
        ).scalar()
    except Exception:  # noqa: BLE001 - A-1 fail-open: never fail the caller's request
        logger.warning(
            "answer cache: could not read the cross-process generation counter (M-1);"
            " leaving the in-process cache as-is",
            exc_info=True,
        )
        return None
    return int(value) if value is not None else None


def bump_cache_generation(bind: Session | Connection) -> None:
    """Atomically increments the DB-backed cross-process invalidation counter (M-1,
    ``answer_cache_generation``, migration ``0017_answer_cache_generation``) -- called
    UNCONDITIONALLY by the indexing CLI after a corpus re-index and by the purger after a
    completed erasure purge, right alongside their existing (same-process-only)
    ``get_answer_cache().invalidate_all()`` call. ``bind`` is whatever the caller already
    has open -- a ``Session`` (``rag_app.indexing.index_chunks``) or a ``Connection``
    (``rag_app.purger.Purger``'s ``self.engine``) -- both support ``.execute(text(...))``,
    so this never needs to know which one it got. Does NOT commit -- the caller controls
    its own transaction boundary (and, per both call sites' own wrapping ``try/except``,
    whether a failure here is allowed to roll back anything else)."""
    bind.execute(
        text(
            "UPDATE answer_cache_generation SET generation = generation + 1,"
            " updated_at = now() WHERE id = 1"
        )
    )


_generation_tracker = _CrossProcessGenerationTracker()


def current_cache_generation() -> int | None:
    """cache-A-fix2, DA-cache-A-fix-1: the cross-process generation this process currently
    believes is current -- a thin, read-only wrapper over
    ``_generation_tracker.known_generation`` (never itself opens a connection or polls).
    A caller (``generation.py``'s two call sites) reads this right after its own
    :func:`answer_cache_lookup` call -- which just invoked
    :meth:`_CrossProcessGenerationTracker.maybe_invalidate` through the SAME ``session`` --
    to capture the generation that lookup observed, then passes it to
    :func:`answer_cache_store` as ``observed_generation`` so the store can re-check it has
    not changed while the answer was being generated. ``None`` means "no session has ever
    been available to poll" -- the store then also skips its own re-check and stores
    unconditionally, exactly as before this fix."""
    return _generation_tracker.known_generation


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
    ``rag_app.llm.reset_azure_pacers_for_tests``. Also resets the M-1 cross-process
    generation tracker's own memory (DA-cache-A-fix) -- a freshly rebuilt cache should not
    inherit a stale "known generation" from whatever the previous test last polled."""
    _generation_tracker.reset_for_tests()
    global _answer_cache
    _answer_cache = None
