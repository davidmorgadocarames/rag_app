# ADR phase 15 — Permission-safe answer cache (block cache-A, DEC-068 = options 4 + 7)

- **Status:** Done for T15.7.1–T15.7.6. Block **15-D** wired `answer_cache_lookup`/
  `answer_cache_store` into `generation.answer_question`/`answer_question_stream` and the three
  `invalidate_all()` call sites (`indexing.py`, `purger.py`); still **dormant** end-to-end behind
  feature stage `rag-answer-cache` (X13, DEC-076) — see "Dormant today" below (no longer "not
  wired", the earlier boundary this ADR documented when only the module existed). The first
  `cache-A-fix` round (DA findings DA-cache-A-1/DA-cache-A-2) hardened `build_cache_key`'s
  encoding and added a per-chunk content hash — see "Collision-free serialisation"/"Hardening the
  version tag" under "Decision" below. **This `cache-A-fix` round** (2026-12-05 audit, findings
  A-1/M-1/M-3) fixed a real thread-safety bug, cross-process invalidation and a config-robustness
  gap found AFTER that wiring landed — see "cache-A-fix: A-1/M-1/M-3" below. Hardening items the
  audit found but that are not bugs (stampede/singleflight, per-pod cache in k8s, the Phase-21
  e2e test) are **DEBT-085**, not fixed here. **cache-A-fix2** (the DA review of the round above,
  same branch/block) closed the one residual race that review found in M-1's own fix (the
  generation could still bump between a request's own lookup and its own later store) — see
  "cache-A-fix2: DA-cache-A-fix-1/-2" below.
- **Branch:** `blk/cache-A` (the original module); this `cache-A-fix` round (and its `cache-A-fix2`
  follow-up, same branch) is `blk/cache-A-fix` (from `next`, worktree-policy-v2/DEC-074).
- **Related:** `docs/adr/adr_phase14_assistant.md` (the shared understanding step whose
  `Understanding.intent`/memory flags feed this cache's bypass rules); the Phase 15 permission-
  safe answer cache section of the project's internal task plan; DEC-068 (the 14.7 ADR recorded
  that cheap/strong model routing was discarded and this cache moved here instead);
  `docs/security/THREAT_MODEL.md` (permission isolation, Phase 21 ACLs).

## Context

14.7's measurement run showed no quality gain from difficulty-based model routing, but the same
investigation surfaced a cheaper, orthogonal win: a meaningful share of real traffic repeats
questions (FAQ-shaped security questions, the same OWASP item asked by different users) that
retrieval+generation answers identically every time. Caching that answer saves the LLM call
entirely — but a naive cache keyed on the raw question text would be unsafe the moment two users
do not have the same read access: user A's cached answer, built from a document only A can see,
must never be served to user B just because B typed the same words. Phase 21 will add
department-scoped ACLs on top of today's single, flat permission set, so the design has to hold
*now* and *after* that change, without a redesign.

## Decision — key AFTER retrieval, on the asker's own permission-filtered set (option 4)

The cache key (`rag_app.cache.build_cache_key`) is the SHA-256 hash of:

1. the normalised question (case-folded, whitespace-collapsed — exact match only, no semantic/
   embedding similarity);
2. the **exact, sorted** chunk ids + content versions + a content hash of each chunk's own
   retrieved TEXT (DA-cache-A-1, see "Hardening the version tag" below) the asking user's own,
   already permission-filtered retrieval returned for this turn;
3. the model/deployment actually used to generate;
4. a caller-supplied prompt version (bumped whenever the system prompt/instructions change).

Keying on the *retrieved set* rather than the *raw question* is what makes a cross-permission
leak structurally impossible, not merely policy: two askers whose permission-filtered retrieval
returns different chunks for the same words get different keys by construction, so the second
asker's lookup can only ever be a miss against the first asker's entry. The one case that DOES
share a cache entry across users — identical retrieved chunk ids/versions/text — is exactly the
case that is safe, because it only ever reflects a shared read permission, never a bypass of one.
This same property holds unchanged once Phase 21's ACLs exist: retrieval already does the
permission filtering before this module ever sees the result, so T15.7.5's "no redesign needed"
claim is a consequence of the design, not an assumption bolted on afterwards.

**Collision-free serialisation (DA-cache-A-2, fixed in follow-up block cache-A-fix).** The
delimiter choice is a narrower claim than the permission-isolation property above: the DA review
found that the original `build_cache_key` joined each `(chunk_id, version)` pair with
`"|".join(f"{chunk_id}:{version}")` — unescaped `:`/`|` inside either field let two structurally
DIFFERENT pairs serialise to the IDENTICAL string (`chunk_id="doc::0", version="x"` and
`chunk_id="doc", version=":0:x"` both produced `"doc::0:x"`), which weakened the "structurally
impossible, not merely policy" claim into "policy-shaped, with an unescaped-delimiter gap in a
pipeline-controlled/content-author-controlled field, never externally attacker-controlled". The
key is now one flat sequence of `\x1e`-separated positional fields — the question, then each
sorted chunk's id, version and content hash as three separate fields (never concatenated together
before joining), then the model and prompt version — so no two different sets of inputs can
serialise to the same string purely through delimiter placement;
`backend/tests/test_cache.py::test_build_cache_key_no_longer_collides_on_the_documented_separator_ambiguity`
proves the documented collision pair now yields different keys. The "structurally impossible"
claim above is accurate under this encoding — the one remaining assumption, that no field value
literally contains `\x1e`, is the same one the whole key already rested on, not a new one.

**Hardening the version tag with a content hash (DA-cache-A-1, fixed in follow-up block
cache-A-fix).** The `version` field in point 2 above is `retrieval.RetrievedChunk.version` — a
document-level editorial tag set from ingestion frontmatter (`indexing.py`/
`ingestion/pipeline.py`), narrower than T15.7.1's own wording ("chunk content versions/hashes").
A content author can re-ingest an edited document without bumping that tag, leaving `chunk_uid`
AND `version` identical before/after the edit even though the TEXT differs — the key would then
stay the same and a stale pre-edit answer could be served for up to
`ANSWER_CACHE_TTL_SECONDS` (3600s default) after the edit. `CacheKeyInputs` now also takes
`chunk_texts` — each chunk's raw retrieved text, positionally aligned with
`retrieved_chunk_ids`/`chunk_versions` — and `build_cache_key` folds a SHA-256 hash of each one
into the key (`cache.py`'s own `_content_hash`), **in addition to**, not instead of, the version
tag: the version tag still contributes to the key (cheap, already-present signal), and the
content hash is correct-by-construction regardless of whether a human remembered to bump it.
**Call-site contract:** the eventual `generation.py` caller must pass each retrieved chunk's raw
`.text` (`retrieval.RetrievedChunk.text`, already available at the "AFTER retrieval" call site
T15.7.1 names) as `chunk_texts` to `answer_cache_lookup`/`answer_cache_store` — `rag_app.cache`
hashes it internally, so the caller never needs to agree on a hashing algorithm or hash it
itself. This changed only `cache.py`/`assistant/core.py` (both already this block's `touches`);
`generation.py` itself remains untouched, per this block's own brief.
`backend/tests/test_cache.py::test_build_cache_key_changes_when_chunk_text_is_edited_without_a_version_bump`
proves the key now changes on a same-id/same-version, different-text edit.

**Bypass rules (T15.7.2)**, checked before any key is built (`check_eligibility`): a follow-up or
any turn that used conversation memory (`summary`/`last_turn`), a non-`security` intent, a
question flagged as containing personal data, an abstention, or a streaming error never touches
the cache, read or write. The question text itself is never stored — only ever hashed into the
key — so the cache's own storage cannot be mined for "what did someone ask".

**Storage (T15.7.1):** in-process `AnswerCache`, an `OrderedDict`-backed LRU with a `time.
monotonic()` TTL, one lock per instance. "No migration; cleared on restart; Postgres only if
replicas > 1" — today's deployment targets never run more than one backend replica (Docker
Compose; Azure Container Apps' current scale-0/1 config), so the Postgres-backed shared variant
is not built. `invalidate_all()` gives a full flush for a corpus re-index, a model switch
(14.7-switch) or an admin purge, same as T15.7.3 asks for the hooks that call it.

**Provider prompt caching (T15.7.4, option 7):** `extract_provider_cache_usage` reads
`usage.prompt_tokens_details.cached_tokens`/`usage.prompt_tokens` out of a raw OpenAI/Azure-shaped
`usage` mapping and records both through `rag_app.metrics.observe_answer_cache_provider_usage` —
proven against a synthetic payload shaped like Azure's real one.

**Metrics (T15.7.5):** `secrag_answer_cache_outcome_total{outcome=hit|miss|error|stale_skip}`
(`error` added by `cache-A-fix`'s A-1 fail-open, `stale_skip` added by `cache-A-fix2`'s
DA-cache-A-fix-1, both see below), `secrag_answer_cache_bypass_total{reason=...}`,
`secrag_answer_cache_provider_cached_tokens_total`/`..._prompt_tokens_total` — all unlabelled by
question/chunk/user text, added to `SAFE_METRIC_LABELS`/the `rag_app.features` registry entry
(`rag-answer-cache`, `stage="dormant"`).

## cache-A-fix: A-1/M-1/M-3 (2026-12-05 audit of block cache-A)

Block 15-D wired the cache into `generation.py`/`ingestion.py`/`purger.py` as planned above; a
read-only audit of the result (`status/proposals/2026-12-05_auditoria-cache-A.md`) found one real
**thread-safety bug (A-1)**, one real **cross-process invalidation gap (M-1)** and one real
**config-robustness gap (M-3)** — fixed in this follow-up block, `cache-A-fix`, per the project
rule that a confirmed bug is fixed in the next block, never parked. The hardening items the same
audit found (no stampede/singleflight protection, per-pod cache in k8s, no Phase-21 e2e test yet)
are **not** bugs and are **not** fixed here — tracked as **DEBT-085**.

**A-1 — thread-safety + fail-open.** `AnswerCache`'s own docstring always claimed "a single lock
guards every read and write", but `__init__` never actually created one: `get`/`put`/
`invalidate_all` raced on the same `OrderedDict` (every `/chat` request runs its own thread,
`api/conversations.py`), and an expired entry was evicted with `del self._entries[key]` — if a
second thread's `get` on the SAME key had already evicted it first, `del` raised `KeyError`,
which would have failed that user's whole `/chat`/`/chat/stream` request. Fixed:
`AnswerCache.__init__` now creates `self._lock = threading.Lock()`; `get`/`put`/`invalidate_all`/
`__len__` all run under it; the expiry branch uses `self._entries.pop(key, None)`. Defence in
depth on top of the lock (a cache bug must never fail the user's request even if some FUTURE
change reintroduces a race): `answer_cache_lookup`/`answer_cache_store` now catch ANY exception
from the cache itself, log a warning, record `outcome="error"` and fail OPEN — a lookup error
behaves exactly like a miss, a store error behaves exactly like "not stored, answer unaffected".
This also fixes the streaming call site's own risk (`generation.answer_question_stream` calls
`answer_cache_store` AFTER the answer is redacted, right before the final `StreamResult` is
yielded) with no change needed in `generation.py` itself: `answer_cache_store` can no longer
raise, so it can no longer prevent that yield and lose an already-generated, already-paid-for
answer. Proven by `backend/tests/test_cache.py::test_answer_cache_is_thread_safe_under_concurrent_get_put_invalidate`
(16 threads x 3000 mixed `get`/`put`/`invalidate_all` operations, `max_entries=4`, a 1ms TTL —
zero exceptions) and the two `..._fails_open_on_an_internal_cache_error` tests (a duck-typed cache
whose every method raises).

**M-1 — cross-process invalidation.** `invalidate_all()` only ever clears the CALLING process' own
cache. The indexing CLI (`python -m rag_app.indexing`) and the purger (its own container/CronJob,
role `secrag_purger`) each call it — but that is never the backend process serving cached answers,
so a corpus re-index or a GDPR purge never reached the backend at all (T15.7.3's own requirement,
unmet end-to-end). Fixed with a one-row, DB-backed generation counter
(`answer_cache_generation`, migration `0017_answer_cache_generation`, same "one row, `id = 1`"
shape as `master_key_fingerprint`, migration 0005): `rag_app.cache.bump_cache_generation` (called,
in its own `try/except`, right alongside each of the three existing `invalidate_all()` call sites
in `indexing.py`/`purger.py`) increments it; `rag_app.cache._CrossProcessGenerationTracker` polls
it from inside `answer_cache_lookup`, at most once every `_GENERATION_POLL_INTERVAL_SECONDS` (5s),
and flushes the in-process cache the first time the number changes. **Deliberately never opens its
own database connection** — it only ever reads the counter through the CALLER's own, already-open
`session` (the new `session` keyword `answer_cache_lookup` now takes; both `generation.py` call
sites pass their own retrieval `session` straight through). A fresh connection here would be its
own per-request cost and — the actual reason for this design — would reach a REAL database from
code paths several non-`db`-marked unit tests exercise directly (`backend/tests/test_cache.py`'s
own "No DB" contract, `test_generation.py`'s dormant-feature tests), tripping
`backend/tests/conftest.py`'s DA-B-3 live-database guard; `session=None` (every such test) is a
silent no-op instead. Proven by `backend/tests/test_cache.py`'s `_CrossProcessGenerationTracker`
unit tests (a fake, session-shaped stand-in: baseline-without-flushing on the first poll, flush on
a changed counter, throttling, fail-open on a DB error) and
`test_a_cross_process_generation_bump_invalidates_the_backend_cache`/
`test_a_completed_purge_bumps_the_cross_process_generation_counter` (`@pytest.mark.db`: two
genuinely separate `Session`s simulate two OS processes).

**M-3 — config robustness.** `ANSWER_CACHE_MAX_ENTRIES`/`ANSWER_CACHE_TTL_SECONDS` set to `0` (an
intuitive but WRONG way to try to "turn the cache off") used to pass straight through `Settings`
and only raise the first time something called `get_answer_cache()` — for `indexing.py`/
`purger.py` that is their own unconditional `invalidate_all()` call, i.e. AFTER real corpus/purge
data had already been written. Fixed in two layers: `Settings._answer_cache_values_when_enabled`
(a `model_validator`, so it runs on EVERY `Settings()` construction — API, the indexing CLI, Jobs
— not only at API-lifespan start-up like `validate_api_settings`) refuses `0`/negative values
while `ANSWER_CACHE_ENABLED` is `true`, with a message naming the correct fix
(`ANSWER_CACHE_ENABLED=false`); AND, independently, both `indexing.py`'s and `purger.py`'s cache
calls (`bump_cache_generation`, `get_answer_cache().invalidate_all()`) are now each wrapped in
their own `try/except` — so even a misconfiguration the validator above does not reach (e.g.
`ANSWER_CACHE_ENABLED=false` with `0` values, which the validator deliberately accepts) can never
turn an already-successful corpus write/purge into a reported failure. Proven by
`backend/tests/test_config.py`'s four new tests and
`test_indexing.py::test_index_chunks_never_crashes_when_the_cache_itself_is_broken`/
`test_purger.py::test_a_purge_never_crashes_when_the_answer_cache_itself_is_broken`.

## cache-A-fix2: DA-cache-A-fix-1/-2 (DA review of the above round)

The DA review of `cache-A-fix` found M-1's own fix incomplete: the tracker only ever flushed on a
*lookup*, so nothing stopped a request's own `answer_cache_store` from writing the answer it had
already generated from pre-purge/pre-reindex chunks if the generation counter bumped WHILE that
request was still generating (bounded only by generation latency, not the 5s poll) — "flushed
almost always, except this one race" (DA-cache-A-fix-1, HIGH). Fixed two ways, both in
`rag_app.cache`: (1) the caller now captures the generation its own `answer_cache_lookup` call
observed (`current_cache_generation()`, read right after that call — the same value
`_CrossProcessGenerationTracker.maybe_invalidate` just confirmed through the SAME `session`) and
threads it into `answer_cache_store` as `observed_generation`; before writing, the store re-checks
the counter through its OWN caller-supplied `session` (same no-new-connection rule as the lookup)
and skips the write (`outcome="stale_skip"`, added to `ANSWER_CACHE_OUTCOMES`) if the generation has
since changed. (2) Defence in depth, independent of (1): every in-memory cache entry now also
carries the generation it was written under (`AnswerCache.put`'s new `generation` keyword), and
`AnswerCache.get` treats an entry whose generation is older than the generation its caller currently
knows about as a miss (evicting it) — this catches a stale write that slipped past (1) for any
reason (no session available, a transaction snapshot that cannot yet see the bump) without waiting
for the next full `invalidate_all()`. Both `generation.py` call sites (`answer_question`/
`answer_question_stream`) thread `session`/`observed_generation` through exactly as they already did
for the lookup's own `session`.

**Worst-case exposure window, explicitly (DA-cache-A-fix-2, LOW/documentation):** before this round,
the window a purge/GDPR-erasure-triggered flush could fail to close was effectively unbounded — "the
NEXT flush, whenever that next lookup happens to be ≥5s after the bump, or never, falling back to the
3600s default TTL". After this round, the worst case is bounded by
`_GENERATION_POLL_INTERVAL_SECONDS` alone (5s): a request whose own lookup+store both finish within
the same 5s poll window the tracker has not yet repolled can still read a cached answer that is up to
5s stale relative to the true generation, but a request whose generation spans a confirmed bump (the
DA-cache-A-fix-1 race itself) can no longer re-populate the cache with it, and no residual window is
ever as wide as the TTL again. Proven by `backend/tests/test_cache.py`'s
`test_answer_cache_store_skips_the_write_when_the_generation_changed_since_the_lookup` (unit, fake
session) and `test_a_store_after_a_cross_process_generation_bump_is_skipped` (`@pytest.mark.db`, two
genuinely separate sessions simulating the same race the DA review described).

## Dormant today (X13, DEC-076) — not a self-reported boundary left by this block

15-D wired the cache module into the live request/invalidation paths; it stays **inert** behind
feature stage `rag-answer-cache` (`stage="dormant"`) + `Settings.answer_cache_enabled`
(`generation._answer_cache_enabled()` requires BOTH) until a reviewed decision flips the stage to
`"launched"` and 15-P's own Azure smoke passes — a correctness/permission-isolation control stays
fully built and tested but dormant rather than partially wired (X13), exactly as this ADR
originally planned; `cache-A-fix` does not change that gate, and does not switch the cache on.

## Deployment targets (X12)

- **Azure Container Apps** (current scale-0/1 config) and **Docker Compose** (one backend
  container): a single process, so the in-process cache behaves exactly as designed — no gap.
- **Local Kubernetes** (the only `replicas > 1`-capable target today): each replica keeps its own,
  independent cache. This is a **lower hit rate**, never a correctness problem — every replica
  only ever serves answers built from its own callers' permission-filtered retrieval, so no
  cross-replica staleness can leak across a permission boundary. A shared (Postgres-backed) cache
  is the documented, not-yet-built follow-up T15.7.1 itself names for this case.
- No Azure-only/local-only code branch: the module is identical on every target; only whether
  anything calls it (today: nothing, on any target) differs.

## Consequences

- A future caller gets one small, already-tested module instead of ad-hoc caching logic scattered
  across `generation.py`; the permission-isolation property is proven once, here, rather than
  re-derived at each call site.
- The cache cannot drift ahead of what is actually wired: `stage="dormant"` in the registry and
  this ADR's own boundary section both say, truthfully, that nothing calls it yet.
- `answer_cache_enabled`/`answer_cache_max_entries`/`answer_cache_ttl_seconds` exist as `Settings`
  fields today with no observable effect — the one minor cost of shipping the flag ahead of its
  call site, instead of inventing it again at integration time.
