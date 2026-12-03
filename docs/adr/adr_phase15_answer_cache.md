# ADR phase 15 — Permission-safe answer cache (block cache-A, DEC-068 = options 4 + 7)

- **Status:** Done for T15.7.1–T15.7.5 (the cache module itself, its bypass rules, its
  in-process LRU/TTL store, provider prompt-caching measurement, and the security tests
  proving the cross-user isolation property). **Dormant (X13, DEC-076)** — not yet called from
  the live chat flow; see "Self-reported boundary" below. T15.7.6's full golden-set-v2 replay
  through the real pipeline is a follow-up of the same wiring.
- **Branch:** `blk/cache-A` (worktree-policy-v2, from `next`).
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
2. the **exact, sorted** chunk ids + content versions the asking user's own, already
   permission-filtered retrieval returned for this turn;
3. the model/deployment actually used to generate;
4. a caller-supplied prompt version (bumped whenever the system prompt/instructions change).

Keying on the *retrieved set* rather than the *raw question* is what makes a cross-permission
leak structurally impossible, not merely policy: two askers whose permission-filtered retrieval
returns different chunks for the same words get different keys by construction, so the second
asker's lookup can only ever be a miss against the first asker's entry. The one case that DOES
share a cache entry across users — identical retrieved chunk ids/versions — is exactly the case
that is safe, because it only ever reflects a shared read permission, never a bypass of one. This
same property holds unchanged once Phase 21's ACLs exist: retrieval already does the permission
filtering before this module ever sees the result, so T15.7.5's "no redesign needed" claim is a
consequence of the design, not an assumption bolted on afterwards.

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

**Metrics (T15.7.5):** `secrag_answer_cache_outcome_total{outcome=hit|miss}`,
`secrag_answer_cache_bypass_total{reason=...}`,
`secrag_answer_cache_provider_cached_tokens_total`/`..._prompt_tokens_total` — all unlabelled by
question/chunk/user text, added to `SAFE_METRIC_LABELS`/the `rag_app.features` registry entry
(`rag-answer-cache`, `stage="dormant"`).

## Self-reported boundary — not yet wired into the live request path (X13, DEC-076)

**This is the design's own, explicitly accepted limitation, not an oversight hidden elsewhere.**
Every piece above is fully built and unit/security tested, but `rag_app.cache.answer_cache_
lookup`/`answer_cache_store` (re-exported from `rag_app.assistant.core`, the "called from
assistant/core.py AFTER retrieval" integration point T15.7.1 names) are **not called from
`generation.answer_question`/`answer_question_stream`** — the only places that actually have a
retrieved chunk list and a generated answer to cache. Those functions live in `generation.py`,
owned by block **15-D**, which is **not done this phase** (Changes-since-plan item (1) of this
block's brief: `generation.py` is out of this block's own `touches`, and any prompt-prefix
reordering for T15.7.4 must wait for 15-D regardless). Three further invalidation call sites
(corpus re-index, the model-switch admin action, the admin purge action) are in the same
position — `invalidate_all()` exists, but nothing calls it yet, because none of `ingestion.py`/
`purger.py`/the model-switch admin route are in this block's `touches` either.

Because this is a correctness/permission-isolation control, not a performance nicety, shipping it
**inert rather than partially wired** is the deliberate, reviewed choice (X13: "a correctness
control stays dormant rather than half-built"). The `answer_cache_enabled` setting
(`rag_app.config`, default `true` locally, to be set `false` on the Azure Container App until
15-P's own smoke) therefore has **no observable effect today** either way — it exists so the
eventual call site in `generation.py` has one place to read, not because anything reads it yet.

**Follow-up for 15-D** (tracked in `status/blocks/cache-A.md`, not silently dropped):

1. In `generation.answer_question`/`answer_question_stream`, after retrieval and before
   generation, call `answer_cache_lookup` with the real retrieved chunk ids/versions, model and a
   prompt-version tag; on a hit, skip the LLM call and return/stream the cached answer+citations.
2. After a fresh generation, call `answer_cache_store` with the same inputs plus the new answer.
3. Reorder the system prompt/instructions into a stable prefix (T15.7.4's other half) and call
   `extract_provider_cache_usage` on the real Azure response `usage` payload.
4. Wire `invalidate_all()` into corpus re-index, the model-switch admin action and the admin purge
   action (T15.7.3).
5. Once wired, re-run T15.7.6's golden-set-v2 repeated-question replay through the **real**
   pipeline (this block's `test_repeated_question_replay_returns_the_identical_answer_from_cache`
   proves the identical-answer property at the module level only, against synthetic data — not a
   substitute for the live-pipeline replay T15.7.6 actually asks for) and confirm the latency gate
   is unchanged.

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
