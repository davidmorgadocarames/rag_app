# Feature Map

> **GENERATED** by `python -m rag_app.features map` from `backend/src/rag_app/features.py`'s `REGISTRY`/`FEATURE_DOCS` + `docs/APP_FLOW.md`. Never hand-edit this file -- regenerate it instead; `backend/tests/test_feature_map.py` fails the build the moment this file drifts from the generator.

## How to verify a feature

1. Find the feature's row below (id, page, prerequisites, e2e spec(s)).
2. Run `scripts/dev/verify.sh <feature-id> [--base-url URL]` (T13.17.3): it looks up this same map, brings up what the feature needs locally (or targets `--base-url`), runs the covering e2e spec(s) with Playwright, and writes evidence (screenshots + log) to a folder it prints.
3. Exit code: `0` PASS, `1` FAIL, `2` BLOCKED (no covering spec for this id, or a missing prerequisite -- e.g. nothing reachable at `--base-url`).
4. A feature with no e2e spec (see the coverage table below) can still be checked with its own health/quality probe: `python -m rag_app.devtools.registry_check`.
5. DA-HB-2: the **mode** column below says whether a feature's covering spec(s) create/change real remote state (`mutating` -- account creation, e-mail sending, erasure, a lab run) or only read it (`read-only`). Against a remote `--base-url`, `scripts/dev/verify.sh` refuses a `mutating` feature unless `--allow-remote-writes` is also passed; a `read-only` feature needs no flag.
6. `FeatureEntry.switchable` (default `False`, not shown as its own column -- no entry sets it `True` as of this commit) is the ONLY way a feature can ever be a rollout target at all; a security/privacy/stack/admin/quality control never opts in, by construction. See `docs/adr/adr_phase15_switches.md`'s "Rollout enforcement" section.

## Features by group

### Stack

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `stack-health-endpoint` | Liveness endpoint (/health) | 11a | enabled | launched | N/A -- infrastructure (no user-facing page) | `GET /health` registered | — | read-only |
| `stack-coldstart-warmup` | Cold-start warm-up (background Ollama embed, lifespan + GET /wake) | 13-J4 | enabled | launched | /login, /chat (background) + GET /wake (BFF-proxied) | `GET /wake` registered | `wakeup.spec.ts`, `wakeup-slow.spec.ts`, `wakeup-pipeline.spec.ts` | read-only |
| `stack-postgres` | Postgres | 11a | enabled | launched | N/A -- infrastructure | `probe_postgres` (custom) | — | read-only |
| `stack-migrations` | Alembic migrations | 11a | enabled | launched | N/A -- infrastructure | `probe_migrations` (custom) | — | read-only |
| `stack-embeddings` | Embeddings (Ollama bge-m3) | 11a | enabled | launched | N/A -- infrastructure | `probe_embeddings_configured` (custom) | — | read-only |
| `stack-reranker` | Cross-encoder reranker (shared, quantized) | 11b | enabled | launched | N/A -- infrastructure | `probe_reranker_configured` (custom) | — | read-only |
| `stack-llm-provider` | LLM provider (Ollama / Azure OpenAI) | 10 | enabled | launched | N/A -- infrastructure | `probe_llm_provider_configured` (custom) | — | read-only |
| `stack-prometheus` | Prometheus metrics (in-process registry) | 11b | enabled | launched | N/A -- infrastructure (admin Latency panel reads it) | `probe_prometheus` (custom) | — | read-only |

**`stack-health-endpoint`** -- Liveness endpoint (/health)

- Prerequisites: none
- User steps: GET /health
- Observable result: 200 with a liveness payload
- Key source files: `backend/src/rag_app/api/app.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`

**`stack-coldstart-warmup`** -- Cold-start warm-up (background Ollama embed, lifespan + GET /wake)

- Prerequisites: none for /wake; an account for /login, /chat
- User steps: load /login or /chat after >=5 min idle (Azure scale-to-zero) or call GET /wake
- Observable result: the 'Waking the server up...' banner clears once the backend responds; secrag_ollama_warmup_total increments
- Key source files: `backend/src/rag_app/warmup.py`, `frontend/lib/wakePing.ts`, `frontend/lib/wakeUp.ts`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`

**`stack-postgres`** -- Postgres

- Prerequisites: a live DATABASE_URL
- User steps: SELECT 1 through the probe
- Observable result: probe status ok/degraded/down in the admin Overview panel
- Key source files: `backend/src/rag_app/db/session.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/BACKEND_SCHEMA.md`

**`stack-migrations`** -- Alembic migrations

- Prerequisites: a live, migrated DATABASE_URL
- User steps: alembic upgrade head; probe reads alembic_version
- Observable result: probe ok once alembic_version is populated
- Key source files: `backend/src/rag_app/db/models.py`, `backend/alembic/`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/BACKEND_SCHEMA.md`

**`stack-embeddings`** -- Embeddings (Ollama bge-m3)

- Prerequisites: OLLAMA_HOST + EMBED_MODEL configured
- User steps: any chat question (first embed call)
- Observable result: probe reports the configured embed model; a real call succeeds in chat
- Key source files: `backend/src/rag_app/embeddings.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase11_stability.md`

**`stack-reranker`** -- Cross-encoder reranker (shared, quantized)

- Prerequisites: RERANKER_MODEL/RERANKER_REVISION configured
- User steps: any security question (hybrid retrieval always reranks before generation)
- Observable result: probe reports the configured model, '(loaded)' once warmed
- Key source files: `backend/src/rag_app/reranking.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase11_stability.md`

**`stack-llm-provider`** -- LLM provider (Ollama / Azure OpenAI)

- Prerequisites: LLM_PROVIDER + its own endpoint/model configured
- User steps: any chat question
- Observable result: probe reports 'configured: ollama' or 'configured: azure_openai'
- Key source files: `backend/src/rag_app/llm.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase10_azure.md`

**`stack-prometheus`** -- Prometheus metrics (in-process registry)

- Prerequisites: none
- User steps: GET /metrics, or open the admin Latency panel
- Observable result: Prometheus text exposition with the chat-stage histograms
- Key source files: `backend/src/rag_app/metrics.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase13_dashboard.md`

### RAG

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `rag-hybrid-retrieval` | Hybrid retrieval (pgvector + BM25, RRF fusion) | 11a | enabled | launched | /chat | `rag_app.retrieval` importable | `auth.spec.ts` | mutating |
| `rag-rerank` | Cross-encoder rerank | 11b | enabled | launched | /chat | `rag_app.reranking` importable | `auth.spec.ts` | mutating |
| `rag-generation-groundedness` | Generation + groundedness check | 11a | enabled | launched | /chat | `rag_app.generation` importable | `auth.spec.ts` | mutating |
| `rag-abstention` | Abstention (no reliable source) | 11a | enabled | launched | /chat | `rag_app.generation` importable | — | read-only |
| `rag-chitchat` | Chit-chat (incl. typo-tolerant small talk) | 12b | enabled | launched | /chat | `rag_app.generation` importable | — | read-only |
| `rag-sse-token-usage` | Streaming answers (SSE) + token usage | 11a | enabled | launched | /chat | `POST /chat/stream` registered | `auth.spec.ts` | mutating |
| `rag-agentic-router` | Agentic router (query-rewrite retry, CRAG-lite) | 11b | retained-not-adopted | launched | N/A -- retained-not-adopted, not wired into /chat | `rag_app.agentic` importable | — | read-only |
| `rag-answer-cache` | Permission-safe answer cache (exact-match, keyed after retrieval) | 15 | enabled | dormant | N/A today -- no UI/route of its own; dormant (X13): wired into generation.answer_question/answer_question_stream, inert (never looks up, never stores) until FeatureEntry('rag-answer-cache').stage is flipped to 'launched' | `rag_app.cache` importable | — | read-only |

**`rag-hybrid-retrieval`** -- Hybrid retrieval (pgvector + BM25, RRF fusion)

- Prerequisites: auth; seeded corpus
- User steps: ask a security question
- Observable result: citations reference real, relevant chunks (pgvector + BM25, RRF-fused)
- Key source files: `backend/src/rag_app/retrieval.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`
- Chat capability sentence (EN/ES): "answer questions grounded in {domain}, with citations" / "responder preguntas basándome en {domain}, con citas"

**`rag-rerank`** -- Cross-encoder rerank

- Prerequisites: auth; seeded corpus
- User steps: ask a security question
- Observable result: the top cited chunk is the cross-encoder's top pick, not just RRF's
- Key source files: `backend/src/rag_app/reranking.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase11_stability.md`

**`rag-generation-groundedness`** -- Generation + groundedness check

- Prerequisites: auth; seeded corpus
- User steps: ask a security question
- Observable result: an answer grounded in the retrieved chunks, or abstention when it is not
- Key source files: `backend/src/rag_app/generation.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`

**`rag-abstention`** -- Abstention (no reliable source)

- Prerequisites: auth; a question with no reliable source in the corpus
- User steps: ask something the corpus cannot answer
- Observable result: the dignified 'No reliable source in the corpus' card, no fabricated content
- Key source files: `backend/src/rag_app/generation.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`
- Chat capability sentence (EN/ES): "tell you honestly when something is not covered in {domain}, instead of making an answer up" / "decirte con honestidad cuando algo no está cubierto en {domain}, en lugar de inventar una respuesta"

**`rag-chitchat`** -- Chit-chat (incl. typo-tolerant small talk)

- Prerequisites: auth
- User steps: send a greeting/small-talk message (e.g. 'hello', even misspelled)
- Observable result: an instant, non-sourced reply with no retrieval/citations/abstention
- Key source files: `backend/src/rag_app/generation.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`
- Chat capability sentence (EN/ES): "chat casually (greetings, thanks, small talk)" / "charlar de forma distendida (saludos, agradecimientos, charla informal)"

**`rag-sse-token-usage`** -- Streaming answers (SSE) + token usage

- Prerequisites: auth
- User steps: send any chat message
- Observable result: conversation -> stage -> token... -> done SSE events; token usage per answer
- Key source files: `backend/src/rag_app/api/app.py`, `frontend/lib/api.ts`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`
- Chat capability sentence (EN/ES): "stream the answer live, as it is generated" / "mostrar la respuesta en directo, a medida que se genera"

**`rag-agentic-router`** -- Agentic router (query-rewrite retry, CRAG-lite)

- Prerequisites: none (code kept, not routed)
- User steps: n/a
- Observable result: module importable; not reachable through the product
- Key source files: `backend/src/rag_app/agentic.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase11_stability.md`

**`rag-answer-cache`** -- Permission-safe answer cache (exact-match, keyed after retrieval)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `16b-P`
- Prerequisites: none observable today -- see 'steps' below
- User steps: inert end-to-end while dormant; backend/tests/test_cache*.py and backend/tests/security/test_answer_cache*.py exercise rag_app.cache directly (build_cache_key, check_eligibility, AnswerCache.get/put, answer_cache_lookup/answer_cache_store, extract_provider_cache_usage); backend/tests/test_generation.py's cache-wiring tests monkeypatch the stage to 'launched' to prove the real pipeline hits/misses correctly
- Observable result: unit/security tests pass; ANSWER_CACHE_OUTCOME_TOTAL/ANSWER_CACHE_BYPASS_TOTAL counters move under those tests, never under real chat traffic until the feature is launched
- Key source files: `backend/src/rag_app/cache.py`, `backend/src/rag_app/assistant/core.py`, `backend/src/rag_app/generation.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase15_answer_cache.md`

### Assistant

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `assistant-conversational-core` | Shared conversational core (fast path + LLM router) | 14-B2 | enabled | launched | /chat | `rag_app.assistant.core` importable | `auth.spec.ts` | mutating |

**`assistant-conversational-core`** -- Shared conversational core (fast path + LLM router)

- Prerequisites: auth; a question not an exact greeting/thanks/farewell
- User steps: send a message that is NOT an exact greeting (e.g. a misspelled 'hol', a follow-up, an off-topic question)
- Observable result: the message is classified (chitchat/security/followup/ambiguous/off_topic) by the LLM router instead of the old binary classifier -- a security question still retrieves+cites as before; a misclassified/invalid router reply degrades to the same grounded security path (never bypasses retrieval/citation). T14.2.5/T14.2.6 (block 14-C1): a follow-up in the SAME conversation (``/chat/stream``, the only chat entry point today -- it carries the conversation) now has the previous turn and a bounded structured summary available to the router, written back after every answered turn except an exact fast-path greeting/thanks/farewell (14-C1-fix: that case is already exempt from the daily cap and must not cost a second LLM call; best-effort otherwise: a dropped/unreachable update never breaks the turn). T14.2.7 (block 14-C2): retrieval now searches with the router's resolved, English standalone_query instead of the raw message -- a follow-up like 'where does it rank?' now retrieves the actual document, not just the right intent label; the streamed/returned answer still addresses the original message, in the user's own language. T14.3.1/T14.3.3/T14.3.4 (block 14-D1): an 'ambiguous' message gets the router's own clarifying question (no extra LLM call, asks instead of guessing); an 'off_topic' message gets a polite, LLM-phrased redirect; neither retrieves. Every abstention (no matching chunks, or an ungrounded answer) is now an LLM-phrased conversational reply, in the user's own language, instead of a fixed English sentence -- it may rephrase or point at a related topic retrieval actually found, but never invents a claim about the original question.
- Key source files: `backend/src/rag_app/assistant/core.py`, `backend/src/rag_app/assistant/router.py`, `backend/src/rag_app/assistant/fast_path.py`, `backend/src/rag_app/assistant/memory.py`, `backend/src/rag_app/assistant/replies.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase14_assistant.md`
- Chat capability sentence (EN/ES): "remember the earlier part of this conversation, so you can ask a follow-up question" / "recordar la parte anterior de esta conversación, para que puedas hacer una pregunta de seguimiento"

### Quality

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `quality-eval-vs-baseline` | Eval vs baseline (golden set) | 11a | enabled | launched | N/A -- CI/offline (admin Quality panel shows the last run's aggregate) | `rag_app.eval.benchmark` importable | — | read-only |
| `quality-judge-kappa` | Correctness judge (Cohen's kappa validated) | 11a | enabled | launched | N/A -- CI/offline | `rag_app.eval.judge` importable | — | read-only |
| `quality-per-stage-latency` | Per-stage latency benchmark | 11b | enabled | launched | /admin -&gt; Latency panel | `rag_app.eval.latency` importable | `admin-dashboard.spec.ts` | mutating |
| `quality-misspelling-probe` | Misspelling tolerance (query typo robustness) | 13 | enabled | launched | N/A -- CI/offline (`registry` gate step) | quality probe: misspelling-tolerance, misspelling-tolerance-variants | — | read-only |

**`quality-eval-vs-baseline`** -- Eval vs baseline (golden set)

- Prerequisites: golden set + a live stack
- User steps: run the `eval` gate step, or load the admin Quality panel
- Observable result: pass rate vs baseline/floors
- Key source files: `backend/src/rag_app/eval/benchmark.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/DEFINITION_OF_DONE.md`

**`quality-judge-kappa`** -- Correctness judge (Cohen's kappa validated)

- Prerequisites: golden set + a live stack
- User steps: run the `eval` gate step
- Observable result: judge agreement (Cohen's kappa) against the human-labelled set
- Key source files: `backend/src/rag_app/eval/judge.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/DEFINITION_OF_DONE.md`

**`quality-per-stage-latency`** -- Per-stage latency benchmark

- Prerequisites: auth + role=admin + MFA step-up
- User steps: open the admin dashboard's Latency panel
- Observable result: per-stage p50/p95 waterfall from this replica's own histogram
- Key source files: `backend/src/rag_app/eval/latency.py`, `backend/src/rag_app/metrics.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase11_stability.md`

**`quality-misspelling-probe`** -- Misspelling tolerance (query typo robustness)

- Prerequisites: golden set + a live stack
- User steps: ask a question with a single-typo word
- Observable result: the expected document is still retrieved despite the typo
- Key source files: `backend/src/rag_app/features.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase13_dashboard.md`

### Identity

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `identity-registration-verification` | Registration + email verification | 11a | enabled | launched | /signup, /verify | `POST /auth/register` registered | `auth.spec.ts` | mutating |
| `identity-login-sessions` | Login + server-side sessions | 11a | enabled | launched | /login | `POST /auth/login` registered | `auth.spec.ts`, `wakeup.spec.ts` | mutating |
| `identity-lockout` | Login lockout (exponential back-off) | 12b | enabled | launched | /login | `rag_app.lockout` importable | — | read-only |
| `identity-mfa` | MFA (TOTP enrol/confirm + step-up, recovery codes) | 12b | enabled | launched | /account/security | `POST /account/mfa/step-up` registered | `mfa.spec.ts`, `admin-dashboard.spec.ts` | mutating |
| `identity-email-verification-reset` | Email verification/reset links (SMTP; ACS SMTP on Azure) | 11a | enabled | launched | /verify, /forgot-password, /reset | `rag_app.emailer` importable | `auth.spec.ts` | mutating |
| `identity-password-policy-reset` | Password policy + reset | 12b | enabled | launched | /signup, /reset | `rag_app.password_policy` importable | — | read-only |
| `identity-permission-map` | Permission map (require_permission_and_mfa) | 12b | enabled | launched | /admin/* (enforced server-side) | `rag_app.authz` importable | `admin.spec.ts` | mutating |

**`identity-registration-verification`** -- Registration + email verification

- Prerequisites: none
- User steps: register with email + password; click the emailed verification link
- Observable result: generic 202 on register; account usable after verification
- Key source files: `frontend/app/login/`, `backend/src/rag_app/api/app.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-login-sessions`** -- Login + server-side sessions

- Prerequisites: a verified account
- User steps: open the vault door (ABRIR), enter credentials, press ENTER
- Observable result: redirect to /chat; __Host-secrag_session + __Host-secrag_csrf cookies set
- Key source files: `frontend/components/VaultDoor.tsx`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-lockout`** -- Login lockout (exponential back-off)

- Prerequisites: several failed login attempts for the same account/IP
- User steps: fail login repeatedly
- Observable result: exponential back-off; secrag_lockout_hits_total increments
- Key source files: `backend/src/rag_app/lockout.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-mfa`** -- MFA (TOTP enrol/confirm + step-up, recovery codes)

- Prerequisites: auth
- User steps: start enrolment, scan/enter the QR secret, submit the 6-digit code, then step up
- Observable result: a real QR <svg>, 'Two-factor authentication is enabled.', then 'MFA verified.'
- Key source files: `frontend/app/account/security/page.tsx`, `frontend/components/QrCode.tsx`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-email-verification-reset`** -- Email verification/reset links (SMTP; ACS SMTP on Azure)

- Prerequisites: none (reached by email, not a session)
- User steps: follow the emailed link, then submit the page's own form
- Observable result: email delivered (Mailpit locally); generic response either way
- Key source files: `backend/src/rag_app/emailer.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-password-policy-reset`** -- Password policy + reset

- Prerequisites: none
- User steps: submit a password that violates the policy
- Observable result: a clear validation error; policy enforced server-side too
- Key source files: `backend/src/rag_app/password_policy.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`identity-permission-map`** -- Permission map (require_permission_and_mfa)

- Prerequisites: auth; role=admin; MFA step-up
- User steps: call an /admin/* endpoint without the right role/step-up
- Observable result: 403/redirect to the denied placeholder, never admin content
- Key source files: `backend/src/rag_app/authz.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`

### Abuse

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `abuse-rate-limiting` | Rate limiting (token bucket) | 11a | enabled | launched | N/A -- backend middleware | `rag_app.ratelimit` importable | — | read-only |
| `abuse-signup-risk` | Signup risk scoring (disposable domains + velocity) | 12b | enabled | launched | /signup (server-side decision) | `rag_app.risk` importable | — | read-only |
| `abuse-signed-client-ip` | Signed client IP (BFF -&gt; backend) | 12a | enabled | launched | N/A -- BFF -&gt; backend internal header | `rag_app.client_ip` importable | — | read-only |
| `abuse-email-abuse-limits` | Email abuse limits (per-IP/recipient/global) | 12b | enabled | launched | N/A -- backend limiter | `rag_app.email_abuse` importable | — | read-only |

**`abuse-rate-limiting`** -- Rate limiting (token bucket)

- Prerequisites: repeated requests over the configured bucket
- User steps: exceed the per-user/IP token bucket
- Observable result: 429; secrag_rate_limit_hits_total increments
- Key source files: `backend/src/rag_app/ratelimit.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`abuse-signup-risk`** -- Signup risk scoring (disposable domains + velocity)

- Prerequisites: a disposable-domain address or high signup velocity
- User steps: register from a disposable domain, or many times quickly
- Observable result: 403, no account created; secrag_signup_blocked_total increments
- Key source files: `backend/src/rag_app/risk.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase12_security_baseline.md`

**`abuse-signed-client-ip`** -- Signed client IP (BFF -> backend)

- Prerequisites: a request through the Next.js BFF
- User steps: any /api/* call
- Observable result: rate limits key on the real caller, not the shared Azure address
- Key source files: `backend/src/rag_app/client_ip.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`

**`abuse-email-abuse-limits`** -- Email abuse limits (per-IP/recipient/global)

- Prerequisites: repeated verification/reset emails to the same target
- User steps: trigger many verification/reset emails quickly
- Observable result: further sends refused per-IP/recipient/globally
- Key source files: `backend/src/rag_app/email_abuse.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/security/THREAT_MODEL.md`

### Privacy

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `privacy-encrypted-conversations` | Encrypted conversations (per-user key) | 6 | enabled | launched | /chat, /history | `rag_app.crypto` importable | — | read-only |
| `privacy-asynchronous-erasure` | Asynchronous erasure (crypto-shred + batched purge) | 11b | enabled | launched | /account (self) or /admin (an admin erasing another account) | `DELETE /account` registered | `admin-dashboard.spec.ts` | mutating |
| `privacy-deletion-replay` | Deletion replay (restore safety) | 11b | enabled | launched | N/A -- restore-safety, no direct UI | `rag_app.erasure` importable | — | read-only |

**`privacy-encrypted-conversations`** -- Encrypted conversations (per-user key)

- Prerequisites: auth
- User steps: send a chat message
- Observable result: message/title rows stored encrypted under the user's own wrapped key
- Key source files: `backend/src/rag_app/crypto.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase06_gdpr_erasure.md`

**`privacy-asynchronous-erasure`** -- Asynchronous erasure (crypto-shred + batched purge)

- Prerequisites: auth (self), or auth + role=admin + MFA step-up (admin erase)
- User steps: Delete my data -> confirm, or the admin Erasure panel's Erase-an-account form
- Observable result: 202 Accepted; crypto-shred immediately; remaining rows purged within 24h
- Key source files: `backend/src/rag_app/erasure.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase06_gdpr_erasure.md`
- Chat capability sentence (EN/ES): "delete your account and your data on request" / "eliminar tu cuenta y tus datos si lo solicitas"

**`privacy-deletion-replay`** -- Deletion replay (restore safety)

- Prerequisites: a restored backup with pending tombstones
- User steps: restore a backup taken after an erasure
- Observable result: tombstoned rows are deleted again on restore, never resurrected
- Key source files: `backend/src/rag_app/erasure.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase06_gdpr_erasure.md`

### Browser security

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `browser-security-headers` | Security headers (CSP, nosniff, referrer policy, no-store) | 12a | enabled | launched | every page | `rag_app.api.app` importable | `security-headers.spec.ts` | mutating |
| `browser-csp-reports` | CSP violation reports (/csp-report) | 12a | enabled | launched | N/A -- browser-sent, no user-facing page | `POST /csp-report` registered | `security-headers.spec.ts` | mutating |
| `browser-exposed-files` | Exposed-files check (.git/.env/source maps never served) | 12b | enabled | launched | N/A -- infrastructure | `probe_exposed_files` (custom) | — | read-only |

**`browser-security-headers`** -- Security headers (CSP, nosniff, referrer policy, no-store)

- Prerequisites: none
- User steps: load any page
- Observable result: CSP/nosniff/referrer-policy/no-store headers present, zero CSP violations
- Key source files: `backend/src/rag_app/api/app.py`, `frontend/proxy.ts`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`

**`browser-csp-reports`** -- CSP violation reports (/csp-report)

- Prerequisites: a real CSP violation in the browser
- User steps: trigger a CSP violation (e.g. an injected inline script)
- Observable result: POST /csp-report accepted; secrag_csp_reports_total increments
- Key source files: `backend/src/rag_app/api/app.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/TRD.md`

**`browser-exposed-files`** -- Exposed-files check (.git/.env/source maps never served)

- Prerequisites: none
- User steps: request .git/.env/a source map from the live app
- Observable result: never served (backend mounts no StaticFiles app at all)
- Key source files: `backend/tests/security/test_exposed_files.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`

### Azure-only

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `azure-internal-ingress` | Internal ingress (backend has no public URL) | 12b | enabled | launched | N/A -- Azure-only property, not observable locally | none | — | read-only |

**`azure-internal-ingress`** -- Internal ingress (backend has no public URL)

- Prerequisites: Azure Container Apps
- User steps: try to reach the backend's URL directly from outside the environment
- Observable result: unreachable -- internal ingress only, the frontend/BFF is the only public URL
- Key source files: `docs/TRD.md`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/TRD.md`

### Admin

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `admin-api` | Admin API (/admin/*, permission + MFA step-up gated) | 12b | enabled | launched | /admin | `GET /admin/ping` registered | `admin.spec.ts`, `admin-dashboard.spec.ts` | mutating |
| `admin-defence-lab` | Defence lab (THREAT_MODEL-catalogue probes, CLI + admin button) | 13 | enabled | launched | /admin -&gt; Defence lab tab (local only, LAB_ENABLED) | `GET /admin/lab/runs` registered | `admin-dashboard.spec.ts` | mutating |

**`admin-api`** -- Admin API (/admin/*, permission + MFA step-up gated)

- Prerequisites: auth; role=admin; MFA set on the session
- User steps: open /admin
- Observable result: the denied placeholder for anyone else; the real dashboard for an admin
- Key source files: `frontend/app/admin/page.tsx`, `backend/src/rag_app/api/app.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase13_dashboard.md`

**`admin-defence-lab`** -- Defence lab (THREAT_MODEL-catalogue probes, CLI + admin button)

- Prerequisites: auth; role=admin; MFA step-up; LAB_ENABLED=true; ENV != prod
- User steps: open the Defence lab tab, press Run probes
- Observable result: pass/fail per THREAT_MODEL-catalogue probe id, with history
- Key source files: `frontend/app/admin/page.tsx`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_phase13_dashboard.md`

### Auth

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `auth-closed-signup` | AUTH_MODE closed signup + admin-created accounts | 15 | enabled | launched | /admin -&gt; Accounts section (15-G3; backend-only today, no page yet) | `POST /admin/users` registered | — | mutating |

**`auth-closed-signup`** -- AUTH_MODE closed signup + admin-created accounts

- Prerequisites: auth; role=admin; MFA step-up; CSRF
- User steps: POST /admin/users {email, department_id} (T21.1.4, block 21-B: department_id is mandatory); the new account's own set-password link (emailed, or shown once if SMTP is not configured) completes POST /auth/reset. T15.9.4 (DEC-072 = D1): POST /admin/invites {ttl_hours} returns a one-time register link once; GET /admin/invites lists them (no token/hash); POST /admin/invites/{id}/revoke closes one early; POST /auth/register {invite} is the only way a visitor registers in AUTH_MODE=invite
- Observable result: account created with no usable password, forced to set one before any other route works; POST /auth/register refuses with AUTH_MODE on (both modes) unless AUTH_ALLOW_OPEN_SIGNUP (dev/test only) or (invite mode only) a valid, unexpired, unredeemed, unrevoked invite token
- Key source files: `backend/src/rag_app/api/admin.py`, `backend/src/rag_app/api/auth.py`, `backend/src/rag_app/invites.py`, `backend/src/rag_app/config.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/security/THREAT_MODEL.md`

### Streaming

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `streaming-v2` | Streaming v2 (durable chat-turn tasks, SSE replay + stop) | 15 | enabled | dormant | N/A today -- no page of its own; dormant (X13), reachable only with create_app(preview_all=True) | `POST /stream/v2/chat` registered | — | read-only |

**`streaming-v2`** -- Streaming v2 (durable chat-turn tasks, SSE replay + stop)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `unset`
- Prerequisites: auth; owns the conversation the task belongs to
- User steps: POST /stream/v2/chat to start a task, GET /stream/v2/{task_id} to follow its SSE events (Last-Event-ID replay), POST /stream/v2/{task_id}/stop to cancel
- Observable result: unit/API tests pass (backend/tests/test_stream_v2_api.py); a plain 404 on all three routes outside preview-all
- Key source files: `backend/src/rag_app/api/features/stream_v2.py`, `backend/src/rag_app/streaming/runner.py`, `backend/src/rag_app/streaming/events.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase15_streaming_v2.md`

### Models

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `models-catalog` | Model catalogue + per-conversation model choice | 15 | enabled | dormant | N/A today -- no page of its own; dormant (X13), reachable only with create_app(preview_all=True) | `GET /models` registered | — | read-only |

**`models-catalog`** -- Model catalogue + per-conversation model choice

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `16b-P`
- Prerequisites: auth; owns the conversation for the per-conversation routes
- User steps: GET /models for the offered list; GET/PATCH /conversations/{conversation_id}/model to read/set a conversation's model
- Observable result: unit/API tests pass; a plain 404 on all three routes outside preview-all
- Key source files: `backend/src/rag_app/api/models.py`, `backend/src/rag_app/models_catalog/catalog.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase15_model_catalog.md`

### Docgen

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `docgen-bucket` | Document-generation token bucket (admin-editable, web + MCP) | 17 | enabled | dormant | N/A today -- no page of its own; dormant (X13), reachable only with create_app(preview_all=True) | `GET /admin/doc-bucket/{user_id}` registered | — | read-only |

**`docgen-bucket`** -- Document-generation token bucket (admin-editable, web + MCP)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `17-P`
- Prerequisites: auth; role=admin; MFA step-up; CSRF (for the write route)
- User steps: GET /admin/doc-bucket/{user_id} to read both channels' state; PUT /admin/doc-bucket/{user_id}/{channel} to set custom capacity/refill limits
- Observable result: unit/API tests pass; a plain 404 on both routes outside preview-all
- Key source files: `backend/src/rag_app/api/features/doc_bucket.py`, `backend/src/rag_app/quota/doc_bucket.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase17_docgen_bucket.md`

### Jobs

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `jobs` | Generic async job queue + worker (queue, SSE progress, cancel) | 17 | enabled | dormant | N/A today -- no page of its own; dormant (X13), reachable only with create_app(preview_all=True) | `POST /jobs` registered | — | read-only |

**`jobs`** -- Generic async job queue + worker (queue, SSE progress, cancel)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `16b-P`
- Prerequisites: auth; owns the job (every {job_id} route 404s for another user's job)
- User steps: POST /jobs to enqueue; GET /jobs/{job_id} to poll status; GET /jobs/{job_id}/events for SSE progress; POST /jobs/{job_id}/cancel to cancel
- Observable result: unit/API tests pass; a plain 404 on all four routes outside preview-all
- Key source files: `backend/src/rag_app/jobs/queue.py`, `backend/src/rag_app/jobs/worker.py`, `backend/src/rag_app/api/features/jobs.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase17_jobs.md`

### Data

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `data-export` | GDPR/UK GDPR "export my data" (ZIP, one-use download link) | 15 | enabled | dormant | N/A today -- no page of its own; dormant (X13), reachable only with create_app(preview_all=True) | `POST /account/export` registered | — | mutating |

**`data-export`** -- GDPR/UK GDPR "export my data" (ZIP, one-use download link)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `15-P`
- Prerequisites: auth; MFA step-up (request only)
- User steps: POST /account/export to request a ZIP, GET /account/export/status to poll, GET /account/export/download?token=... to download once
- Observable result: unit/API tests pass; a plain 404 on all three routes outside preview-all
- Key source files: `backend/src/rag_app/api/data_export.py`, `backend/src/rag_app/privacy/export.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/adr/adr_data_export.md`

### Inactive

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `inactive-accounts` | Inactive-account lifecycle (warn / deactivate / crypto-erase) | 15 | enabled | launched | N/A -- no page of its own yet | `rag_app.accounts.inactivity` importable | — | read-only |

**`inactive-accounts`** -- Inactive-account lifecycle (warn / deactivate / crypto-erase)

- Prerequisites: auth for the self-service route; role=admin + MFA step-up + CSRF for the admin routes
- User steps: GET /account/inactivity-notice (self); GET /admin/inactive/accounts and POST /admin/inactive/accounts/{user_id}/reactivate (admin)
- Observable result: a warned account's notice is non-null; a reactivated account's notice clears
- Key source files: `backend/src/rag_app/api/features/inactivity.py`, `backend/src/rag_app/accounts/inactivity.py`
- Remote-write mode: `read-only` (safe to run against a remote --base-url with no extra flag)
- Docs: `docs/adr/adr_phase15_inactive_accounts.md`

### Sso

| id | name | phase | status | stage | page | health/quality probe | e2e spec(s) | mode |
|---|---|---|---|---|---|---|---|---|
| `sso` | Optional generic OIDC SSO (group -&gt; department mapping, break-glass admin) | 21 | enabled | dormant | frontend/app/login/sso/page.tsx -- a single link; dormant (X13), reachable only with create_app(preview_all=True) | `GET /auth/sso/login` registered | — | mutating |

**`sso`** -- Optional generic OIDC SSO (group -> department mapping, break-glass admin)

- **Dormant** (X13) -- not mounted/run in the normal shape; only visible with `preview_all=True`. launch_target: `unset`
- Prerequisites: none -- unauthenticated by design, same as a local login
- User steps: GET /auth/sso/login to start the OIDC round trip (redirects to the IdP), GET /auth/sso/callback?code=...&state=... to finish it and mint a session; the admin group->department mapping table is managed via GET/POST /admin/sso/group-map and DELETE /admin/sso/group-map/{id} (role=admin + MFA step-up + CSRF)
- Observable result: a login with a mapped IdP group claim lands in that department; an admin-shaped claim grants nothing; a plain 404 on every route outside preview-all
- Key source files: `backend/src/rag_app/api/sso.py`, `backend/src/rag_app/sso/oidc.py`, `backend/src/rag_app/sso/login.py`, `backend/src/rag_app/sso/state.py`
- Remote-write mode: `mutating` (running its covering e2e spec(s) against a remote --base-url creates/changes real state -- needs --allow-remote-writes)
- Docs: `docs/SSO.md`

## Coverage: features with no e2e spec

**32 of 49** registry entries have no covering `frontend/e2e/*.spec.ts` file today (backend-only infrastructure, CI/offline quality checks, or an Azure-only property -- not necessarily a gap, but every one below falls back to its own health/quality probe instead of a Playwright run):

- `stack-health-endpoint` -- Liveness endpoint (/health)
- `stack-postgres` -- Postgres
- `stack-migrations` -- Alembic migrations
- `stack-embeddings` -- Embeddings (Ollama bge-m3)
- `stack-reranker` -- Cross-encoder reranker (shared, quantized)
- `stack-llm-provider` -- LLM provider (Ollama / Azure OpenAI)
- `stack-prometheus` -- Prometheus metrics (in-process registry)
- `rag-abstention` -- Abstention (no reliable source)
- `rag-chitchat` -- Chit-chat (incl. typo-tolerant small talk)
- `rag-agentic-router` -- Agentic router (query-rewrite retry, CRAG-lite)
- `rag-answer-cache` -- Permission-safe answer cache (exact-match, keyed after retrieval)
- `quality-eval-vs-baseline` -- Eval vs baseline (golden set)
- `quality-judge-kappa` -- Correctness judge (Cohen's kappa validated)
- `quality-misspelling-probe` -- Misspelling tolerance (query typo robustness)
- `identity-lockout` -- Login lockout (exponential back-off)
- `identity-password-policy-reset` -- Password policy + reset
- `abuse-rate-limiting` -- Rate limiting (token bucket)
- `abuse-signup-risk` -- Signup risk scoring (disposable domains + velocity)
- `abuse-signed-client-ip` -- Signed client IP (BFF -> backend)
- `abuse-email-abuse-limits` -- Email abuse limits (per-IP/recipient/global)
- `privacy-encrypted-conversations` -- Encrypted conversations (per-user key)
- `privacy-deletion-replay` -- Deletion replay (restore safety)
- `browser-exposed-files` -- Exposed-files check (.git/.env/source maps never served)
- `azure-internal-ingress` -- Internal ingress (backend has no public URL)
- `auth-closed-signup` -- AUTH_MODE closed signup + admin-created accounts
- `streaming-v2` -- Streaming v2 (durable chat-turn tasks, SSE replay + stop)
- `models-catalog` -- Model catalogue + per-conversation model choice
- `docgen-bucket` -- Document-generation token bucket (admin-editable, web + MCP)
- `jobs` -- Generic async job queue + worker (queue, SSE progress, cancel)
- `data-export` -- GDPR/UK GDPR "export my data" (ZIP, one-use download link)
- `inactive-accounts` -- Inactive-account lifecycle (warn / deactivate / crypto-erase)
- `sso` -- Optional generic OIDC SSO (group -> department mapping, break-glass admin)

