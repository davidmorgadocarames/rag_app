# Product Requirements Document (PRD) — SecRAG

## 1. Overview

**SecRAG** is a web application that answers questions about **application security** (OWASP Top 10
and Cheat Sheets) using **Retrieval-Augmented Generation** over a curated, **versioned** document
corpus. It runs entirely on **free, local models**.

The product exists to solve a problem that generic chatbots handle badly: security guidance is
**version-sensitive** (the OWASP Top 10 changed between 2021 and 2025) and **high-stakes** (a wrong or
outdated answer can cause a vulnerability). SecRAG is designed to answer **from cited, current sources**
and to **abstain** when it does not know, instead of hallucinating.

It also demonstrates a full, production-shaped workflow — authentication, abuse defense,
evaluation gates, and CI/CD — not just a retrieval script.

## 2. Target users

- **Developers** looking up how to prevent a specific vulnerability (e.g. SQL injection).
- **Students / juniors** learning the OWASP Top 10.
- **Security reviewers** who need a quick, sourced reminder of a control.

## 3. Problem statement

1. General LLMs answer security questions confidently but may be **outdated** or **wrong**, with no
   sources.
2. OWASP guidance **changes across versions**; users need answers tied to a specific edition.
3. Security answers must be **auditable** (which document, which version) and **honest** (abstain when
   unsure).

## 4. Goals & success metrics

| Goal | Metric | Target (initial) |
|------|--------|------------------|
| Retrieve the right context | Context recall @5 | ≥ 0.80 |
| Answer from the context | Faithfulness | ≥ 0.90 |
| Answer the actual truth | Correctness vs ground truth | ≥ 0.85 |
| Don't hallucinate | Correct abstention rate (negative set) | ≥ 0.95 |
| Responsiveness | p95 latency per answer | ≤ 4 s |
| Abuse resistance | Blocked abusive signups / rate-limit hits | measured, no crash |

These thresholds are enforced by the **evaluation gate** before any deploy (see TRD).

## 5. Features

### 5.1 Core (MVP)

- **F1 — Ask a security question**: user submits a question; system returns an answer **with citations**
  (source document + version + effective date).
  - *Acceptance*: every non-abstained answer includes at least one citation resolvable to a corpus doc.
- **F2 — Version-aware answers**: when the answer depends on the OWASP edition, the system uses the
  **current/most authoritative** version and can distinguish 2021 vs 2025.
  - *Acceptance*: for a version-sensitive golden question, the answer matches the requested/current
    edition, not a superseded one.
- **F3 — Honest abstention**: if the corpus does not contain the answer, the system says so.
  - *Acceptance*: on the negative golden set, the system abstains (does not fabricate) ≥ 95% of the time.
- **F4 — Conversation history**: a signed-in user can see their past questions and answers.
- **F8 — Conversational assistant (Phase 14)**: the streaming chat classifies each message's
  intent (chitchat/security/followup/ambiguous/off_topic) and language before answering, so a
  greeting gets a brief honest reply (no retrieval), an ambiguous message gets a clarifying
  question instead of a guess, and an off-topic message gets a polite redirect — never an
  uncited answer. A bounded, per-conversation memory (topics/entities/OWASP edition/open
  questions, encrypted) lets a follow-up question be understood without the user repeating
  context. Security/follow-up questions still run the full cited RAG pipeline unchanged.
  The same step also answers a fixed set of identity/capability/privacy questions about
  the assistant itself (e.g. "who are you", "is my data private") deterministically — no
  LLM call, so no risk of an invented capability — with the capabilities list generated
  from the features actually enabled.
  - *Acceptance*: measured on the dialogue-based golden set v2 (`eval/golden_set_v2.jsonl`) —
    intent accuracy, conversational reply rate and router latency floors, see TRD §6.
- **F5 — Authentication**: accounts are admin-created, or self-registered through a
  one-time admin-issued invite link when the deployment is in invite mode — there is no
  open public sign-up; plus email verification, login, logout.
  - The verification link reaches the user only by email; the API hands it to the UI only in
    local development (`ENV=dev` without SMTP), never in production.
- **F6 — Abuse defense**: rate limiting and per-user quotas; resistance to mass fake-account signups.
  - *Daily answer cap*: the public demo answers at most a fixed number of questions per day
    for everyone together (150 on Azure), so abuse cannot run up an unbounded bill. When the
    day's answers are used up, the chat says so in a friendly message and asks the user to
    come back after midnight UTC; greetings still get their canned reply.
- **F7 — Data erasure**: a user can delete their account and all associated data (GDPR-style).
  - *Privacy text*: deleting an account makes the user's data in the live service
    unreadable immediately (crypto-shred) and signs them out; the remaining encrypted records
    are removed within 24 hours. Encrypted backup copies still hold the user's encrypted
    data, its wrapped key and the email address until they expire, within 14 days, and a
    restore re-applies every erasure. A minimal erasure record (a random id, dates and a
    status — no email or content) is kept so that a restore cannot bring the account back;
    its exported copies (random id and date) are kept for 30 days. Operational logs are kept
    30 days and contain no conversation content, email addresses, passwords or tokens
    (request query strings are redacted; database errors carry no key values). On the
    Azure deployment, questions sent to Azure OpenAI may be retained by Microsoft for abuse
    monitoring for up to 30 days.
  - *Data residency*: the Azure OpenAI deployment uses the **GlobalStandard** SKU (the
    EU-only DataZoneStandard quota is 0 in every EU region for this account), so a question
    may be processed by Azure OpenAI infrastructure **outside the EU** before an answer
    comes back — disclosed here and accepted as a risk (see
    `docs/security/THREAT_MODEL.md` RISK-01), re-checked at Phases 14/15.

### 5.2 Later / optional

- Agentic query decomposition/multi-hop retrieval — only if evaluation shows it beats the simple
  pipeline (not built; distinct from the Phase 14 conversational router in F8, which classifies
  intent rather than decomposing a query).
- Difficulty-based model routing to a stronger Azure OpenAI reasoning model — evaluated and
  discarded (2026-11-28): a 30-dialogue side-by-side showed a quality tie between
  `gpt-4.1-mini` and `gpt-5-mini` at ~3.2× the cost; revisit only if a future model shows a real
  quality gain.
- Figure/diagram captioning during ingestion (vision model).
- Exact-match, permission-safe answer cache for cost/latency: built, not yet switched on.
- Per-conversation model choice (a model catalogue + a picker in the chat composer): built,
  not yet switched on.

## 6. Non-goals

- Not a general-purpose chatbot; **out-of-domain questions are abstained**, not answered.
- Not a vulnerability scanner or exploit tool.
- No multi-tenant org management, billing, or admin console in the MVP.
- No mobile app; responsive web only.

## 7. Constraints & assumptions

- **Free / local by default**: for development the LLM tier runs via Ollama on a single consumer GPU
  (8 GB VRAM) — exactly three models: one `qwen` (Q4) for all LLM tasks, `bge-m3` for embeddings,
  `bge-reranker` for reranking. Azure OpenAI is an **opt-in production configuration** behind
  `LLM_PROVIDER` (see ADR phase 10): anyone running the project locally keeps the free/local path, so it
  remains the default rather than an absolute constraint of the whole system.
- **CI/CD-first**: no deploy without passing tests and the evaluation gate; no secrets committed.
- Corpus is **mini** (v1, ~10-20 documents) by default, to keep cost and latency low and
  evaluation tractable. An extended corpus (v2, the full OWASP Cheat Sheet Series + ASVS) has
  been built (`scripts/fetch_corpus.py --extended`, `docs/corpus/CORPUS_VERSIONS.md`) but is
  not yet promoted to active.

## 8. Risks

| Risk | Mitigation |
|------|------------|
| Faithful-but-stale answers | Version/effective-date metadata + correctness-vs-truth eval |
| Hallucination on unknown topics | Groundedness check + abstention + negative eval set |
| Cost/abuse (Denial of Wallet) | Rate limiting, quotas, risk scoring on signup |
| Indirect prompt injection via docs | Treat retrieved text as data, never instructions |
| GPU memory limits | Q4 quantization; single shared LLM; reranker on CPU |
