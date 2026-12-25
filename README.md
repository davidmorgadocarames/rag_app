# SecRAG — a production-minded RAG assistant for OWASP security guidance

[![CI](https://github.com/davidmorgadocarames/rag_app/actions/workflows/ci.yml/badge.svg)](https://github.com/davidmorgadocarames/rag_app/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SecRAG answers questions about the OWASP Top 10 and Cheat Sheets from a **versioned corpus
of official documents**. Every answer cites its sources, and when the corpus doesn't
support an answer, SecRAG **abstains instead of guessing**. It is a complete full-stack
product: authentication, rate limiting, GDPR-grade data erasure, an evaluation gate that
blocks regressions, containers, CI/CD and a cloud deployment on Azure (stayed at the phase 14
version — see [Current deployment status](#current-deployment-status)).
It is built to show how a RAG system is engineered for production, not just prototyped.

## Status

**As deployed on Azure through phase 14 (Azure stayed at that version — see "Current deployment
status" below):** a conversational assistant with an intent router (chit-chat, security
questions, follow-ups, off-topic redirects), short-term conversation memory, a
dialogue-level golden set (v2) as the regression gate, and Azure OpenAI `gpt-4.1-mini` as
the generation model — on top of the full security baseline (sessions, CSRF, admin RBAC +
MFA, rate limiting) and the admin dashboard from earlier phases. **In progress (local-only
from here on):** advanced security hardening (object/function-level authorization,
session-lifecycle management, a security audit log, LLM-specific defences, supply-chain
checks) and Kubernetes (a local cluster with manifests, autoscaling and cluster security).
See the [Roadmap](#roadmap) below for the full phase list.

### Current deployment status

Azure stayed at the phase 14 version: the CD pipeline (`.github/workflows/cd.yml`) and the
Azure-specific deploy scripts it called (`deploy/azure/**`, most of `scripts/azure/**`) have
been removed from the `next` branch (removed outright, not merely disabled, there); `main`
keeps them until the next release promotes `next` onto it. The exact code and infrastructure
that ran there is preserved at tag
[`azure-final`](https://github.com/davidmorgadocarames/rag_app/releases/tag/azure-final)
and read-only branch
[`azure`](https://github.com/davidmorgadocarames/rag_app/tree/azure) (both cut from
`main`@`7f43460`). Only **Docker (single server)** and **Kubernetes (local)** are actively
maintained/parity-tested installs going forward — see
[`docs/DEPLOYMENT_TARGETS.md`](docs/DEPLOYMENT_TARGETS.md) for every install option and
[`docs/adr/adr_azure_freeze.md`](docs/adr/adr_azure_freeze.md) for the decision record.

## Roadmap

One line per phase, in the order it was (or will be) executed. ✅ complete and merged ·
🚧 in progress, parts already merged but still dormant (see [Dormant features](docs/DORMANT_FEATURES.md)) · ⏳ planned,
nothing merged yet. Azure only ever ran through phase 14 (see
[Current deployment status](#current-deployment-status) above); every later phase is built
and tested locally and on the local Kubernetes cluster.

| Phase | Delivers | Status |
|---|---|---|
| 0 | Foundation: docs, monorepo skeleton, CI | ✅ |
| 1 | Corpus & ingestion (OWASP PDFs/Markdown → versioned, metadata-tagged chunks) | ✅ |
| 2 | Embeddings + hybrid retrieval (pgvector + full-text) + cross-encoder rerank | ✅ |
| 3 | Grounded generation with citations + abstention on unsupported questions | ✅ |
| 4 | Evaluation golden set + a regression gate that blocks a bad deploy | ✅ |
| 5 | Agentic retrieval router — benchmarked and explicitly **not** adopted | ✅ |
| 6 | Auth & abuse defense (sessions, argon2, rate limiting, signup risk scoring) | ✅ |
| 7 | Frontend screens (chat, history, account) wired to the backend | ✅ |
| 8 | GDPR-grade compliance: per-user encryption, crypto-shred account erasure | ✅ |
| 9 | Containerization and CI/CD to a free tier | ✅ |
| 10 | Cloud deployment on Azure (Container Apps, managed Postgres, Azure OpenAI) | ✅ |
| 11 | Stability: data persistence, backups, rerank latency, demo mode | ✅ |
| 12 | Security baseline: server-side sessions, CSRF, CSP, admin RBAC + MFA | ✅ |
| 13 | Admin dashboard (health, latency, quality, erasure) + a local defence lab | ✅ |
| 14 | Conversational assistant: intent router, memory, golden set v2, Azure OpenAI | ✅ |
| 15 | Advanced security: authorization hardening, session lifecycle, audit log, LLM security, supply chain | 🚧 |
| 16 | Kubernetes: a local cluster, manifests, autoscaling, cluster security | 🚧 |
| 17 | Agentic task orchestration: corpus expansion, async job workers, an MCP server | 🚧 |
| 19 | Data engineering: bronze/silver/gold layers over structured data | ⏳ |
| 20 | An autonomous code-fix agent with sandboxed static verification | 🚧 |
| 21 | An enterprise multi-tenant agent: department RBAC, per-document authorization, simulated MCP tools, a prompt-injection evaluation suite | ⏳ |
| 22 | Offensive security evaluation: authenticated DAST/pentest tooling, triaged fixes, a light pass against Azure | 🚧 |
| 18 | Demo video and project close-out | ⏳ |

## Why this project

Most RAG demos stop at "retrieve, then generate". The hard problems start after that, and
this project is built around them:

- **Answers that are faithful but outdated.** OWASP guidance changes between editions.
  Injection, for example, is A1 in 2017, A03 in 2021 and A05 in 2025. An answer can quote
  the corpus accurately and still be wrong for the edition you asked about. SecRAG makes
  retrieval version-aware and evaluates **correctness against an independent ground
  truth**, not only faithfulness to the retrieved text.
- **Honest abstention.** A groundedness check runs after generation. If the corpus doesn't
  back an answer, the system says so instead of hallucinating.
- **Evaluation as a release gate.** Retrieval and generation are measured separately
  against thresholds and a stored baseline. Every push to `main` runs the eval gate in an
  isolated gate stack, and a regression blocks the push outright.
- **Security and abuse resistance.** The app has its own auth (argon2 password hashing,
  server-side sessions behind a `__Host-` cookie — no client-side token at all — and email
  verification), role-based access control for admin features (deny-by-default permission
  map, never a role string, plus admin MFA), and cost-aware token-bucket rate limiting
  against brute force and Denial-of-Wallet. A **global daily answer cap**
  (`DAILY_ANSWER_CAP`, default 150 a day) is counted in Postgres before any LLM call, so
  one day of abuse has a fixed worst-case cost. Signup risk scoring resists Sybil abuse, and
  the pipeline defends against indirect prompt injection. See
  [Security](#security) below for the full threat model and review.
- **Privacy by design.** Each user's data is encrypted with a per-user key. Erasing an
  account **crypto-shreds** the key and scrubs the email in one short transaction (the data
  is unreadable at once, `202 Accepted`); a batched, resumable purger then deletes the
  remaining rows within 24 h without long locks. Tombstones let the deletions be replayed
  after any restore from backup ([ADR phase 6](docs/adr/adr_phase06_gdpr_erasure.md),
  [ADR phase 11](docs/adr/adr_phase11_stability.md) decision 6). The Azure deployment used
  Azure OpenAI's **GlobalStandard** SKU (the EU-only DataZoneStandard quota is 0 in every EU
  region for this account), so a question may be processed outside the EU before an answer
  comes back — disclosed in [`docs/PRD.md`](docs/PRD.md) and accepted as a risk, re-checked
  at phases 14/15.
- **Engineering discipline.** A written Definition of Done is enforced by a pre-push gate
  covering lint, strict typing, tests (including DB tests on a throw-away database), secret
  scanning, dependency audit, the frontend build and evals.
  Architecture decisions are recorded as ADRs.

### Current evaluation baseline

The regression gate runs two golden sets. **v1** (single-turn, n=14: 10 answerable + 4
negative) measures the core pipeline:

| Retrieval recall | Faithfulness | Correctness vs ground truth | Correct abstention |
|:---:|:---:|:---:|:---:|
| 1.0 | 1.0 | 1.0 | 1.0 |

**v2** (dialogue-level, n=63 turns) is the regression gate for the phase 14 conversational
assistant — intent routing and follow-up resolution are harder than single-turn QA, so these
numbers are lower on purpose:

| Intent accuracy | Noisy-topic recall | Follow-up resolution | Abstention keeps no claims |
|:---:|:---:|:---:|:---:|
| 0.57 | 1.0 | 0.5 | 1.0 |

## Architecture

```mermaid
flowchart LR
    U[Browser] -->|HTTPS| FE[Next.js frontend]
    FE -->|REST + SSE| API[FastAPI backend]

    subgraph Backend
      API --> AUTH[Auth · server-side sessions · email verification]
      API --> RL[Token-bucket rate limiting · signup risk scoring]
      API --> RAG[RAG pipeline]
      RAG --> R1[Hybrid retrieval<br/>pgvector + full-text]
      R1 --> R2[Cross-encoder rerank<br/>bge-reranker]
      R2 --> R3[Cited generation]
      R3 --> R4[Groundedness check<br/>→ answer or abstain]
    end

    R1 --> DB[(PostgreSQL + pgvector<br/>users · encrypted chats · chunks)]
    R1 --> EMB[bge-m3 embeddings<br/>Ollama]
    R3 --> LLM{LLM_PROVIDER}
    LLM -->|local dev| OLL[Ollama · qwen2.5 7B Q4]
    LLM -->|cloud| AOAI[Azure OpenAI]
```

- **Ingestion:** official OWASP PDFs and Markdown are normalized to Markdown by a
  layout-aware parser, then split into version-tagged chunks.
- **Retrieval:** a hybrid of dense vectors (HNSW) and full-text search, reranked by a
  cross-encoder. The top-N passages go to the LLM as numbered context.
- **Generation:** the answer cites the numbered context, then passes a groundedness check.
  Chat is streamed over Server-Sent Events, showing each pipeline stage and the answer
  token by token, and conversations are stored encrypted.
- **Pluggable LLM:** a `ChatClient` interface lets the same code run on free local models
  in development (Ollama + qwen on a GPU) or on Azure OpenAI in the cloud.
- **Agentic *retrieval* routing was benchmarked and rejected.** An LLM router deciding
  no-retrieval/single-hop/multi-hop/retry added latency without improving quality, so the RAG
  pipeline itself stays deterministic ([ADR phase 5](docs/adr/adr_phase05_agentic_router.md)).
  Phase 14 later added a different kind of router — classifying conversational *intent*
  (chitchat/security/followup/ambiguous/off_topic) ahead of this same deterministic pipeline, not
  deciding how to retrieve — measured to actually help on the dialogue golden set
  ([ADR phase 14](docs/adr/adr_phase14_assistant.md)). Difficulty-based routing to a stronger
  (reasoning) model was also benchmarked, on Azure OpenAI, and discarded: no measurable
  quality gain at ~3.2× the cost.

### Deployment (Azure pipeline, historical — ran through phase 14)

This pipeline **has been removed from the `next` branch** (`cd.yml` and the Azure-only
scripts it called were removed outright, not merely disabled, there) — `main` keeps them
until the next release promotes `next` onto it. The diagram and the text below describe the
pipeline exactly as it ran through phase 14, preserved verbatim at tag `azure-final` and
branch `azure` (see [Current deployment status](#current-deployment-status) above).

```mermaid
flowchart LR
    DEV[git push main] --> GATE["Pre-push gate (full mode)<br/>lint · mypy · tests · DB tests · eval<br/>then commit status secrag/gate-full"]
    GATE --> CI[CI on GitHub Actions]
    CI -->|success on main| CD[CD: images by digest]
    CD -->|OIDC, no stored secrets| MIG[Migration Job<br/>alembic upgrade head]
    MIG -->|only if it succeeded| OLL[Ollama Container App<br/>bge-m3 baked in]
    OLL -->|then| ACA[Azure Container Apps<br/>frontend · backend]
    ACA --> HC["Post-deploy health check<br/>backend /health · frontend /"]
    CD --> JOBS[Purge + backup Jobs<br/>slim jobs image]
    ACA --> PG[(Azure PostgreSQL<br/>Flexible Server + pgvector)]
    JOBS --> PG
    JOBS --> BLOB[(Blob Storage<br/>age-encrypted dumps · tombstone exports)]
    ACA --> AOAI[Azure OpenAI]
```

CD ran only after CI succeeded on `main`, refused a commit without the `secrag/gate-full`
status that a local `gate.sh --full` PASS publishes, skipped docs-only changes and never
rolled back; migrations ran as a one-shot Job before the apps were updated, never at
container start ([ADR phase 11](docs/adr/adr_phase11_stability.md), decisions 1 and 3). The
Ollama Container App updated BEFORE the backend/frontend apps (the backend calls it
synchronously for embeddings, so it had to already be serving the baked-in `bge-m3` model
before the backend's new revision took traffic); after the apps were updated, CD polled the
backend's `/health` and the frontend's `/` over their public ingress URLs with a bounded
timeout and failed the run if either never came up (`scripts/cd/health_check.sh`, now on the
`azure` branch only).

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | Next.js 15, React 19, TypeScript, Tailwind CSS |
| Backend | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, pydantic-settings |
| Database | PostgreSQL 16 + pgvector (HNSW) + full-text search |
| LLM | Ollama `qwen2.5:7b-instruct` (local) · Azure OpenAI `gpt-4.1-mini` (cloud) |
| Embeddings / reranking | `bge-m3` (baked into a custom Ollama image for Azure — no pull on cold start) · `BAAI/bge-reranker-base` (cross-encoder, dynamically int8-quantized for CPU, pinned Hub commit `RERANKER_REVISION`, baked into the backend image and always loaded offline, ONE shared instance per process, concurrency-capped) |
| Security | argon2, server-side sessions (`__Host-` cookie) + CSRF, Fernet envelope encryption (crypto-shred), token bucket |
| Evaluation | Separate retrieval and generation metrics, LLM judge, regression gate |
| Quality | ruff, mypy `--strict`, pytest, ESLint, `tsc`, pre-commit, gitleaks, actionlint, zizmor |
| Delivery | Docker, Docker Compose, Kubernetes (k3d, CloudNativePG, Sealed Secrets), GitHub Actions, GHCR, Azure Container Apps (stayed at the phase 14 version) |

## Getting started

### Choose your environment

| Option | Use it when | Notes |
|---|---|---|
| **WSL2 / Linux (recommended)** | You want to develop and push | Clone into the Linux filesystem (`~/...`), **not** `/mnt/c`. File I/O is much faster and CUDA works with Ollama. The pre-push gate **requires** WSL2/Linux. |
| **Windows (native)** | You only want to run the app | Everything runs, but pushes are blocked by the gate. Use the PowerShell commands where shown. |
| **Docker only** | You want to try it without installing Python or Node | See [Run everything with Docker](#run-everything-with-docker). |

**Prerequisites:** Git, Docker, **Python 3.12** (3.11 works; avoid 3.13+, since some ML
wheels are not yet available for it), **Node 22 (≥ 22.13) with npm 11** and
[Ollama](https://ollama.com). An NVIDIA GPU is strongly recommended for the local LLM.

**Contributor toolchain (WSL2).** The gate and the operations scripts also need the
PostgreSQL 16 client (`psql`/`pg_dump`), `age`, `shellcheck`, `actionlint`, `jq`, the GitHub
CLI and the Linux Azure CLI (`zizmor` is pinned in `backend/requirements-dev.txt` instead —
it ships as a PyPI wheel, no separate binary). One script installs all of them as user
binaries (no `sudo`) under
`~/.local/opt`, with entry points in `~/.local/bin`; another prints every prerequisite as
OK / KO / PENDING (PENDING = a login or a repository/Azure setting that only the owner can do):

```bash
bash scripts/prereqs/install.sh    # pinned versions, verified, atomic, idempotent
bash scripts/prereqs/check.sh      # exit 0 only when every item is OK
```

Every download is pinned and checked against a SHA-256 (npm packages through npm's own
registry integrity check). The Linux Azure CLI and all of its Python dependencies install
from a committed hashed lock file (`scripts/prereqs/azure-cli.lock.txt`, installed with
`--require-hashes`) into a venv on a pinned uv-managed Python; bumping it is a deliberate
change (`install.sh --lock-az`, steps in the script header). The Linux CLI keeps its own
config and token cache in `~/.azure-linux` — never in a Windows profile reached through
`~/.azure`, nor on any Windows drive (the wrapper refuses a config dir under `/mnt` or on a
9p/drvfs mount) — and `install.sh --link-az` makes it the default `az` in WSL; then log in
once with the browser flow, `BROWSER=explorer.exe az login --tenant <tenant>` (device-code
login is blocked by tenants with security defaults). The installer needs
[uv](https://docs.astral.sh/uv/) **≥ 0.12.17** (the version that generated the lock);
`check.sh` reports an older one as KO. A PGDG package that downloads but does not match its
pinned SHA-256 stops the installer (no silent fallback to the archive mirror).

Downloads use IPv4 only: from WSL2, IPv6 connections to the npm registry can hang. If
`npm install`/`npm ci` stalls, run it with `NODE_OPTIONS=--dns-result-order=ipv4first`.

### 1. Clone

```bash
git clone https://github.com/davidmorgadocarames/rag_app.git
cd rag_app
```

### 2. Start the infrastructure and pull the models

```bash
scripts/dev/create_dev_volume.sh               # once: the database volume (never recreated)
docker compose up -d db db-roles               # PostgreSQL 16 + pgvector on :5432, DB roles
OLLAMA_NUM_PARALLEL=1 ollama serve &           # or run Ollama as a desktop app / service
ollama pull bge-m3                             # embeddings
ollama pull qwen2.5:7b-instruct-q4_K_M         # chat model
```

`OLLAMA_NUM_PARALLEL=1` disables Ollama's own server-side concurrent-request batching/slot
reuse — needed, together with the app's fixed `ollama_seed` (`backend/src/rag_app/config.py`),
for a reproducible `eval` gate step. Without it, two runs of IDENTICAL code can land on
different (each internally consistent) router decisions on a close call, which can make
`--only eval`/`--full` pass or fail at random.

The development database lives in one fixed Docker volume, `rag_ia_pgdata`, declared
`external` in `docker-compose.yml`: compose never creates or deletes it (not even with
`down -v`), and the data no longer depends on the folder you start compose from.

If you don't want to install Ollama on the host, `docker compose up -d db ollama` runs it
in a container instead (GPU passthrough needs `nvidia-container-toolkit`). Pull the models
with `docker compose exec ollama ollama pull <model>`. Run only one Ollama at a time,
since both listen on port 11434.

### 3. Backend: virtual environment and configuration

**WSL2 / Linux / macOS**

```bash
cd backend
python3.12 -m venv .venv                       # or: uv venv --python 3.12 .venv
source .venv/bin/activate
pip install -r requirements-torch.txt          # pinned CPU torch (own index) first
pip install -r requirements-dev.txt
export PYTHONPATH=src
cp ../.env.example .env                        # the backend reads backend/.env
```

**Windows (PowerShell)**

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-torch.txt
pip install -r requirements-dev.txt
$env:PYTHONPATH = "src"
Copy-Item ..\.env.example .env
```

Fill in four required secrets in `backend/.env` (it is git-ignored and must never be
committed):

```bash
python -c "import secrets; print('CSRF_SECRET=' + secrets.token_urlsafe(64))"
python -c "import secrets; print('LOCKOUT_HMAC_SECRET=' + secrets.token_urlsafe(64))"
python -c "import secrets; print('AUDIT_CHAIN_HMAC_SECRET=' + secrets.token_urlsafe(64))"
python -c "from cryptography.fernet import Fernet; print('DATA_MASTER_KEY=' + Fernet.generate_key().decode())"
chmod 600 .env                                 # secrets: owner-only (scripts/prereqs/check.sh checks it)
```

Keep **one** `DATA_MASTER_KEY` per database, and keep a copy in your password manager: every
user's data key is wrapped with it. Native runs read `backend/.env`; compose reads the shell or
a root `.env` — use the same key in both. The API checks this at start-up: it validates
`DATABASE_URL`, `CSRF_SECRET` (≥ 32 characters), `LOCKOUT_HMAC_SECRET` and
`AUDIT_CHAIN_HMAC_SECRET` (same length rule as each other — but two DIFFERENT values: the
audit log's tamper-evidence chain must never share a secret with the login-lockout counter)
and `DATA_MASTER_KEY` (a Fernet key), and it refuses to start when the
key is not the one the database was initialised with (a stored key fingerprint) — see
[Recovering from a changed master key](#recovering-from-a-changed-master-key).
`CLIENT_IP_HMAC_KEYS` (signed client IP) is required only with `ENV=prod` — leave it
unset locally.

**If your `backend/.env` predates the access-modes settings below:** add the new settings from
`.env.example` — `AUTH_MODE` (defaults to `enterprise` if unset, so this one is optional
locally), `AUTH_ALLOW_OPEN_SIGNUP=true` (local-dev-only; without it `POST /auth/register`
always refuses) and `NEW_ACCOUNT_DAILY_CAP`. **A generic 403 on `/auth/register` locally
means `AUTH_ALLOW_OPEN_SIGNUP` is missing from your `backend/.env`** — accounts are
admin-created in both modes once this flag is off (`POST /admin/users`, or the bootstrap CLI
below).

#### Access modes: who can sign in

There is no open, self-service sign-up — **one** setting, `AUTH_MODE` (`enterprise` or
`invite`), decides how the small number of accounts a deployment actually needs get created.
Two values, two kinds of deployment:

- **Self-hosted install (`AUTH_MODE=enterprise`, the default if unset).** Accounts exist
  only because an administrator created them: sign in to `/admin` → **Accounts** → **Create
  a user** with the person's email. The backend e-mails a one-time set-password link (72 h
  TTL) — or, if `SMTP_HOST` is left unset entirely (no mail server wired up yet), the admin's
  own browser shows the raw link once instead, to copy and hand over however they choose.
  **Who may be given an account is entirely the operator's own decision** — there is no
  built-in allow-list limiting it to any e-mail domain; an admin can create an account for
  any address they choose to. The very first admin account (and any SEPARATE admin account)
  is still provisioned only through the offline `rag_app.admin` CLI with direct
  server access (see "Operator guidance — a separate admin account" under Security below),
  never over the network — no API route can ever set `role='admin'`.
- **Invite-only deployment (`AUTH_MODE=invite`; the Azure deployment used this).** The same
  Accounts panel also offers **Create an invite** (default 72 h, max 7 days): the raw
  register link (`https://<frontend>/register?invite=<token>`) is shown once, to send
  however the operator chooses (never e-mailed by the backend itself) — handing it to
  someone lets them open `/register`, set an email + password, and use the app once.
  Opening `/register` with no invite in the URL — or one that was already used, revoked or
  has expired — shows the same neutral "Registration is by invitation" message either way,
  never a form.

`NEW_ACCOUNT_DAILY_CAP` (both modes, 0 = off, dev-only) caps total new accounts per day
regardless of which path created them. `AUTH_ALLOW_OPEN_SIGNUP` (above) is a `dev_only_flag`
escape hatch for local development/the gate's own e2e suite — it is refused outright with
`ENV=prod` and must never be set on either real target.

#### Email setup

SMTP is optional. Without it no email is sent and nothing personal is logged; the verification
link is never returned by `POST /auth/resend-verification` either, in any environment
— `docker compose up` points the backend's SMTP at the bundled Mailpit (http://127.0.0.1:8025),
so locally the link only ever shows up there. `POST /auth/forgot-password` follows the
same rule — the reset link never travels in the response, only by email. Logs never contain an email address, a password or
a token: query
strings are redacted from the uvicorn access log (the verification link is the frontend's
`/verify?token=…`, which calls the backend's `POST /auth/verify`), database errors never print
bound parameters, a concurrent sign-up of the same address is a plain 409 (never a traceback
with the driver's `DETAIL` line), and the local and gate Postgres run with
`log_error_verbosity=terse` (no `DETAIL` lines in the server log).

**Plugging in your own sender.** This repo's own demo sender mailbox is never
committed — `SMTP_FROM` in `.env.example` is the RFC 2606 reserved `no-reply@example.com`
placeholder, and `.gitleaks.toml`'s `secrag-real-sender-mailbox` rule fails the gate/CI if a
real free-mail-provider address (Gmail, Outlook, Yahoo, …) ever lands in a tracked file. If
you run your own fork/deployment:

- **Local dev:** leave `SMTP_HOST` unset (no-op) or use the bundled Mailpit — no real
  mailbox needed.
- **Your own real sender:** set `SMTP_HOST`/`SMTP_PORT`/`SMTP_USER`/`SMTP_PASSWORD`/`SMTP_FROM`
  in your **git-ignored** `backend/.env` (never in `.env.example` or any tracked file) to any
  SMTP relay you control — a Gmail/Outlook account with an app password, or a dedicated
  transactional-email provider.
- **Azure deployment:** [Azure Communication Services](https://learn.microsoft.com/azure/communication-services/concepts/email/prepare-email-communication-services)
  issues an SMTP username/password per Email Communication resource — the SAME `SMTP_*`
  settings above, just pointed at ACS's SMTP host; there is no separate ACS-specific config
  key. Store the value as an Azure Container App **secret** (`SMTP_PASSWORD`, `SMTP_FROM`,
  …), never a GitHub Actions secret (CI/CD never needs to send real email).
- Commit author email is public in every commit regardless of the above (a GitHub `git log`
  fact, unrelated to SMTP) — switch to your own GitHub noreply address
  (`git config user.email`) if you would rather not publish your real one in future commits.

Keep `ENV=dev` (from `.env.example`) on a local machine. When `ENV` is unset the app assumes
`prod`, and in `prod` it refuses to start if any development-only feature flag is enabled.

### 4. Build the corpus and the index

All commands below run from `backend/` with the virtual environment active.

```bash
python ../scripts/fetch_corpus.py              # download the official OWASP documents → data/
python -m rag_app.ingestion --data-dir ../data # PDF/MD → normalized Markdown → chunks.jsonl
alembic upgrade head                           # schema (needs the db-roles step above)
python -m rag_app.indexing                     # embed chunks with bge-m3 → pgvector
```

**Optional: full Cheat Sheet Series + ASVS (a second corpus version):**
`python ../scripts/fetch_corpus.py --extended` fetches the whole OWASP Cheat Sheet Series +
ASVS (via the GitHub API's directory listing, not the curated set above) into its own
`data/raw_md_extended/` / `data/corpus_manifest_extended.json` — the default command above is
unaffected. Ingest it as corpus version 2 (own output dirs, never touches the default
corpus's `chunks/chunks.jsonl`) and promote it only once the eval gate still passes on it —
see `docs/corpus/CORPUS_VERSIONS.md` ("Ingesting a second corpus version" /
"Promotion procedure") for the full command sequence, including
`scripts/promote_corpus_version.sh` and the rollback path.

**If your local Postgres already ran `alembic upgrade head` before 2026-11-30:** revision
`0010_session_device_hint` was later extended IN PLACE (to add the security audit log)
rather than given a new revision — a long-lived local database that already recorded
`alembic_version = 0010_session_device_hint` from the OLD content (just the `sessions.
device_hint` column) will silently skip `upgrade()` on the next `alembic upgrade head` — no
error, just a missing `audit_events`/`daily_token_budget`/`secrag_app` grant set, until the
app crashes on the first `record_event()` call with "relation audit_events does not exist".
Recreate the local database (`docker compose down -v db` then redo steps 2-4 above) rather
than relying on the upgrade — `alembic downgrade 0009` from this state does not cleanly
reach the old content either (the later `REVOKE`/`DROP` statements still assume the
tables/roles they created actually exist).

Try it from the command line:

```bash
python -m rag_app.retrieval "What rank is Injection?" --version 2025
python -m rag_app.generation "How do I prevent SQL injection?"            # cited answer
python -m rag_app.generation "How do I configure a Cisco ASA firewall?"   # abstains
```

### 5. Run the API

```bash
uvicorn rag_app.api.app:app --host 0.0.0.0 --port 8000   # Swagger UI at http://localhost:8000/docs (ENV=dev only)
```

### 6. Run the frontend

In a second terminal:

```bash
cd frontend
npm install
echo "BACKEND_URL=http://localhost:8000" > .env.local   # required -- see note below
npm run dev                                    # http://localhost:3000
```

The frontend calls the backend only through its own BFF route handlers (`/api/...`), using
the server-side `BACKEND_URL` (never built into the browser bundle). `bffConfig.ts` has no
built-in default for it -- `BACKEND_URL` must be set (e.g. via `frontend/.env.local`, which
Next.js loads automatically and which is already in `.gitignore`) before running `npm run
dev`: `next dev` calls `bffConfig()` once at server boot (`frontend/instrumentation.ts`), so a
missing `BACKEND_URL` is reported immediately as a
boot-time warning (dev never exits over it, only production does) rather than only failing
the first page that calls the BFF.

### 7. Tests, quality checks and the eval gate

```bash
# from backend/ (venv active)
pytest                                         # unit tests; DB tests skip without TEST_DATABASE_URL
ruff check . && mypy
python -m rag_app.eval.gate                    # fails if metrics drop below thresholds/baseline
python -m rag_app.eval.gate --update-baseline  # only after an intended quality change

# from frontend/
npm run lint && npm run typecheck && npm run build
```

To contribute, enable the hooks once from the repo root:

```bash
pre-commit install                             # lint/format/secret scan on every commit
git config core.hooksPath .githooks            # phase gate on every push (WSL2/Linux)
```

**The phase gate** (`scripts/gate.sh`, rules in
[Definition of Done](docs/DEFINITION_OF_DONE.md#gate-modes)) has about 40 named steps, each
with its own time budget. Main steps include lint, types, unit tests, gitleaks, shellcheck,
workflow-lint, schema/ADR/threat-catalogue checks, the frontend build, dependency audit, DB
tests, migrations round-trip, a restart check and the eval gate:

```bash
bash scripts/gate.sh --fast          # the fast steps above, no Docker stack
bash scripts/gate.sh --make-seed     # once (and when the corpus changes): build the gate seed
bash scripts/gate.sh --full          # --fast plus every step needing the DB/Docker stack,
                                     # in isolated throwaway projects
bash scripts/gate.sh --final         # --full plus a stricter dormant-feature check
bash scripts/gate.sh --k8s           # a separate set of steps against a running local
                                     # Kubernetes cluster (chaos drills, backup Object Lock;
                                     # autoscaling/policy steps not wired yet)
bash scripts/gate.sh --only eval     # one or more steps (comma-separated)
bash scripts/gate.sh --list          # every step name, mode and time budget
```

`--full` runs in its own Docker Compose project (`compose.gate.yml`: project `secrag-gate`,
volume `secrag_gate_pgdata`, database on `127.0.0.1:15432` only) and removes it at the end,
so it never touches the development database. It needs Docker and Ollama (native
`ollama serve`, or `GATE_OLLAMA_HOST`); anything unreachable fails the gate. DB tests use a
harness that creates a throw-away database and **refuses** the development one (port 5432 or
database `rag`). Pushing a phase branch runs `--fast`, pushing `main` runs `--full`, both
from a temporary worktree at the pushed commit; deleting a remote branch runs nothing.
A `--full` PASS on a clean tree publishes the commit status `secrag/gate-full` for that
commit. (While the Azure pipeline existed, CD deployed `main` only after CI succeeded
**and** that status was present.)

Every real run's full output is also written to a log file under `~/secrag-gate-logs`
(override with `GATE_LOG_DIR`) — never under `/tmp`, which is `tmpfs` in WSL2 and is wiped on
every WSL stop, so the "`--full` PASS log for the exact SHA" a promotion needs (Definition of
Done, "Promotion evidence") would otherwise be lost across a reboot. `--list`/`--help` and
the script's own re-entrant calls never write a log file; nothing prunes the directory.

### Run everything with Docker

The containers use a **native** Ollama (GPU, `ollama serve` in WSL2) by default. Compose
requires six secrets up front — `DATA_MASTER_KEY`, `CSRF_SECRET`, `LOCKOUT_HMAC_SECRET`,
`AUDIT_CHAIN_HMAC_SECRET`, `CLIENT_IP_HMAC_KEYS` and `SECRAG_APP_PASSWORD` (the backend
connects as the least-privilege `secrag_app` role, never the DB owner; any value works, a
throwaway local one is fine) — either in the shell or in an optional repository-root `.env`
(not `backend/.env`, which compose does not read; keys in `.env.example`); a root `.env` is
the least error-prone way to run `up` repeatedly without retyping them every time:

```bash
OLLAMA_NUM_PARALLEL=1 ollama serve &             # listens on 127.0.0.1:11434 only
ollama pull bge-m3 && ollama pull qwen2.5:7b-instruct-q4_K_M
scripts/dev/create_dev_volume.sh                 # once

# Generate the six required secrets into a root .env (git-ignored); CSRF_SECRET/
# LOCKOUT_HMAC_SECRET/AUDIT_CHAIN_HMAC_SECRET/CLIENT_IP_HMAC_KEYS/SECRAG_APP_PASSWORD share
# the same value on every run only if you keep this file -- a fresh value each time still
# works, it just forces a re-login/re-signing (SECRAG_APP_PASSWORD: just a fresh db-roles
# grant on next `up`). AUDIT_CHAIN_HMAC_SECRET must be a DIFFERENT value from
# LOCKOUT_HMAC_SECRET -- never the same one.
{
  echo "DATA_MASTER_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")"
  echo "CSRF_SECRET=$(openssl rand -hex 32)"
  echo "LOCKOUT_HMAC_SECRET=$(openssl rand -hex 32)"
  echo "AUDIT_CHAIN_HMAC_SECRET=$(openssl rand -hex 32)"
  echo "CLIENT_IP_HMAC_KEYS=$(openssl rand -hex 32)"
  echo "SECRAG_APP_PASSWORD=$(openssl rand -hex 32)"
} > .env
chmod 600 .env

docker compose up -d --build                     # db → roles → migrate → backend :8000, frontend :3000
```

Leaving any of the five unset makes `docker compose config`/`up` refuse immediately with a
clear "set `<NAME>` — see .env.example" message — never a container that starts and then fails
partway through boot (an empty `CLIENT_IP_HMAC_KEYS` used to let the frontend
container build and start, then exit non-zero at boot, before serving anything, because its
built image bakes `NODE_ENV=production`, which makes `frontend/instrumentation.ts` +
`frontend/lib/bffConfig.ts` refuse an empty key — locally that is one
container exit, not a loop (no `restart:` policy on these services); on Azure Container Apps
the equivalent was a genuine, repeating crash-loop). `CLIENT_IP_HMAC_KEYS` must be the SAME
value on both the `backend` and `frontend` services (compose passes one shell variable to both)
for the BFF's signed client
IP to verify end to end; `CLIENT_IP_TRUSTED_HOPS` stays `0` for this topology (no reverse
proxy sits in front of either container locally).

The backend container reaches Ollama as `host.docker.internal:11434`: Docker Desktop forwards
that to Windows' loopback, and WSL2's localhost forwarding relays it to Ollama's loopback
port inside WSL, so Ollama (which has no authentication) is never exposed on the network.
Every published port is bound to `127.0.0.1`. To use the containerised Ollama instead:
`docker compose --profile ci up -d` with `CONTAINER_OLLAMA_HOST=http://ollama:11434`.
A one-shot `db-roles` service applies `db/roles.sql` before the backend starts.
The backend container runs with `ENV=prod` unless `ENV=dev` is set in the shell or the root
`.env`, so development-only features stay off by default.

Migrations run **once per `up`** in the one-shot `migrate` service (the slim `jobs` image,
`backend/Dockerfile.jobs`: no torch, PostgreSQL 16 client, `age`), after `db-roles` and before
the backend; the backend image itself never migrates (on Azure, while it ran, the same image
ran as a migration Job that CD started before updating the apps). To build the index, run the
ingestion and indexing steps from [step 4](#4-build-the-corpus-and-the-index) against the
same database.

### Run on local Kubernetes (k3d)

The other actively maintained install target besides Docker: a local k3d cluster (1 server +
2 agents), with CloudNativePG for Postgres, Sealed Secrets, and an Envoy Gateway in front of
the apps.

```bash
scripts/k8s/cluster-up.sh                        # creates the cluster + installs the controllers
scripts/k8s/deploy-local.sh --dry-run            # proves the apply/wait order with no cluster
scripts/k8s/deploy-local.sh                      # real run: namespace -> secrets/config ->
                                                  # CNPG Postgres -> roles Job -> migrate Job ->
                                                  # backend/frontend Deployments
scripts/k8s/cluster-down.sh                       # tears the cluster down
```

**Boundary:** the backend/frontend/jobs images are still a placeholder tag in the committed
manifests. What runs for real today: the cluster and its controllers, CloudNativePG Postgres
(including a failover drill), the roles Job, the `gate.sh --k8s` chaos drills that need no
app image, and the backup Object Lock check. A real `deploy-local.sh` run stops, fail-closed,
at the migrate Job (its image does not exist yet), so the backend/frontend Deployments are
never rolled out until real images are built. The autoscaling, policy, restart and
in-cluster eval steps are listed in the gate but deferred. See [`docs/DEPLOYMENT_TARGETS.md`](docs/DEPLOYMENT_TARGETS.md) for the current state of
every install target.

### Latency instrumentation and metrics

Every answer (`/chat` and `/chat/stream`) is timed per pipeline stage — classify, query
embed, hybrid search, rerank (load vs inference), time to first token, total — and logged as
one JSON line (`rag_app.timing`, stdout): stage names and durations only, never the question,
the answer, a user id or an IP.

The same numbers feed Prometheus histograms (label: `stage` only) plus an in-flight chat
requests gauge, served on a **separate internal metrics port** (`METRICS_PORT`, default
`9100`) — never the API port, and never published to the host. `METRICS_BIND_ADDR` (default
`0.0.0.0`, needed so the separate `prometheus` container can reach it over the compose
network) can be narrowed to `127.0.0.1` once the only reader is a same-pod/sidecar scraper —
nothing read this port on Azure (no managed Prometheus there), and Container Apps ingress
used to be configured once, by hand, at creation time and only ever targeted port 8000
regardless of this setting.
The `prometheus` service in `docker-compose.yml` scrapes it (7-day retention, UI on
`http://127.0.0.1:9090`, image pinned by digest):

```bash
docker compose up -d --build backend prometheus   # (needs db/db-roles/migrate already up)
open http://127.0.0.1:9090                        # Graph: secrag_chat_stage_seconds_bucket
curl -s http://127.0.0.1:9090/api/v1/query --data-urlencode \
  'query=histogram_quantile(0.95, sum(rate(secrag_chat_stage_seconds_bucket[5m])) by (le, stage))'
```

**Explicit Ollama context window (`num_ctx`).** `Settings.num_ctx_answer` /
`num_ctx_groundedness` (`llm.py`, `generation.py`) are passed on every answer-generation and
groundedness-check call so a prompt is never silently truncated by Ollama's small built-in
default (2048 tokens) — a request without an explicit `num_ctx` logs a warning
(`rag_app.llm`, stderr) instead of failing when the estimated prompt size would not fit.
**Both settings must stay equal**: Ollama reloads the whole model (~6.3 s, measured) whenever
a request's `num_ctx` differs from the one it is currently loaded with, and one answer always
calls generate then groundedness back to back — a mismatch would reload qwen twice per
answer. Only the Ollama path reads these; Azure OpenAI's context window is fixed by the
deployment. See `docs/adr/adr_phase11_stability.md` decision 8 for the measured VRAM numbers
and the full reasoning.

**Latency baseline, methodology and the real gate check.**
`python -m rag_app.eval.latency` runs the golden set through the real per-request pipeline
shape: p50/p95 per stage plus the machine/model details needed to compare runs like for like,
ALWAYS 2-thread pinned (`OMP_NUM_THREADS`/`MKL_NUM_THREADS=2`, exported by `gate.sh`'s
`step_latency` before the interpreter starts, plus a defensive `torch.set_num_threads(2)`
inside `main()`) — matches Azure's 2-vCPU container and the number the absolute rerank floor
is judged on, so dev box/CI/Azure all measure the same thing. A routine run (the
gate step `latency`, `--full`/`--only latency`) writes the git-ignored `eval/
latency_results.json` **and is a real pass/fail check**: it compares its own p95 per stage
against the git-tracked ADOPTED baseline `eval/latency_adopted_baseline.json` (+50% relative
tolerance + a flat 25 ms margin — rationale in `latency.py`'s module docstring), enforces the
absolute `rerank_inference` floor (≤ 1.5 s) regardless of tolerance, and fails on a config
mismatch between the live Settings and what the baseline was measured with.
`--update-baseline` writes the FROZEN "before" file instead (`eval/latency_baseline.json`,
never regenerated); `--update-adopted-baseline` writes the adopted one (done on purpose, by
an operator, after a reranker config is actually adopted — never on a routine gate run, so
ordinary timing jitter never dirties the tree either way). `--reranker-mode` (default
`shared`) picks which reranker instance(s) the benchmark loop uses:
`fresh` builds a brand-new `CrossEncoderReranker()` per golden-set item — exactly how the
committed, frozen `eval/latency_baseline.json` ("before", `b77f69f`) was produced, kept
available only to reproduce that methodology on request, never to regenerate the file itself;
`shared` (the default, what a routine run now measures — the "after" number) uses the real
`reranking.get_shared_reranker()`, warmed once before the loop exactly like the FastAPI
lifespan does, so `rerank_inference` reflects genuine production steady-state cost instead of
a fresh-instance warm-up artifact repeated on every sample; `warm-single` is a throwaway
instance of the same class, warmed the same way but never the production singleton — the
"before, warm" reference for the ADR (isolates "reload tax removed" from the shared-reranker
fix's own algorithmic choice). `--warm-vs-cold` and `--concurrency N` are two further one-off
modes (own git-ignored output files): the first isolates a fresh instance's cold first call
from its own later, already-warm calls; the second pools `rerank_inference` latency across N
threads sharing the one warmed instance (the concurrent-load contention number).
`scripts/gate.sh`'s `LATENCY_EXTRA_ARGS` env var (unset by default) passes extra flags to the
gate's `latency` step for these ad-hoc runs, against the isolated gate project. See `docs/adr/
adr_phase11_stability.md` decision 8 for the full measurement table.

**Single shared reranker.** Before this fix, `generation.py` constructed a brand
new `CrossEncoderReranker()` on every `/chat`/`/chat/stream` call, reloading the ~2.2 GB
cross-encoder from disk on every answer (`rerank_load`, ADR decision 8's baseline). Now
ONE instance (`reranking.get_shared_reranker()`) is loaded and warmed up (one dummy `predict`
call) in the FastAPI lifespan, before the app starts serving traffic, and reused by every
request, the `eval` gate step and `agentic.py` — so `rerank_load` is ~0 for every real
request (the one real load happens once, at start-up). The cross-encoder's `max_length` is
pinned to 512 tokens per (query, chunk) pair (256 since a later tightening — see below). The
purger/backup/migration Jobs (slim `jobs` image, no torch) never construct or import it. A
process-wide concurrency cap (`Settings.rerank_concurrency`, default 2) bounds how many
`predict()` calls run at once — the rest wait, never fail.

**Reranker baked into the backend image.** `backend/Dockerfile` downloads the
pinned `reranker_model`@`reranker_revision` (config.py — the SAME Settings the app reads, so
the baked snapshot can never drift from what is actually requested at runtime) into the
image's Hugging Face cache at build time, then sets `HF_HUB_OFFLINE=1`. A cold container —
including the very first start on Azure, with no egress at all — reranks with no network
call, ever; CI's `backend-image` job proves this with a throwaway `docker run --network
none` container (no access to any real data/volume). The download layer copies only the two
files (`rag_app/__init__.py`, `rag_app/config.py`) `get_settings()` needs, before the rest of
`src/` — so an ordinary code-only commit reuses the cached layer instead of re-downloading the
snapshot (CI also caches it, `type=gha`).

**Custom Ollama image (slimmed later).** `ollama/Dockerfile` is two-stage:
`builder` is `FROM ollama/ollama@sha256:…` (a specific, digest-pinned release — never
`:latest`, which floats) with `bge-m3` pulled into the image's model store at build time
(start the server, wait, pull, stop — the only way to bake an Ollama model); `final` is
`FROM ubuntu:24.04@sha256:…` (the EXACT base the upstream release itself ships, same glibc
ABI) with only the CPU `libggml-cpu-*.so` backends + the model store copied in — the GPU-only
backends (`cuda_v12`, `cuda_v13`, `mlx_cuda_v13`, `vulkan`) are dropped, shrinking the image
from 4.83 GB to 1.12 GB (`docker image inspect`). Fixed the Azure `secrag-ollama` ephemeral-
storage loss (a bare `ollama/ollama:latest` drops the pulled model on every scale-to-zero /
replica restart): a fresh container embeds with **no** `ollama pull` ever
needed again, and a much smaller image to pull on a cold start (the fat image's pull
time was the actual root cause of the first promotion's cold-start failure, fixed together
with a longer embed-wait timeout — `EMBED_TIMEOUT_SECONDS`, see
[Architecture decision records](#architecture-decision-records)). Proven offline the same way
as the reranker — a throwaway `docker run --network none` container's `/api/embed` returns a
real embedding vector, bit-identical to the fat image's (CI's `ollama-image` job, `ci.yml`).
CD built, pushed and deployed this image to `secrag-ollama` **before**
`secrag-backend`/`secrag-frontend` (the backend calls Ollama synchronously for embeddings, so
it had to already be serving the baked-in model before the backend's new revision took
traffic) — see the [Deployment](#deployment-azure-pipeline-historical--ran-through-phase-14)
section above. See `docs/adr/adr_phase11_stability.md` decisions 8 and 11 for the pinned
digests, image size and the full reasoning.

### Recovering from a changed master key

If the API refuses to start because stored user keys do not unwrap with `DATA_MASTER_KEY`
(or `diag_keys.py` reports `KO > 0`), an older key may still exist (password manager, an old
`.env`, shell history). `scripts/azure/key_recovery.sh` tests candidate keys **without ever
printing, logging or storing them**:

```bash
scripts/azure/key_recovery.sh init             # ~/.secrag-recovery/candidates (dir 0700, file 0600)
nano ~/.secrag-recovery/candidates             # one key per line — never on the command line
# locally, against a throwaway copy of the database (PG* variables):
scripts/azure/key_recovery.sh check --accounts all --current-key-from-env-file backend/.env
# ... rewrap / erase (below); only when every outcome is done:
scripts/azure/key_recovery.sh shred            # overwrite + delete the candidates
```

(Azure's own tunnel wrapper, `db-tunnel.sh`, lived alongside this tool but was Azure-only —
removed with the rest of the CD/Azure tooling; it still exists on the read-only `azure`
branch, unchanged, for exactly this flow against the Azure database as it stood at phase 14.)

It prints the total (`accounts: N in total`) and only `account #i: candidate #j OK|KO`
lines; pass that `N` back as `--expect-total N` so a later command refuses if accounts were
added or erased in between. A match is re-wrapped under the current key with `rewrap` (dry
run by default; `--apply` only after a `pg_dump`). Keep the candidate file until every outcome
is done, then `shred`. On the local development DB, an account that no key unwraps is erased
with
`key_recovery.sh erase --account I --expect-total N --current-key-from-env-file backend/.env`
(dry run; then `--apply --i-have-a-snapshot`): in the same transaction it proves the current
key is the app's key (it must match the stored master-key fingerprint, if any, and unwrap at
least one *other* account — a wrong env file is refused; while no fingerprint is stored it
must unwrap **every** other account, or `--expect-readable R` must match `check`'s readable
count, because an old key still opens the accounts wrapped under it), re-checks the current
key and every candidate on that account, and uses the app's own erasure path (tombstone).
When no recovery is attempted (no candidate file), `check` and `erase` take `--no-candidates`
and there is nothing to shred. It needs migration 0005 and never ran against Azure — there
the owner deleted the account in the app. Locally, compose needs `DATA_MASTER_KEY=unused`
**inline** (interpolation only) to start `db`, `db-roles` and
`migrate`; a stale container on the same volume is removed first; the plaintext pre-erase
`pg_dump` goes to `~/secrag-backups` and is deleted within 14 days; and the first API start
after the erase is the **native** one (it reads `backend/.env`, with no `DATA_MASTER_KEY` in
the shell). The exact command list and the full procedure are in
[ADR phase 11 — Key recovery](docs/adr/adr_phase11_stability.md#key-recovery-d-2026-09-29-2).

### Backups

Backups are `pg_dump` files encrypted with [age](https://age-encryption.org) to a **public**
key; only the owner holds the private key (password manager + an offline copy). Every copy
is kept at most **14 days** (one constant, `backend/src/rag_app/retention.py`). Erased
accounts stay erased after a restore: the tombstones are also exported outside the database,
and a restore applies them again before the app reopens.

```bash
# Encrypted dump as the read-only role secrag_backup (never inside a git work tree):
DATABASE_URL=postgresql://secrag_backup:…@127.0.0.1:5432/rag BACKUP_AGE_RECIPIENT=age1… \
  scripts/db/backup.sh --file                 # → ~/secrag-db-backups/secrag-<ts>.dump.age
# Weekly copy of the newest Azure Blob dump + tombstone export (Linux az, logged in):
BACKUP_STORAGE_ACCOUNT=<account> scripts/db/backup-pull.sh
# Restore into a NEW, EMPTY database as its owner (roles.sql applied on that server first):
RESTORE_DATABASE_URL=postgresql://<owner>:…@127.0.0.1:5432/<empty db> \
  scripts/db/restore.sh --dump secrag-<ts>.dump.age --identity <private key file> \
  --tombstones-dir <tombstone exports>
```

A restored database is readable only with the **same `DATA_MASTER_KEY`** it was dumped
under: the dump carries the wrapped user keys and the stored master-key fingerprint. Keep
that key escrowed next to the age private key (password manager + offline copy) and start
the app on the restored database with it — any other key fails closed at start-up. A failed
`pg_dump` never leaves a dump behind (file or blob), and the pruners report — and never
delete — a dump name with an impossible or future date.

While Azure ran, a daily Job ran `backup.sh --blob` (managed identity, no storage keys)
and failed if a dump older than 14 days was still there. To schedule `backup-pull.sh` weekly
from Windows, a Task Scheduler entry can run
`wsl -e bash -lc 'BACKUP_STORAGE_ACCOUNT=<account> ~/proyectos/rag_app/scripts/db/backup-pull.sh'`.
The gate step `backup-drill` proves the whole cycle on throwaway databases and keys (see
[ADR phase 11](docs/adr/adr_phase11_stability.md), decision 5).

Tombstone exports are written by the purger on every run (while Azure ran: Blob `tombstones/`;
locally: the git-ignored `.tombstones/`). Each export is the full list, so exports older
than **30 days** are pruned and the newest valid one is always kept; if a file name cannot
be judged (an impossible or future date), nothing is pruned and the run exits non-zero with
a WARNING line naming the file. `backup-pull.sh` applies the same rule to its local copies.

### Account erasure

`DELETE /account` answers **202** after one short transaction: the user's data key is
deleted (crypto-shred — everything they wrote is unreadable from that moment), the email
and password hash are scrubbed, the account is marked deleted (its tokens stop working) and a
tombstone is queued. The **purger** removes the remaining rows in small batches, leaf-first
(messages → conversations → verification tokens → the user row), as the least-privilege role
`secrag_purger`: an hourly Job while Azure ran, and locally the compose service `purger` (set
`SECRAG_PURGER_PASSWORD` in the shell or a root `.env`; `PURGE_INTERVAL_SECONDS`, default
3600). By hand:

```bash
DATABASE_URL=postgresql+psycopg://secrag_purger:…@127.0.0.1:5432/rag \
  python -m rag_app.erasure purge --export-dir .tombstones       # every pending erasure
python -m rag_app.erasure purge-now <request-id> --export-dir .tombstones
```

Every run also counts the erasures still open: one open for more than 24 h (the promise of
the 202) is reported as `purger: WARNING: N erasure(s) overdue` and the run exits 1, so a
purge Job that is not scheduled, keeps failing or keeps being skipped shows up as failed.
`--until-done` (used by `restore.sh`) exits 1 while any erasure is still open. If the short
transaction of `DELETE /account` cannot get the account's row lock within 2 s, the API
answers **503** with `Retry-After` and nothing is changed.

The gate step `erasure-scale` erases synthetic users with 100,000 messages each under
concurrent login and listing load and checks the request stays under 200 ms (measured:
35-74 ms), the connection pool is never exhausted, no lock error reaches another request and
a purger killed mid-way is completed by the next run.

### Demo mode (historical — while Azure ran)

While it ran, Azure kept all three apps (backend, Ollama, frontend) at **min-replicas 0** by
default, so a cold start (a fresh replica + the Ollama model it needs) made the very first
question after a while slow. Demo mode stayed at the phase 14 version along with the rest of
the Azure deployment: `scripts/azure/demo-mode.sh`/`demo-guard.sh` and
the hourly `demo-guard.yml` safety net were removed with the rest of the Azure-only tooling —
they are preserved, unchanged, on the read-only `azure` branch. No demo currently runs (see
[`docs/adr/adr_azure_freeze.md`](docs/adr/adr_azure_freeze.md)).

The commands used to be `scripts/azure/demo-mode.sh on|status|off` (fixed 3h window, tags every
app `secrag-demo-until=<now + 3h>`, rolls back everything on a failed health check) plus the
hourly guard's scale-down-only backstop. Ollama was kept at min-replicas 0 (see
[ADR phase 11](docs/adr/adr_phase11_stability.md), decision 11).

## API at a glance

The user-facing routes below; the `/admin/*` routes (accounts, invites, health, latency,
quality, erasure, audit log, alerts) are not repeated here — see
[`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) for the full route list.

| Endpoint | Purpose |
|---|---|
| `POST /auth/register` · `POST /auth/login` · `GET /auth/me` | Account creation (invite or dev only, risk-scored), login (rate-limited), current user |
| `POST /auth/verify` · `POST /auth/resend-verification` | Email verification (POST with the token in the body) |
| `POST /auth/forgot-password` · `POST /auth/reset` | Password reset request (enumeration-safe) and consume (single-use, 30 min) |
| `POST /auth/logout` · `POST /auth/change-password` | Log out the current session; change password (re-authenticates, revokes other sessions) |
| `GET /account/sessions` · `POST /account/mfa/*` | List/revoke this account's sessions; enroll/confirm/step-up TOTP MFA |
| `POST /chat/stream` | Authenticated SSE stream: pipeline stages, answer tokens, citations, token usage; once the daily answer cap is reached, an `error` event (`daily_cap_reached`) |
| `GET/PATCH/DELETE /conversations…` | Encrypted conversation history |
| `DELETE /account` | GDPR erasure, **202 Accepted**: crypto-shred + PII scrub at once; the rows are purged within 24 h, backup copies expire within 14 days |

**Daily answer cap.** Several accounts can still share one proxy IP in a cloud deployment
(even though self-service sign-up is closed — see [Access modes](#access-modes-who-can-sign-in)
above), so the per-IP rate limit cannot bound total spend on its own. Every answer that needs
the LLM is counted in `usage_daily` (one row per UTC day: answers and tokens, no personal
data) at the **start** of the request, before any LLM call, in one race-safe `INSERT … ON
CONFLICT … WHERE answers < cap` statement. Turns that fail or are interrupted inside the
pipeline count too, because they may have spent tokens; a turn refused before the pipeline
(the data key does not unwrap, the message cannot be stored) does not, and the canned
greeting reply makes no LLM call and does not count. Every LLM call has a `max_tokens`
bound, so the worst-case cost of a day at the cap is known in advance
([ADR phase 11 — Costs](docs/adr/adr_phase11_stability.md#costs)). Set `DAILY_ANSWER_CAP`
(default 150 = the Azure value; `0` switches it off, `ENV=dev` only).

## Security

- [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) — STRIDE per trust
  boundary and a vulnerability catalogue cross-referenced against OWASP Top 10:2025, OWASP
  API Security Top 10:2023 and the OWASP Top 10 for LLM Applications 2025. Every entry
  carries a status (`mitigated`/`planned`/`accepted`), a defence difficulty, an attack
  level and a test ID; a `mitigated` entry's test ID is checked by its own gate step
  (`threat-catalogue`) to resolve to a real, existing test.
- [`docs/security/SECURITY_REVIEW.md`](docs/security/SECURITY_REVIEW.md) — a plain-language
  summary: scope, method (threat model, the catalogue, automated tests, OWASP ZAP,
  devil's-advocate reviews) and every finding with its severity and how it was closed
  (fix/commit/test) or accepted as a risk, each with a tracking reference.
- **Session lifecycle:** every session idle-expires after 15 minutes, whatever the
  role (`rag_app.sessions.IDLE_TIMEOUT_MINUTES`); an admin's MFA step-up ("fresh" elevated
  privilege on top of a normal session) decays on its own after another 15 minutes
  (`MFA_STEP_UP_TTL_MINUTES`) and must be repeated — it is never good for the rest of a long
  session. `GET /account/sessions` lists an account's own live sessions (device/browser
  hint, created/last-seen, never a raw IP) with a "log out everywhere" action; a password
  reset, an erasure or a proven MFA re-enrolment all revoke every other session.
- **Operator guidance — a separate admin account (no code enforces this):** create
  the admin account used to sign in to `/admin` with its OWN email address and password via
  `python -m rag_app.admin create`, never by promoting (there is no "promote" — `role` is
  never writable through any route, see `rag_app.admin`'s own module docstring) or reusing a
  personal/demo account. Keeping the two separate means an admin's day-to-day browsing (the
  personal account) is never itself a stepped-up admin session, and losing one account's
  credentials never also hands over the other.

## Architecture decision records

All ADRs live in [`docs/adr/`](docs/adr/); the phase 5-14 ones below cover the material this
README talks about most; the folder also holds the ADRs for the later phases (15-17):

- [ADR phase 5 — Agentic router is not the default (kept behind a benchmark)](docs/adr/adr_phase05_agentic_router.md)
- [ADR phase 6 — GDPR data erasure (crypto-shred + hard delete + replay)](docs/adr/adr_phase06_gdpr_erasure.md)
- [ADR phase 9 — Deployment (containers + CD to GHCR)](docs/adr/adr_phase09_deployment.md)
- [ADR phase 10 — Cloud deployment (Azure)](docs/adr/adr_phase10_azure.md)
- [ADR phase 11 — Stability: data persistence and rerank latency](docs/adr/adr_phase11_stability.md)
- [ADR phase 12 — Security baseline: sessions, BFF, CSRF, headers/CSP](docs/adr/adr_phase12_security_baseline.md)
- [ADR phase 13 — Admin dashboard + CD per-image build](docs/adr/adr_phase13_dashboard.md)
- [ADR phase 14 — Conversational assistant](docs/adr/adr_phase14_assistant.md)
- [ADR — Azure stayed at the phase 14 version](docs/adr/adr_azure_freeze.md)
- ADRs for the later, still-dormant or in-progress phases (permission-safe answer cache,
  streaming v2, emergency switches, the Kubernetes cluster, the agent orchestrator and more)
  are in the same folder.

## Licences and attribution

- **Password denylist** — the backend's password policy
  (`backend/src/rag_app/password_policy.py`) checks new/changed passwords against the
  NCSC's published list of the 100,000 most commonly used/breached passwords. This project
  bundles it from **[SecLists](https://github.com/danielmiessler/SecLists)** (MIT License,
  © Daniel Miessler and contributors), file
  `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` — itself sourced from the
  NCSC's own analysis. A citable, crawlable redistribution licence could not be confirmed
  directly from `ncsc.gov.uk` at the time this was added (its copyright/licence footer is
  client-rendered), so the SecLists mirror is used instead, gzip-compressed (~420 KB) and
  sha256-pinned so a later drift in the upstream file is a detectable test failure
  (`backend/tests/test_password_policy.py`).
- **Reranker model** — `BAAI/bge-reranker-base` (MIT License), pinned to a specific Hugging
  Face Hub commit (`RERANKER_REVISION`, `backend/src/rag_app/config.py`) and baked into the
  backend image offline.
- **PDF ingestion (PyMuPDF family)** — `backend/src/rag_app/ingestion/convert.py` converts
  PDFs with `pymupdf`, `pymupdf4llm` and `pymupdf-layout` (all pinned `1.28.2`), which ship
  in the backend image. Their own licence is a dual grant from Artifex Software — the GNU
  Affero General Public License v3.0 (AGPL-3.0) or an Artifex commercial licence — **not**
  this repository's MIT licence. AGPL-3.0 §13 (network use) is relevant here because the
  backend is a network service: the "Source code" link rendered on every page of the UI,
  and <https://github.com/davidmorgadocarames/rag_app> itself, point at the full
  corresponding source of the running service. `docs/THIRD_PARTY_LICENSES.md` lists every
  third-party package and licence shipped in the backend and frontend images, generated
  from the lock files by `backend/src/rag_app/devtools/third_party_licenses.py` — it also
  flags any other copyleft, proprietary or unlabelled dependency that is not (yet) named
  here. **This is a factual statement about the licences involved, not legal advice —
  confirm with a lawyer before any real public launch of this service.**
- **LGPL-3.0 dependencies (dynamic linking)** — `psycopg`/`psycopg-binary` (the PostgreSQL
  driver, backend image) and the native `libvips` binaries bundled by `sharp`
  (`@img/sharp-libvips-*`, 10 platform builds, plus sharp's own LGPL-combined platform
  variants `@img/sharp-win32-*` and `@img/sharp-wasm32` — Next.js's optional
  image-optimisation dependency, frontend build) are licensed under the GNU Lesser General
  Public License v3 (LGPL-3.0-or-later). All of these are used unmodified, reached only
  through a normal dynamic import/link (Python `import psycopg`, Node's native module
  loading) — never statically linked into or distributed as a modified combined work. This
  is the standard case the LGPL's own linking terms are written to permit without
  extending the LGPL to the rest of the codebase, covered by the same pending lawyer
  confirmation as the AGPL note above, not a
  separate one-off.

## License

[MIT](LICENSE) © 2026 David Morgado Carames
