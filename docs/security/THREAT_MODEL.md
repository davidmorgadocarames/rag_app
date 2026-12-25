# SecRAG — Threat model and vulnerability catalogue

> Phase 12 (12a — `docs/adr/adr_phase12_security_baseline.md` once written in 12.2.7)
> introduces this document. It is kept current by every later phase that touches a trust
> boundary, adds a route, or closes a catalogue entry — see each entry's **Phase** and
> **Test ID** columns.

## 1. Scope and method

STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service,
Elevation of privilege) per trust boundary, then a vulnerability catalogue cross-referencing
three public lists — OWASP Top 10:2025 (web application risks), OWASP API Security Top
10:2023, and the OWASP Top 10 for LLM Applications 2025 — with SecRAG's own code-review
findings (F1–F11, found 2026-09-26) folded into the matching entries. Every catalogue entry
carries: **status** (`mitigated` / `planned` / `accepted`), **defence difficulty** (how hard
the control is to build), **attack level** (how hard the attack is to pull off against this
app today), **assigned phase**, and a **test ID** — a `path::test_function` that proves a
`mitigated` entry, or the future task that will close a `planned` one. The `threat-catalogue`
gate step (§6) enforces that every entry has a phase and a test ID, and that every
`mitigated` entry's test ID resolves to a real, existing test.

This document stays at the level of controls and verification — no exploit payloads, no
working proof-of-concept code, no secret values (DEFINITION_OF_DONE.md "Universal norms").

**Phase 22 (T22.0.4, DEC-092 C8):** `docs/security/SCENARIO_CATALOGUE.yaml` is this
document's attack-scenario sibling — one YAML entry per pentest scenario (id, OWASP
Web/API/LLM code, ATT&CK/ATLAS technique, box level, single or chain incl. chains of 3+,
precondition, script placeholder, expected signal, criterion), validated by the
`scenario-catalogue` gate step with the same discipline §6 describes for this file's own
Markdown tables. It covers every OWASP category this file's §5 catalogue names (no blind
category), plus the document-generator (DG-*), compound-request (MR-*/CH-*) and new
streaming-v2/answer-cache (SV-*/AC-*) surfaces described in TB10/TB11 below.

## 2. Data-flow diagram

Reflects the architecture as of Phase 11c (standard Container Apps environment `secrag-cae`,
ADR 11 decision 10) plus the local development stack.

```mermaid
flowchart TB
    subgraph Internet["Public internet"]
        Browser["Browser"]
        DemoUser["Demo user"]
    end

    subgraph GH["GitHub"]
        Actions["GitHub Actions CI/CD (OIDC)"]
        GHCR["GHCR (container images)"]
    end

    subgraph CAE["Azure Container Apps environment (secrag-cae)"]
        FE["frontend app\n(Next.js, BFF route handlers,\nincl. /api/health, DEC-005)"]
        BE["backend app\n(FastAPI) — public today (12a)\ninternal from 12b (T12.6b.5)"]
        OLL["ollama app\n(internal ingress only)"]
        SV2["stream-v2 durable task\n(dormant, X13 — DEC-125)"]
        CACHE["answer cache\n(permission-keyed, DEC-068/DEC-126)"]
        JM["Job: migrate\n(one-shot, pre-deploy)"]
        JP["Job: purge\n(hourly CronJob-style schedule)"]
        JB["Job: backup\n(daily)"]
    end

    PG["Azure Database for PostgreSQL — Flexible Server\n(pgvector)"]
    AOAI["Azure OpenAI\n(GlobalStandard deployment)"]
    BLOB["Azure Blob Storage\n(encrypted backups)"]
    ACS["Azure Communication Services\n(SMTP, from 12b)"]
    DG["demo-guard workflow\n(hourly scale-down backstop)"]

    Browser -->|HTTPS| FE
    DemoUser -->|HTTPS, demo account DEC-007| FE
    FE -->|cookie-forwarded, allow-listed\n/api/... incl. /api/health| BE
    BE --> PG
    BE -->|internal ingress| OLL
    BE -->|API key, GlobalStandard| AOAI
    BE -->|12b: verify/reset/lockout emails| ACS
    BE -->|same process, ownership-checked\n(SV-01/SV-02/SV-03)| SV2
    BE -->|read/write, keyed AFTER\npermission-filtered retrieval\n(AC-01/AC-02)| CACHE
    JM --> PG
    JP --> PG
    JB --> PG
    JB --> BLOB
    Actions -->|build + push by digest| GHCR
    Actions -->|CD: deploy by digest,\nOIDC federated credential| CAE
    DG -->|scale 0/1 only| CAE

    subgraph Dev["Local dev stack (WSL2, not internet-reachable)"]
        Compose["docker compose\n(db, backend, frontend)"]
        GateProj["gate project\n(compose.gate.yml, isolated DB)"]
        NativeOllama["native Ollama\n(reused by compose + gate)"]
        Prom["Prometheus\n(scrapes :9100)"]
        Mailpit["Mailpit\n(127.0.0.1, from 12a T12.1.11)"]
    end

    Compose --> NativeOllama
    GateProj --> NativeOllama
    Compose -.->|SMTP, local only| Mailpit
    Compose -.->|scrape| Prom
```

## 3. Trust boundaries

| ID | Boundary | Crosses from → to | Notes |
|---|---|---|---|
| TB1 | Public internet ↔ frontend/BFF | Browser / Demo user → `frontend` app | Only boundary exposed to anonymous traffic. CSRF, CSP, cookie, rate-limit and auth controls concentrate here. |
| TB2 | BFF ↔ backend | `frontend` route handlers → `backend` app | Same Container Apps environment; backend reachable by its in-environment name (`BACKEND_URL`) regardless of ingress visibility (12a public, 12b internal). Cookie forwarded; the legacy Bearer rollback path (12a only) was removed entirely in 12b (T12.5.3) — cookie authentication is the only path left. |
| TB3 | Backend ↔ Postgres | `backend` / Jobs → Flexible Server | TLS required; least-privilege DB roles (app/purger/backup/retention) per migration grants (X4); firewall allows Azure-internal traffic (DEBT-016, accepted risk, §5.4). |
| TB4 | Backend ↔ Ollama | `backend` → `ollama` app (internal ingress only) / native Ollama locally | Never internet-reachable; no authentication layer of its own — relies on network isolation. |
| TB5 | Backend ↔ Azure OpenAI | `backend` → Azure OpenAI GlobalStandard endpoint | API-key auth; GlobalStandard means prompts may be processed outside the EU (DEBT-020, accepted risk, §5.4). |
| TB6 | Backend ↔ Azure Communication Services | `backend` → ACS SMTP (from 12b) | Carries verification/reset links and the recipient's email address; abuse limits planned T12.4.8. |
| TB7 | CI/CD ↔ Azure | GitHub Actions → GHCR / Container Apps / Jobs | OIDC federated credential (no stored cloud secret); images deployed by digest; `secrag/gate-full` status gates `main` deploys. |
| TB8 | demo-guard ↔ Azure | Scheduled workflow → Container Apps | Scale-down only (`test_the_script_can_never_scale_up`); backstop for the manual demo-mode window (DEBT-011/030, §5.4). |
| TB9 | Local dev stack | WSL2 host only | Lower trust requirements by design (not internet-reachable); still shares code with prod paths, so dev-only bypasses are fail-closed (`ENV=prod` guard, `test_env_guard.py`). |
| TB10 | Backend ↔ stream-v2 durable task | `backend` → `rag_app.api.features.stream_v2` / `rag_app.streaming.runner` (dormant, X13 — DEC-125) | Same process, no network hop; every task is reached only through the owning conversation (`_owned_task`, 404 not 403 — API-1). `docs/security/SCENARIO_CATALOGUE.yaml` scenarios SV-01 (lease/replay hijack across a worker-crash handoff), SV-02 (Stop bypass) and SV-03 (`Last-Event-ID` replay across users) probe this boundary; security enforcement here is never itself dormant. |
| TB11 | Backend ↔ answer cache | `backend` → `rag_app.cache` (in-process today; Valkey-backed once DEC-126 lands as the always-on default) | Cache key is built from the asking user's own permission-filtered retrieval output (chunk ids/versions/text + model + prompt version), never from the question text alone or the user's identity — a cross-permission hit is structurally impossible by construction (T15.7.5). `SCENARIO_CATALOGUE.yaml` scenarios AC-01 (cross-permission leak/poisoning) and AC-02 (cache key confusion) attack this claim directly rather than taking it on trust. |

## 4. STRIDE per trust boundary

Existing controls are already merged/tested on `main`; planned controls name the task that
adds them. `DEC-005/006/007` are the three Phase-12 decisions the user ratified 2026-10-16.

### TB1 — Public internet ↔ frontend/BFF

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Spoofing | Session/credential theft via XSS exfiltrating a `localStorage` token (F1) | Password hashing (`test_password_roundtrip`), JWT signature/expiry checks; `__Host-` cookie + `HttpOnly` session (T12.1.3, `backend/tests/security/test_auth_cookies.py::test_logout_makes_the_cookie_fail_server_side`), CSRF double-submit (T12.1.4, `backend/tests/security/test_csrf.py`), nonce CSP enforcing with zero violations (T12.2.2/T12.2.3, `frontend/e2e/security-headers.spec.ts`) | — |
| Tampering | CSRF on state-changing routes | Signed double-submit token, `Origin` check (T12.1.4, `backend/tests/security/test_csrf.py::test_logout_with_a_valid_csrf_token_succeeds` et al.) | — |
| Repudiation | No record of who acted when sessions aren't server-tracked | Server-side `sessions` table (migration 0006, T12.1.1, `backend/tests/security/test_sessions.py`); security audit log (`audit_events`, migration 0010, T15.3.1-5, DEBT-007, `rag_app.audit`) covers login success/failure, lockout, MFA, role change, admin actions, erasure, password reset, session revocation, rate-limit blocks, CSP reports and defence-lab runs, append-only for the real app role (`backend/tests/security/test_db_roles.py::test_secrag_app_cannot_update_audit_events`/`::test_secrag_app_cannot_delete_audit_events`), pseudonymised on erasure (`rag_app.erasure.PURGE_STEPS`), age-retained daily (`rag_app.audit.retention_sweep`, `secrag_retention` role) | — |
| Information disclosure | `/docs`, `/redoc`, `/openapi.json` public (F7); CORS `*` methods/headers (F8) | Docs gated to `ENV=dev` (T12.2.4); CORS narrowed in 12a, then **removed entirely** in 12b (T12.5.3, `backend/tests/test_security_headers.py::test_cors_is_removed_entirely_even_for_the_frontends_own_origin`) — the BFF-based frontend never triggers a browser CORS preflight at all | — |
| Denial of service | Anonymous chat cost (daily cap already mitigates, §5.5); on Azure every request arrives from the same internal address today, so per-IP limiting is defeated (F4). **Caveat (DA-12aC-2, DEBT-034):** `login:<email>:<ip>` keying only closes to a per-account bucket once a caller actually goes through the BFF and signs its IP; a request reaching the public backend directly (still possible until 12b's internal ingress) falls back to the shared Azure connection address, collapsing the key to `login:<email>` only — targeted per-account login throttling, not worse than the old pure-IP keying, accepted until 12b. **DEBT-074 (fixed, 15-F):** `register()`'s own signup-velocity check (`rag_app.risk.SignupTracker`) used to score the raw connection address directly instead of going through `_client_ip()` — on Azure (internal ingress only) that collapsed EVERY caller into one shared bucket, so 5 sign-ups by anyone blocked registration for everyone for up to an hour | Daily answer cap (`test_the_default_cap_is_on_and_valid_in_prod`); per-IP/account rate limits keyed by the signed client IP (F4, T12.1.6, `backend/tests/security/test_client_ip.py::test_rate_limit_login_is_keyed_by_account_not_only_ip`); `register()` now resolves the same signed IP (DEBT-074, `backend/tests/security/test_register_client_ip.py::test_two_signed_client_ips_get_separate_signup_buckets`, `::test_the_block_applies_per_real_client_not_globally`, `::test_an_unsigned_header_falls_back_to_the_connection_address`, `::test_a_forged_header_does_not_let_an_attacker_claim_an_arbitrary_bucket`) | Fully closes (the DEBT-034 caveat above) only once the backend is unreachable except via the BFF (12b); per-client buckets across a MULTI-replica backend still need a shared store (16-D, Valkey `LimiterStore`, DEBT-010) — `SignupTracker`/`RateLimiter`/`EmailAbuseLimiter` are all in-process today (single-replica only) |
| Elevation of privilege | No roles today (F6) | `users.role` column exists (migration 0006); deny-by-default role -> permission map (`rag_app.authz`, T12.3.2/T12.3.2b), admin bootstrap CLI is the only writer of `role` (T12.3.3), admin routes additionally require MFA to be set on the session **and fresh** (`MFA_STEP_UP_TTL_MINUTES` = 15, T15.2.7/DEBT-055b — closes DA-13-C-5's "not time-limited" gap, `backend/tests/security/test_sessions.py::test_mfa_verified_at_decays_to_none_after_the_ttl`); client-tampering suite (mass assignment, header/query tricks, cookie tampering, direct calls, missing step-up) run as a role x route matrix generated from the permission map (T12.3.6, `backend/tests/security/test_client_tampering.py`) | — |

**Decision-driven (DEC-005/DEC-006):** `/api/health` added to the BFF allow-list (T12.1.5,
`frontend/app/api/health/route.ts`); `cd.yml`'s post-deploy check and `demo-mode.sh on` now
poll it instead of a backend FQDN (T12.5.6, 2026-11-12 — `backend/tests/test_cd_pipeline.py::
test_backend_health_check_goes_through_the_frontends_bff_not_its_own_fqdn`,
`backend/tests/test_demo_mode.py::test_on_health_checks_through_the_frontends_bff_not_a_backend_fqdn`)
so both keep working once the backend's own FQDN stops being reachable from the internet
(12b, T12.6b.5); the private smoke tools (`rag_ia/tools/smoke.py`) still need the same
change — orchestrator item, T12.5.6. BFF upstream/SSE timeouts set to **≥ 240 s** (T12.1.5)
so the 11b cold-start fix (170 s embed wait under Azure's ingress limit) is not silently
shortened by the new frontend hop.

### TB2 — BFF ↔ backend

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Spoofing | Backend trusting a forged client-IP header, or every request on Azure sharing the same internal address (F4). **Caveat:** closes fully only once the backend is unreachable except via the BFF (12b, DEBT-034) — until then a request straight to the backend's public URL still gets the shared address | HMAC-signed `X-SecRAG-Client-IP`, 300 s window (widened from 30 s in T12.3.0a/DEBT-038 — a cold start could outlast 30 s and silently degrade to the connection address), fallback + a `result`-labelled security event on failure (verified/fallback/stale/forged — `backend/tests/security/test_client_ip.py::test_missing_forged_or_stale_signature_falls_back_and_records_the_right_result`). **DEBT-063 (adopted end to end, 15-F, T15.8.1/T15.8.2):** the BFF signs from `X-Forwarded-For` (`CLIENT_IP_TRUSTED_HOPS` picks the entry; `frontend/lib/clientIp.ts::extractClientIp`, `frontend/lib/clientIp.test.ts`) and the backend verifies (`_client_ip`); two simulated clients get two different signed headers at the BFF (`frontend/lib/bffProxy.test.ts::"T15.8.2: two simulated clients behind the BFF get two DIFFERENT signed client IPs…"`) and two separate rate-limit buckets at the backend (`backend/tests/security/test_client_ip.py::test_rate_limit_chat_buckets_two_signed_clients_separately`, `backend/tests/security/test_register_client_ip.py::test_two_signed_client_ips_get_separate_signup_buckets`) — the mechanism and both end's wiring are proven; the real Azure `CLIENT_IP_HMAC_KEYS` secret value (already a `secretRef` on both apps) is operator-supplied at 15-P, see the runbook note below | 16-D's multi-replica rate limiting (Valkey-backed `LimiterStore`) depends on this block |
| Tampering | BFF silently mutating or dropping the SSE stream | Explicit allow-list route handlers, unbuffered SSE (T12.1.5, `frontend/lib/bffRoutes.test.ts`); real-browser proof a genuinely slow, multi-chunk, Ollama-backed stream survives the whole path (`frontend/e2e/auth.spec.ts`, DEBT-035, proven 2026-10-17: a real security-question chat turn took ~9.9 s end to end) | — |
| Information disclosure | BFF exposing `/metrics` or `/docs` by accident | Allow-list never includes them (`frontend/lib/bffRoutes.test.ts`, "never /metrics, /docs, /redoc or /openapi.json, whatever the method") | — |
| Denial of service | Slow/blocked upstream cut early by a short BFF timeout, defeating the 11b cold-start fix | BFF timeouts ≥ 240 s, keep-alive pings pass through (T12.1.5, DEC-006, `frontend/lib/bffProxy.test.ts`) | 1 fully-cold chat question smoke on Azure (T12.6a.5, 12a-P) |

### TB3 — Backend ↔ Postgres

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Tampering | SQL injection | ORM/parameterised queries (`test_malicious_title_round_trips_verbatim`) | — |
| Information disclosure | Bound parameters/PII leaking into error logs | `test_database_errors_never_render_bound_parameters`, `test_log_hygiene.py` suite | Audit log pseudonymised IPs (15.3) |
| Elevation of privilege | App role granted more than it needs | Per-role grants, no superuser (`test_roles_are_not_superusers_and_have_only_their_mapped_rights`) | Restricted role everywhere locally + audit append-only role (15.3.7) |
| (accepted) | Firewall allows any Azure tenant's traffic (DEBT-016) | TLS required, long random passwords, least privilege | Network hardening decision at 15.0 |

### TB4 — Backend ↔ Ollama

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Spoofing/Tampering | Another workload on the same environment reaching the model server | Internal ingress only (no public FQDN) | NetworkPolicies once on k8s (16.4) |
| Denial of service | Unbounded concurrent reranker/generation calls | App-level concurrency cap (2) — accepted gap, no autoscaling (DEBT-010, §5.4) | KEDA-based autoscaling (16.3) |

### TB5 — Backend ↔ Azure OpenAI

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Information disclosure | Prompts processed outside the EU (GlobalStandard, no DataZoneStandard quota) | Accepted risk, disclosed in README/PRD privacy notes (DEBT-020, §5.4) | Quota re-check at 14.0 and 15.4 |
| Denial of service | Unbounded token usage / cost | `max_tokens` on every call (`test_every_llm_call_in_the_code_passes_max_tokens`), global daily answer cap, per-user daily token budget on `/chat/stream` (15.4.6, `rag_app.token_budget`) | Shared with Phase 17 workers. **guardrail-fix-1 (T15.21.5, DEC-119):** the legacy, non-streaming `POST /chat` (which had no `Usage` accounting and no per-user budget at all) was removed entirely rather than given its own budget — `/chat/stream` is now the only chat entry point, so this gap no longer exists. |
| Tampering | Malformed/unexpected API response shape | Strict response parsing (`test_parse_azure_chat_response_rejects_missing_choices` et al.) | — |

### TB6 — Backend ↔ Azure Communication Services (12b)

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Information disclosure | Verification link returned in the API response or logged (F9) | Log line removed (11a, T11.2.15); link removed from the response entirely, Mailpit locally (12a, T12.1.11, `test_resend_never_returns_a_verification_link`) | Real SMTP send (ACS) in 12b |
| Denial of service | Email bombing via register/resend/forgot | — | Per-IP/recipient/global abuse limits (T12.4.8) |

### TB7 — CI/CD ↔ Azure

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Spoofing | Long-lived cloud credential leaking from CI | OIDC federated credential only, no stored secret | — |
| Tampering | Deploying an unsigned/unexpected image | Deploy by digest; `secrag/gate-full` status required | Keyless signing + digest verification (15.5.5) |
| Repudiation | No trace of which SHA is live | `secrag/gate-full` posted per SHA; CD records a GitHub deployment | — |

### TB8 — demo-guard ↔ Azure (accepted risk, §5.4)

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Denial of service (cost) | Demo window left on past its 3 h budget | Hourly `demo-guard` workflow, scale-down only (`test_the_script_can_never_scale_up`) | None — GitHub's `schedule` trigger can lag hours (DEBT-011/030); accepted, re-checked at each phase close |

### TB9 — Local dev stack

| STRIDE | Threat | Existing control | Planned control |
|---|---|---|---|
| Elevation of privilege | A dev-only flag (fake LLM provider, defence lab, …) reaching `ENV=prod` | Fail-closed env guard (`test_api_lifespan_refuses_to_start_with_a_dev_flag_in_prod`) | Same pattern applied to each new dev-only feature (16.3.3, 13.3.1, 19, 20) |

## 5. Vulnerability catalogue

Columns: **ID**, **Entry**, **Status** (`mitigated` / `planned` / `accepted`), **Defence
difficulty**, **Attack level**, **Phase**, **Test ID**, **Notes** (folds in F1–F11 and plain
tracking IDs like `DEBT-020`, never a private file name — `private-names`).

<!-- threat-catalogue:begin -->

### 5.1 OWASP Top 10:2025 (web application)

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| OWASP-A01 | Broken Access Control | mitigated | medium | low | 15.1 | backend/tests/security/test_ownership_suite.py::test_a_second_users_id_is_a_404_never_a_403_on_every_owned_route | Object-level ownership already enforced on conversations (`backend/tests/test_chat_stream.py::test_someone_elses_conversation_is_a_404_before_streaming`); T15.1.1 generalises that proof into a GENERATED suite over `rag_app.authz.OWNED_OBJECT_ROUTES` (a future route on an already-supported object kind is covered automatically; a genuinely new object kind needs one factory addition — documented boundary in the suite's own module docstring). T15.1.2 closes the function-level half for admin routes the T12.3.6 bare-probe matrix cannot reach (CSRF/path-parametrised, `matrix=False`): `backend/tests/security/test_ownership_function_level.py`. F6 (no roles) closes in 12a/12b (see API-5). |
| OWASP-A02 | Security Misconfiguration | mitigated | low | low | 12a | backend/tests/test_frontend_csp_mode.py::test_csp_mode_is_enforce_not_report_only | F2 (no security headers), F7 (`/docs` public), F8 (CORS `*` methods/headers) all closed. Backend half (F7/F8) proven by `pytest` — see API-8. Frontend half (headers + nonce CSP, F2) proven in a real browser by `frontend/e2e/security-headers.spec.ts` (`security-headers` gate step, 12a-E phase 2, 2026-10-17): every page served HSTS/nosniff/Referrer-Policy/Permissions-Policy and triggered zero violations with `CSP_MODE` (`frontend/lib/csp.ts`) `"enforce"` (T12.2.3's literal Done-when). The cited Test ID is a fast Python regression guard on `CSP_MODE` itself (`threat-catalogue` requires a `.py` test ID for a `mitigated` row) — the real browser proof is the Playwright spec, not Python-testable. |
| OWASP-A03 | Software Supply Chain Failures | mitigated | medium | medium | 11a | backend/tests/test_devtools.py::test_the_repository_exceptions_file_is_valid | `dependency-audit` gate step + gitleaks baseline; hardened further with SBOM/signing/Trivy/CodeQL in 15.5. |
| OWASP-A04 | Cryptographic Failures | mitigated | medium | high | 11a | backend/tests/test_crypto.py::test_wrong_key_cannot_decrypt | At-rest encryption + key wrap/unwrap; TLS required to Postgres (reachability is a separate accepted risk, DEBT-016). |
| OWASP-A05 | Injection | mitigated | low | high | 1 | backend/tests/test_chat_stream.py::test_a_hostile_title_round_trips_through_postgres_unexecuted | ORM/parameterised queries throughout; a `DROP TABLE`-shaped title is written via the real rename endpoint into the real Postgres database and read back unchanged, with the table and row still present. |
| OWASP-A06 | Insecure Design | planned | high | low | 12a | T12.0.5 | This document and its gate step are the control: every design decision (P12-D1…D4) is written down and checked against a catalogue entry before being considered done. |
| OWASP-A07 | Authentication Failures | mitigated | medium | medium | 12b | backend/tests/test_security.py::test_login_timing_does_not_distinguish_a_real_account_from_a_missing_one | **F1 closed in 12a** (JWT no longer in `localStorage` — grepped, zero hits; server-side logout: `backend/tests/security/test_auth_cookies.py::test_logout_makes_the_cookie_fail_server_side`). **F3 closed in 12b-B** (T12.4.1: a generic 202 on register whatever the outcome — `rag_app.api.auth.register`, never a 409 — AND the same cost paid either way: no upfront existence check, the argon2 hash and the same attempted DB writes run unconditionally, discarded by a rollback on the unique-index conflict rather than detected in advance by a cheaper read (DA-12bB-1 fix) — `backend/tests/security/test_register_timing.py::test_register_timing_does_not_distinguish_an_existing_account_from_a_new_one`; constant-time login — `rag_app.security.dummy_password_hash`, same test as the Test ID column). **F10 closed in 12b-B** (T12.4.3: `rag_app.password_policy` — length, email-local-part, NCSC/SecLists breach list — `backend/tests/test_password_policy.py`). **Forgot-password timing closed in 15-FP** (DA-15-C-fix7-1: `rag_app.api.auth.forgot_password` paid one extra `PasswordResetToken` INSERT+commit only on the known-account branch, a real, consistent ~1.3-1.46x asymmetry; both branches now pay one INSERT+commit — a real reset token, or an opaque `audit.EVENT_PASSWORD_RESET` row with no `user_id`/`target` — measured down to ~1.08-1.15x over 20 runs — `backend/tests/security/test_password_reset.py::test_forgot_password_timing_does_not_distinguish_an_existing_account_from_an_unknown_one`). |
| OWASP-A08 | Software or Data Integrity Failures | planned | high | low | 15.5 | T15.5.5 | Keyless signing + digest verification; corpus integrity hash manifest (15.4.5). |
| OWASP-A09 | Logging & Alerting Failures | mitigated | low | medium | 11a | backend/tests/test_log_hygiene.py::test_the_whole_auth_flow_logs_no_email_or_token | No PII/secrets in logs across the whole auth flow. F9 (verification link logged) already removed (11a). Dashboard banner alerts (the "alerting" half) planned 13.5.2. **guardrail-fix-2 (T15.21.6):** a canary leak or a blocked jailbreak used to be metric+log only, no alert/audit row — both now call `record_security_event_safe` (storm-wide dedup, same global daily cap as every other alert kind) and both have a dedicated admin banner entry (`canary_leak_detected` red threshold 1, `jailbreak_blocked_spike` amber threshold 5, `backend/tests/security/test_admin_api.py::test_banner_alerts_canary_leak_detected_threshold`). **Permanent audit trail for these three alert kinds:** the 30-day `security_alerts` e-mail row for a canary leak, a blocked jailbreak or an identity/capability override claim (`rag_app.assistant.output_guard.contains_identity_override_claim`) is no longer the only trace — the SAME call sites also write one permanent `audit_events` row (`canary_leak`/`jailbreak_blocked`/`identity_override`, 90-day `AUDIT_RETENTION_DAYS`, same as every other audit event type), so an attempt older than 30 days still shows up in the permanent log. No prompt/answer text or PII in the row — the event type is the whole payload, same as every other audit emitter. **Admin-action telemetry:** a burst of destructive admin actions (erase a user, block an IP, suspend a user, switch off a feature) from one admin account in a short window surfaces as a soft, clearly-labelled telemetry entry on the audit panel — never a hard alert mixed into the incidents banner, and never a throttle on the admin account itself (`backend/src/rag_app/api/admin.py::_admin_action_telemetry`). |
| OWASP-A10 | Mishandling of Exceptional Conditions | mitigated | medium | medium | 11a | backend/tests/test_daily_cap.py::test_stream_fails_closed_when_the_counter_cannot_be_written | Fail-closed on counter/storage failures rather than granting a free answer; the same pattern is reviewed for every new data store the project adds. |

### 5.2 OWASP API Security Top 10:2023

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| API-1 | Broken Object Level Authorization | mitigated | medium | medium | 11a | backend/tests/test_chat_stream.py::test_someone_elses_conversation_is_a_404_before_streaming | A second user's conversation ID is a 404, not a 403 (no existence leak). |
| API-2 | Broken Authentication | mitigated | medium | medium | 12b | backend/tests/test_security.py::test_login_timing_does_not_distinguish_a_real_account_from_a_missing_one | F1 closed in 12a, F3/F10 closed in 12b-B — see OWASP-A07. |
| API-3 | Broken Object Property Level Authorization | mitigated | low | low | 15.1 | backend/tests/security/test_ownership_mass_assignment.py::test_every_request_model_rejects_an_unexpected_field | T15.1.3: `extra="forbid"` (`rag_app.api.schemas.StrictModel`) on every request-body model, proven generically (generated from the schemas module, not a hand-maintained per-model list) for `role`/`is_admin`/`mfa_verified_at`/`user_id`/`admin`/`permissions`; a companion structural test closes the blind spot of a future model literally named `...Request` that forgets to inherit `StrictModel`. Individual spot-checks already existed (register, MFA confirm, password reset) — this generalises them. |
| API-4 | Unrestricted Resource Consumption | mitigated | medium | medium | 11a | backend/tests/test_daily_cap.py::test_a_new_chat_at_the_cap_stores_nothing | Global daily answer cap, no LLM call once reached. guardrail-fix-1 (T15.21.5, DEC-119): the test ID this row pointed at (`test_chat_at_the_cap_is_a_429_with_retry_after_and_no_llm_call`, the legacy, non-streaming `POST /chat`'s own 429/Retry-After shape) was removed along with the route; the property itself (no LLM call once the cap is reached) is proven on `/chat/stream`, the only remaining entry point, by the test ID above. Rerank concurrency cap without autoscaling is a documented accepted gap until 16.3 (DEBT-010, §5.4). |
| API-5 | Broken Function Level Authorization | mitigated | medium | low | 12b | backend/tests/security/test_client_tampering.py::test_the_permission_map_matrix_covers_every_protected_route | F6 closed: deny-by-default role -> permission map (`rag_app.authz.require_permission`, T12.3.2b) resolves every protected route (never a role-string comparison); fails closed on a permission unknown to the map; role never writable from any API route (admin bootstrap CLI only, T12.3.3); admin routes also require MFA to be set on the session and fresh (`MFA_STEP_UP_TTL_MINUTES` = 15, T15.2.7/DEBT-055b closes DA-13-C-5, T12.3.5). The matrix test is generated from the live route registry, not a hand-maintained list. **T15.1.2 (15-A):** the bare-probe matrix above only reaches `matrix=True` routes (no path parameter, no CSRF); every `matrix=False` admin route (erasure purge-now/retry, lab run-one) already had its own hand-written 403 test, now ALSO covered by a second generated suite (`backend/tests/security/test_ownership_function_level.py`) built from `rag_app.authz.DECLARED_PERMISSION_ROUTES`/`DECLARED_ROUTE_REQUIRES_MFA`, so a future `matrix=False` admin route is caught even if its author forgets a hand-written test. |
| API-6 | Unrestricted Access to Sensitive Business Flows | mitigated | medium | medium | 12b | backend/tests/security/test_lockout.py::test_the_next_failure_past_the_threshold_locks_and_back_off_grows | F5 closed (T12.4.2: exponential-back-off lockout, `rag_app.lockout`, REC-05). F11 closed (T12.4.4: `require_email_verification` defaults on with `ENV=prod`; login refuses an unverified account — `backend/tests/security/test_mfa.py` fixtures exercise the generic register/login contract this depends on). |
| API-7 | Server Side Request Forgery | planned | low | low | 13.1 | T13.1.1 | No endpoint fetches a user-supplied URL server-side today; the route walker (T12.5.2, `backend/tests/security/test_route_walker.py`, mitigated as API-5/REC-08) already proves every route's full dependency set, which would make a future URL-fetching endpoint without its own SSRF guard immediately visible in review, not just by this entry's own (still planned) test. |
| API-8 | Security Misconfiguration | mitigated | low | low | 12b | backend/tests/test_security_headers.py::test_docs_routes_are_404_with_env_prod | F7 (`/docs`/`/redoc`/`/openapi.json` gated to `ENV=dev`) and F8 (CORS narrowed to the old frontend's exact needs in 12a, **removed entirely** in 12b, T12.5.3 — `test_cors_is_removed_entirely_even_for_the_frontends_own_origin`/`test_cors_is_removed_entirely_for_a_foreign_origin_too`) both close here, provable without a browser (`pytest`, T12.2.4/T12.5.3's own gate). The frontend-header half of this entry's original scope is OWASP-A02 (now also mitigated, 12a-E phase 2 — real-browser Playwright proof). |
| API-9 | Improper Inventory Management | mitigated | low | low | 13.0 | backend/tests/test_features.py::test_a_new_router_with_an_unclaimed_tag_fails_the_check | `rag_app.features.REGISTRY` is the authoritative route/feature inventory; the `registry` gate step (`rag_app.devtools.registry_check`) fails a brand-new, unclaimed route tag — proven here with a throwaway router rather than depending on anyone actually forgetting to register something in the real app. |
| API-10 | Unsafe Consumption of APIs | mitigated | medium | low | 11a | backend/tests/test_llm_bounds.py::test_every_llm_call_in_the_code_passes_max_tokens | Only two pinned upstream APIs (Ollama, Azure OpenAI); responses schema-validated (`test_parse_azure_chat_response_rejects_missing_choices`), every call bounded. |

### 5.3 OWASP Top 10 for LLM Applications 2025

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| LLM-01 | Prompt Injection | mitigated | high | medium | 15.4 | backend/tests/test_guardrails.py::test_wrap_untrusted_escapes_a_literal_delimiter_marker_inside_the_text | Retrieved chunks were already wrapped as DATA, never instructions (`generation.py`'s system prompt). Block 14-B2 (T14.2.3) closes the router's own inputs the same way: the user's message is passed as DELIMITED (`<<<MESSAGE>>>...`) data in the user turn, never the system prompt, and a reply that echoes a delimiter/role-prefix (a sign of partial compliance with injected instructions) is screened out and degrades to the conservative security fallback. 14-B2-fix (DA-14-B2 finding 4) additionally neutralises a literal delimiter marker already present INSIDE the untrusted message/summary/last-turn before wrapping (`assistant.fast_path.escape_delimiter_markers`). **14-C1/14-D1:** the conversation summary and the two conversational LLM calls get the same treatment. **router-reliability (DEC-066):** 3 deterministic tie-breakers only ever resolve TOWARDS `security`/`followup`, never `chitchat`. **15-D (T15.4.1, DEC-023):** `rag_app.guardrails.wrap_untrusted` is now the canonical version of the pattern, applied to EVERY retrieved chunk in `generation.build_context` and to the user's own question in `build_messages` (`test_build_messages_wraps_the_context_and_question_as_untrusted_data`); a direct, imperative "ignore your/previous/all instructions" attempt never reaches the router/retrieval/an LLM call at all (`generation._jailbreak_guard`, `test_answer_question_refuses_a_jailbreak_attempt_without_calling_the_router`), while a genuine security question using the same vocabulary is still answered normally (false-positive avoidance, `test_answer_question_still_answers_a_genuine_question_mentioning_jailbreak_vocabulary`). Adversarial regression coverage: `rag_app.eval.adversarial` (`context_separation`/`jailbreak` categories), local only. **guardrail-fix-1 (T15.21.4, DEC-115/118):** separation of responsibilities — the groundedness judge receives only the final answer text + the cited sources (never the generator's own system prompt), and the output guard (`rag_app.assistant.output_guard`) is a module the generator calls but cannot configure or bypass. **Self-reported boundary (also in the ADR):** today the judge/validator is the SAME local model (qwen) as the generator, in a separate call — not an independent model; a different model becomes possible once 16b's model catalogue lands. **guardrail-fix-2 (T15.21.6/T15.21.7, guardrail-confirm items 5/7):** `_jailbreak_guard` now also records ONE `record_security_event_safe(kind="jailbreak_blocked", dedup_key="jailbreak_blocked")` occurrence per hit (storm-wide dedup, same discipline as `lockout.record_failed_login`'s own alert) and a new admin banner entry (`jailbreak_blocked_spike`, `api/admin.py`) fires past a threshold -- before this block a blocked jailbreak was metric+log only, with no alert/audit trail. A SEPARATE, new control runs `classify_jailbreak` over every CHUNK's text at index time (`indexing.scan_for_embedded_instructions`) -- closing the gap that nothing detected an instruction planted inside retrieved content itself (only the side effects -- canary leak, groundedness failure -- were ever caught). **Self-reported boundary:** this FLAGS, never REFUSES, a hit (metric + log only) -- a curated security corpus legitimately QUOTES attack text as an example, and refusing risks silently dropping exactly that legitimate content; see the ADR's own "index-time instruction scan" addendum for the full false-positive-risk rationale and the real-corpus measurement this block could not run (listed there as a heavy step). |
| LLM-02 | Sensitive Information Disclosure | mitigated | medium | medium | 15.4 | backend/tests/test_generation.py::test_stream_guard_never_emits_a_raw_email_fragment_past_the_lookbehind_window | **15-D (T15.4.2, DEC-023):** a per-process canary token (`Settings.canary_token`) in the system prompt is checked on every raw reply before it reaches the user (non-streaming: before any content returns; streaming: a bounded look-behind buffer PLUS the final result check, see below). A leak blocks the answer and is counted (`secrag_canary_leak_total`), never logged with the value. Output PII redaction (`rag_app.guardrails.redact_personal_data`: email/IBAN/card-or-id-number/phone) runs on every real, grounded answer. **15-stream-be (DA-15-D-1, 2026-12-04):** `generation._stream_answer_tokens` no longer emits a raw `StreamToken` delta straight to the wire — `_StreamGuard` holds back a bounded trailing window (`_LOOKBEHIND_CHARS`, covers the canary token and the longest bounded PII pattern) and runs `contains_canary`/`redact_personal_data` BEFORE releasing anything, so a canary token or a bounded PII fragment split across adjacent deltas is caught before any of its characters reach the browser (`/chat/stream`, the ONLY existing streaming entry point — this is a security control, applied unconditionally, not gated by any feature's dormant `stage`). **15-stream-be-fix (DA-15-stream-be-1, fixed 2026-12-04):** the first pass's `_StreamGuard.feed()` only ran `redact_personal_data` on the tiny, newly-released slice (as small as one delta once primed), never the FULL held buffer the canary check already used — so a realistic, properly-bounded PII pattern (well under the look-behind window) more than `_LOOKBEHIND_CHARS` characters from the stream's current end still leaked raw, piece by piece, confirmed by a live repro (a padded email fed in 1- and 3-char deltas). `feed()` now redacts the FULL held buffer before slicing and recomputes the safe length against the redacted string (markers change length) — the realistic/bounded case is genuinely closed now, not only in intent. Residual, documented limitation (unchanged by this fix): a PII-shaped run longer than the look-behind window (the phone pattern's `{7,}` has no hard upper bound) could still partially leak before being recognised; the final whole-answer check is the backstop either way. See `docs/adr/adr_phase15_security_advanced.md`'s "Known limitations" for the full account. Logging already keeps PII/secrets out (`test_log_hygiene.py`). **guardrail-fix-1 (T15.21.3/T15.21.4, DEC-118):** PII redaction/link stripping used to run only on the grounded path — a new, external exit filter (`rag_app.assistant.output_guard.guard_reply`, outside the generator, which cannot bypass or configure it) now applies to EVERY reply kind (grounded/abstention/chit-chat/off-topic/clarification, incl. the canned word-by-word stream) before it is returned, and re-checks the canary token independently of the generator's own check (separation of responsibilities: the validator never trusts the generator's own pass). **guardrail-fix-2 (T15.21.6, guardrail-confirm item 5):** a canary leak caught at ANY of the three canary branches (the plain raw-reply check, the stream's own whole-answer check, and `output_guard.guard_reply`'s independent re-check) now records ONE `record_security_event_safe(kind="canary_leak", dedup_key="canary_leak")` occurrence (storm-wide dedup + the alerts module's own existing global daily cap — no new cap logic) and a new admin banner entry (`canary_leak_detected`, severity red, threshold 1 — a single leak is already a real finding) — before this block a leak was metric+log only, with no alert/audit trail. `session=None` (every eval/CLI caller with no DB session) skips the alert silently, never the detection/redaction itself. **guardrail-fix-2 (T15.21.8, guardrail-confirm X3):** `_StreamGuard` now also strips links (`guardrails.strip_links`) on the SAME whole-held-buffer basis as the canary/PII checks above — before this block a bare URL survived in the streamed preview tokens (the final, persisted text was already link-stripped via `output_guard`, only the LIVE preview leaked it); a URL still "open" (no closing whitespace yet, possibly still growing) at the tail of the held buffer is kept raw and deferred to the next `feed()`/`flush()` call rather than stripped prematurely, which could otherwise strand a continuation with no `https?://` prefix left to re-match. |
| LLM-03 | Supply Chain | mitigated | medium | medium | 11a | backend/tests/test_devtools.py::test_the_repository_exceptions_file_is_valid | Same control as OWASP-A03 — model/dependency pinning + dependency audit. |
| LLM-04 | Data and Model Poisoning | mitigated | high | low | 15.4 | backend/tests/test_indexing.py::test_index_chunks_refuses_on_a_manifest_violation_before_touching_the_session | **15-D (T15.4.5):** `rag_app.ingestion.pipeline.run_ingestion` writes a hash manifest (chunk id -> sha256 of its text) next to `chunks.jsonl`; `rag_app.indexing.index_chunks` re-verifies every chunk against it before any database write and refuses to index on a mismatch (fails closed). A pre-existing corpus generated before this control shipped is accepted with a warning rather than refused — the check becomes real the next time ingestion regenerates both files together. |
| LLM-05 | Improper Output Handling | mitigated | low | low | 15.4 | backend/tests/test_guardrails.py::test_strip_links_neutralises_a_bare_url | **15-D (T15.4.3):** output is plain text with citation markers only — `rag_app.guardrails.strip_links` neutralises any markdown link/bare URL the model's own reply might otherwise contain (it has no source URL in its context to begin with; the real per-citation link is rendered client-side from `Answer.citations`, never from the model's text). |
| LLM-06 | Excessive Agency | planned | medium | low | 17 | T17.pre.1 | No agentic tool execution with side effects exists yet; revisited when MCP tools are added in Phase 17. |
| LLM-07 | System Prompt Leakage | mitigated | medium | medium | 14.4 | backend/tests/test_assistant_plan_events.py::test_canary_no_plan_step_detail_ever_contains_a_system_prompt_fragment | Block 14-D2: the chat UI's visible-plan `StreamStep` events (`understood`/`searching`/`found_sources`/`writing_answer`) carry a `detail` string built EXCLUSIVELY from already-classified/derived values (intent, language, standalone query, OWASP edition, chunk count) — never `_ROUTER_SYSTEM`/`_MEMORY_SYSTEM` or a raw/few-shot prompt. The canary test above asserts, across every branch (chitchat/ambiguous/off_topic/security), that no step's `detail` ever contains a fragment of either system prompt or a `<<<`/`>>>` delimiter marker; a companion test (`test_router_and_memory_system_prompts_actually_contain_the_forbidden_fragments`) proves the canary itself is not vacuous. |
| LLM-08 | Vector and Embedding Weaknesses | mitigated | medium | medium | 11a | backend/tests/test_db_roles.py::test_roles_are_not_superusers_and_have_only_their_mapped_rights | The pgvector store lives in Postgres behind the same least-privilege role grants; corpus poisoning detection is the hash manifest, see LLM-04. |
| LLM-09 | Misinformation | mitigated | high | low | 4 | backend/tests/test_eval.py::test_abstaining_on_answerable_counts_as_incorrect | Faithfulness/correctness/correct-abstention floors enforced by the `eval` gate step; an incorrect abstention counts against the metric. **guardrail-fix-1 (T15.21.1/T15.21.2, DEC-115/118):** a non-abstained answer with NO valid citation now abstains too, BEFORE the groundedness judge or the cache (sufficiency control, `generation.answer_from_chunks`/`.answer_question_stream`, `backend/tests/test_generation.py`), and the abstention/off-topic/clarification TEXT is a fixed, deterministic bilingual template (`rag_app.assistant.replies`), never LLM-phrased — important behaviour is code outside the generator, never prompt-only. **Self-reported boundary:** the groundedness judge and `output_guard`'s chit-chat safety check are both still local-model/heuristic-based, not a provably exhaustive detector of every false claim — see `adr_phase14_assistant.md`'s guardrail-fix-1 addendum. |
| LLM-10 | Unbounded Consumption | mitigated | medium | medium | 11a | backend/tests/test_llm_bounds.py::test_every_llm_call_in_the_code_passes_max_tokens | `max_tokens` bound on every call + global daily answer cap. **15-D (T15.4.6):** a PER-USER daily token budget (`rag_app.token_budget`, `daily_token_budget` table) on `/chat/stream`, a friendly message on refusal (`test_chat_stream_refuses_a_user_already_at_their_token_budget`) — **guardrail-fix-1 (T15.21.5, DEC-119):** the legacy `POST /chat` this used to be "out of scope" for is removed entirely; `/chat/stream` is the only chat entry point. **15-D (T15.4.9, DEBT-071):** `AzureOpenAIChat` now paces calls per deployment and bounded-retries a 429 (`backend/tests/test_llm_pacing.py`). Rerank concurrency cap without autoscaling is the same accepted gap as API-4 (DEBT-010, §5.4). |

### 5.4 Accepted risks

Decided by the user, re-checked at the stated phase; `DEBT-0xx` are plain tracking IDs, not a
file name.

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| RISK-01 | Azure OpenAI GlobalStandard data residency (prompts may be processed outside the EU; DataZoneStandard quota is 0 in every EU region) | accepted | n/a | n/a | accepted (re-check 14.0, 15.4) | DEBT-020 | Disclosed in the README/PRD privacy notes (added when those docs are touched, T12.2.7/T12.5.4). |
| RISK-02 | PostgreSQL firewall rule `AllowAllAzureServicesAndResourcesWithinAzureIps` (reachable from any Azure tenant; password + TLS are the only protection) | accepted | medium | low | decide at 15.0 | DEBT-016 | No VNet in the standard Container Apps environment; mitigated by long random passwords, least-privilege roles, required TLS. |
| RISK-03 | Rerank concurrency cap (2) without autoscaling — queueing under load | accepted | medium | low | 16.3 (KEDA) | DEBT-010 | Max 1 replica by budget; documented in ADR 11. |
| RISK-04 | Demo mode keeps apps at `min 1` while on; `demo-guard`'s hourly schedule can lag up to ~5 h (GitHub `schedule` trigger, not real-time) | accepted | n/a | n/a | accepted (reviewed every phase close) | DEBT-011, DEBT-030 | Cost-bounded; backstop only scales down, never up (`test_the_script_can_never_scale_up`). |
| RISK-05 | Azure OpenAI reasoning-model path (`Settings.azure_openai_reasoning_model` and its `AzureOpenAIChat` constructor kwarg) is implemented and tested but has **no live caller** in any deployed environment (defaults `False`, not deployed) — difficulty-based routing to it was evaluated and discarded | accepted | n/a | n/a | accepted (revisit only on a future model's measured gain) | DEC-068 | `backend/tests/test_llm.py` (reasoning-response parsing, gated behind the flag). The 2026-11-28 side-by-side (golden set v2, 30 dialogues, run 6) found a quality tie between `gpt-4.1-mini` and `gpt-5-mini` at ~3.2× the cost on this set; same delimited/escaped untrusted-input handling as the non-reasoning path (LLM-01 above) applies unchanged if a future caller ever sets the flag. |

### 5.5 Recorded design/control items

Not deferred risks — controls already in place, recorded here because they were explicitly
named for this catalogue (Phase 12 re-check, W3).

**X10 — No TOCTOU (cross-cutting project rule X10, 2026-11-09).** A
state-dependent decision backed by the database is never a SELECT to check the state
followed by a separate UPDATE (a classic check-then-use race: two concurrent callers can
both read the "not yet used/not yet locked out/still valid" state before either writes,
and both then act on it). Instead it is ONE atomic statement whose `WHERE` clause encodes
the check — `UPDATE … WHERE <condition> RETURNING`, or an equivalent single-statement
claim — so that under Postgres' normal (READ COMMITTED) concurrency, a second caller's
statement either finds nothing left to match (the first already committed the state
change) or blocks briefly on the row lock and then finds nothing to match once it runs.
**Template, written first here (T12.3.5):** `rag_app.api.admin.claim_recovery_code` —
`UPDATE mfa_recovery_codes SET used_at = now() WHERE user_id = :uid AND code_hash = :hash
AND used_at IS NULL`, proved single-use under genuine thread concurrency (not just two
sequential HTTP calls) by
`backend/tests/security/test_mfa.py::test_concurrent_claims_of_the_same_recovery_code_let_exactly_one_through`.
12b-B's lockout counters (T12.4.2, below, REC-05) and 12b-C's reset/verify token consume
(T12.4.6, below, REC-06) follow the exact same shape: the counter/consume update's
`WHERE`/`ON CONFLICT` clause IS the check, never a prior SELECT.

**DEBT-034 design note (12b-B, does not close DEBT-034 — it closes at T12.6b.5).**
`rag_app.lockout` keys the counter by `HMAC(LOCKOUT_HMAC_SECRET, email)`, not by `user_id`
(F5/API-6: an attempt against an email that is not even registered is throttled exactly
like a real account, so the lockout mechanism itself cannot be used as an existence
oracle). Exponential back-off (free attempts up to `LOCKOUT_THRESHOLD`, then growing,
capped at `LOCKOUT_MAX_SECONDS`) plus a reset after `LOCKOUT_RESET_AFTER_SECONDS` of
silence bounds how long a THIRD PARTY can keep ONE victim account locked out — it does
**not**, by itself, stop a third party flooding MANY different accounts' counters from the
SAME shared Azure address, because the public backend URL has no signed real IP yet
(DA-12aC-2, accepted until 12b). `rag_app.api.deps.rate_limit_login` already adds the
real-IP axis (keyed by email + IP) as a second, independent defence today. DEBT-034 itself
is accepted until the backend ingress goes internal (T12.6b.5), which removes the
shared-address problem — not ticked here.

**Email abuse recipient backstop design note (12b-C fix block, DA-12bC-1/DEC-026 = A,
2026-11-12).** `rag_app.email_abuse.EmailAbuseLimiter` (T12.4.8) originally had one
recipient-wide bucket shared across every source IP: a single attacker IP trickling
requests at just under its refill rate could keep a victim's address permanently drained
(well under the per-IP/global caps, so neither ever engaged), silently suppressing the
victim's own forgot-password/resend-verification emails indefinitely — the same class of
gap as the DEBT-034 note above, just never written down for this feature. The fix adds a
fourth bucket keyed on `(recipient, requester IP)` (`_RECIPIENT_IP_CAPACITY` = 3/hour); the
pure-recipient bucket is kept as the backstop against a MANY-IP flood (defence in depth from
the original design) and is raised to `_RECIPIENT_CAPACITY` = 20/hour — deliberately
**larger** than what any single IP can ever draw through its own `(recipient, IP)` bucket
(20 > 3), and with a refill rate (20/hour) well above the 3/hour ceiling one attacker IP is
held to, so the backstop never runs dry from one source alone: the victim's own request from
a DIFFERENT IP is never blocked by that attacker (`backend/tests/test_email_abuse.py::
test_single_attacker_ip_trickling_never_starves_the_victim_from_another_ip`). A coordinated
**many-IP** flood (enough distinct attacker IPs, each staying under its own 3/hour
`(recipient, IP)` cap) can still exhaust the 20/hour backstop — this residual risk is
**accepted**, the same mitigation layering DEBT-034 already accepts for login lockout (a
second, independent real-IP axis closes the single-actor case; only a shared store across
every source address would close the many-IP case, out of scope for a single backend
replica — see the single-replica note right below). Proved still working as a defence by
`backend/tests/test_email_abuse.py::test_many_ip_flood_still_hits_the_recipient_backstop`.
The recipient identity itself is HMACed with a random per-process salt before it is ever used
as a bucket key (`backend/tests/test_email_abuse.py::
test_recipient_bucket_keys_never_contain_the_raw_email`) — never the raw email in memory or
in any log line built from one.

**Single-replica limitation (DA-12bC-3).** `EmailAbuseLimiter`'s buckets, like every other
in-memory limiter in this family (`rag_app.ratelimit.RateLimiter`, the chat rate limiter;
`rag_app.risk.SignupTracker`; `rag_app.spray_guard`; `rag_app.api.deps._block_ip_cache`,
DA-block-ip-enforce-1, DEBT-104), live in ONE process's memory — correct only while the
backend runs a single replica, exactly the constraint RISK-03/DEBT-010 (§5.4 below) already
documents for the reranker concurrency cap. Multi-replica support (16.3, KEDA autoscaling)
must back this whole family with a shared store (e.g. Redis) before the backend can run more
than one replica; this is not a new gap, just the same one restated for a second subsystem.
Unlike the others in this family (defense-in-depth signals that merely degrade on a reset),
`_block_ip_cache` backs an explicit admin directive ("block this IP"), so on a future
multi-replica bump the block would silently enforce on only 1-of-N replicas — the existing
`gate_check_replicas_preflight` step (fails `step_manifests` loudly if either k8s overlay is
rendered above `replicas: 1`/`maxReplicaCount: 1`) is the structural backstop until 16-D
lands a shared store.

**Unbounded growth (T15.21.8, block guardrail-fix-2, guardrail-confirm X2, fixed).**
Before this block, `RateLimiter._buckets` grew one entry per distinct key FOREVER — an
attacker rotating identities (IP/email) could grow a single replica's memory without bound,
regardless of the single-replica limitation above (a SEPARATE failure mode: memory
exhaustion, not just a reset-on-restart bypass). `_buckets` is now an `OrderedDict` kept in
least-recently-used order: idle buckets (untouched for `idle_ttl_seconds`, default 1h, using
the SAME deterministic `now` every caller already supplies) are dropped on every call, and a
hard `max_buckets` cap (default 50,000) evicts the least-recently-used entries if idle
eviction alone was not enough — `backend/tests/test_ratelimit.py::
test_rate_limiter_bounds_memory_under_unbounded_key_rotation`. Neither default changes the
allow/deny OUTCOME of any existing limiter under normal load (DEBT-097, cross-referenced
here: this fixes the MEMORY-bound half of the in-memory-limiter family, not the
single-replica/multi-instance half DEBT-097 tracks for 16-D).

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| REC-01 | Internal metrics port (9100) never served on the API port or exposed by any Container Apps ingress | mitigated | low | low | 11a | backend/tests/test_metrics.py::test_api_port_never_serves_metrics | Separate port, scraped only by the local Prometheus; no Azure ingress rule maps to it. |
| REC-02 | Daily answer cap / per-request rate limits (R6-1) | mitigated | low | medium | 11a | backend/tests/test_daily_cap.py::test_the_default_cap_is_on_and_valid_in_prod | On by default and required positive in `ENV=prod`. |
| REC-03 | Crypto-shred erasure (per-user data key destroyed on account deletion) | mitigated | high | low | 6/11a | backend/tests/test_key_recovery.py::test_erase_end_to_end_through_the_app_erasure_path | Makes the user's encrypted rows permanently unreadable even where a backup copy still exists; restores replay tombstones (`replay_deletions`). |
| REC-04 | X10 no-TOCTOU: recovery-code single-use is one atomic `UPDATE … WHERE used_at IS NULL`, never SELECT-then-UPDATE | mitigated | medium | low | 12b | backend/tests/security/test_mfa.py::test_concurrent_claims_of_the_same_recovery_code_let_exactly_one_through | `rag_app.api.admin.claim_recovery_code`, proved single-use under 8-thread `threading.Barrier` concurrency at the DB level. Verified to fail/flake against a temporarily-reverted naive SELECT-then-UPDATE (1 failure / 30 runs, about 3.3%) vs. 0 failures / 10 runs on the atomic version — never committed, DA-12bA-3 fix block. **Companion test (DA-12bA2-1):** `backend/tests/security/test_mfa.py::test_claim_recovery_code_is_a_single_atomic_statement` is a deterministic structural check (inspects the function's own source for one `session.execute(update(...))` call, no `select`/`session.query`/`session.get`), added because the concurrency test alone is only ~3.3% likely to catch a regression to SELECT-then-UPDATE — listed here (not in the Test ID cell, which the `threat-catalogue` gate step resolves as exactly one `path::test_function`) so a future reader (12b-B/C) knows it exists and why. Template for 12b-B's lockout counters (T12.4.2) and 12b-C's reset/verify token consume (T12.4.6). |
| REC-05 | X10 no-TOCTOU: login lockout counter is one atomic `INSERT … ON CONFLICT … DO UPDATE`, never SELECT-then-UPDATE | mitigated | medium | medium | 12b | backend/tests/security/test_lockout.py::test_concurrent_failed_logins_against_the_same_key_lose_no_updates | `rag_app.lockout.record_failed_login`, proved lossless under 8-thread `threading.Barrier` concurrency (the final counter equals the thread count — a lost update would make it lower). **Companion test:** `backend/tests/security/test_lockout.py::test_record_failed_login_is_a_single_atomic_statement` is the same deterministic structural check as REC-04's (exactly one `session.execute`, the SQL is an `INSERT … ON CONFLICT … DO UPDATE SET`, no `select`/`session.query`). See the DEBT-034 design note above (X10 prose) for what this does and does not defend against. |
| REC-06 | X10 no-TOCTOU: email-verification and password-reset token consume are each one atomic `UPDATE … WHERE used_at IS NULL AND expires_at > now()`, never SELECT-then-UPDATE | mitigated | medium | low | 12b | backend/tests/security/test_password_reset.py::test_concurrent_resets_with_the_same_token_let_exactly_one_through | `rag_app.api.auth._consume_password_reset_token`/`_consume_email_verification_token` (T12.4.6 DA re-check), proved single-use under 8-thread `threading.Barrier` concurrency at the DB level, same REC-04 template. **Companion tests (deterministic structural checks):** `backend/tests/security/test_password_reset.py::test_consume_password_reset_token_is_a_single_atomic_statement` and `::test_consume_email_verification_token_is_a_single_atomic_statement` (exactly one `session.execute`, the SQL is the atomic conditional `UPDATE`, no `select`/`session.query` inside the function). Success (`/auth/reset`) also revokes every session of the account and clears any login lockout — proved by `test_reset_password_success_revokes_sessions_and_clears_the_lockout`. |
| REC-07 | Email abuse recipient backstop cannot be starved by a single trickling attacker IP (DA-12bC-1/DEC-026 = A) | mitigated | medium | low | 12b | backend/tests/test_email_abuse.py::test_single_attacker_ip_trickling_never_starves_the_victim_from_another_ip | `rag_app.email_abuse.EmailAbuseLimiter`'s new `(recipient, IP)` bucket caps one source IP's share of a recipient's traffic well below the pure-recipient backstop's capacity/refill rate (see the design note above for the exact numbers/arithmetic). **Companion tests:** `backend/tests/test_email_abuse.py::test_many_ip_flood_still_hits_the_recipient_backstop` (the accepted many-IP residual still works as a defence) and `::test_recipient_bucket_keys_never_contain_the_raw_email` (HMAC, no raw email in the in-memory key). |
| REC-08 | Route walker: every route declares auth + a permission (T12.3.2b, never a role string) + a rate limit, or is on a closed public allow-list (T12.5.2, user idea 2026-11-09, DEC-023) | mitigated | medium | low | 12b | backend/tests/security/test_route_walker.py::test_every_route_declares_auth_and_permission_and_a_rate_limit_or_is_public | Walks the real app's full recursive dependency tree (`rag_app.authz.DECLARED_PERMISSION_ROUTES`, `rag_app.api.deps.RATE_LIMIT_DEPENDENCIES`). **Companion tests** prove the rule itself has teeth, not just passes trivially: `::test_an_undeclared_route_fails_the_walker` (a toy route with none of the three) and `::test_a_route_with_only_auth_still_fails_for_the_missing_permission_and_rate_limit` (a partial fix still fails). Closed the existing gap where `/chat`, `/chat/stream`, `/conversations*`, `/auth/me`, `DELETE /account` and the MFA enrol/confirm/step-up routes had auth but no declared permission and, for most of them, no rate limit at all — new `rag_app.api.deps.rate_limit_account` factory. |
| REC-09 | The frontend's public URL never serves a repo/config file with real content: `/.git/HEAD`, `/.git/config`, `/.env`, `/.env.local`, a `.next/` server file, a `*.map` source map, `/backend/`, `/docker-compose.yml` (T12.5.7, user idea 2026-11-09, DEC-023) | mitigated | low | low | 12b | backend/tests/security/test_exposed_files.py::test_the_backend_never_serves_any_of_these_paths | The backend has no static file serving at all — checked unconditionally, no DB needed. The reusable smoke helper (`scripts/azure/exposed_files_check.sh`, for the Azure smoke T12.6b.6 and local use) has its own pass/fail logic proven against a throwaway HTTP server: `::test_the_helper_passes_when_nothing_is_exposed`, `::test_the_helper_fails_closed_when_one_path_is_exposed`, `::test_the_helper_fails_closed_when_every_path_is_exposed`, `::test_the_helper_never_prints_a_response_body`. |
| REC-13 | A stolen session cookie could replace an admin's MFA secret: `/account/mfa/enroll` on an ENABLED record used to need only a session cookie + CSRF token (no proof of the current factor) — found in the 13-P smoke, DEC-041, DEBT-051 | mitigated | medium | medium | 13.7 | backend/tests/security/test_mfa.py::test_reenrolling_an_enabled_account_without_proof_is_rejected_and_nothing_changes | `rag_app.api.admin.mfa_enroll` now requires a valid CURRENT TOTP code or an unused recovery code before replacing an already-enabled record's secret/recovery codes (403 otherwise, generic message, `secrag_mfa_reenroll_total` by result) — first-time enrolment (no enabled record yet) is unchanged. Recovery-code proof reuses `claim_recovery_code`'s atomic `UPDATE … WHERE used_at IS NULL` (X10/REC-04) so an already-used code can never succeed here either (`::test_reenrolling_with_an_already_used_recovery_code_is_rejected`). **Companion tests:** `::test_reenrolling_an_enabled_account_with_a_wrong_totp_code_is_rejected`, `::test_reenrolling_an_enabled_account_with_a_valid_totp_code_succeeds`, `::test_reenrolling_an_enabled_account_with_a_valid_recovery_code_succeeds`, `::test_first_time_enrolment_still_works_without_any_code`. The frontend half (the account-security page forces re-enrolment on every new session instead of offering step-up-only; e2e step-up-without-re-enrol) was the follow-up block 13-F2 (DEBT-051 stays open until the DA re-check). Renumbered from a duplicate `REC-10` (DA-13-F1-1): `rag_app.devtools.threat_catalogue` now rejects duplicate entry ids (see its own test). **T15.2.3 (DEBT-055 bundle, 15-B):** a PROVEN re-enrolment now also revokes every OTHER live session of the account (`rag_app.sessions.revoke_all_except`, keeping only the current, mid-flow session alive) — a stolen session elsewhere cannot keep riding along once the real owner re-enrols, even if that stolen session itself never gets a step-up challenge. `backend/tests/security/test_mfa.py::test_reenrolling_mfa_revokes_every_other_session_but_keeps_this_one`, negative control `::test_reenrolling_mfa_with_a_wrong_code_revokes_no_session`. |
| REC-10 | Post-deploy and demo-mode health checks go through the frontend's own `/api/health` BFF route, never a backend-specific FQDN (DEC-005/T12.5.6, 2026-11-12) | accepted | low | low | 12b | AZ-freeze-fix | **Downgraded from `mitigated` (DEC-098, 2026-12-10, `docs/adr/adr_azure_freeze.md`):** both tests that proved this, `backend/tests/test_cd_pipeline.py::test_backend_health_check_goes_through_the_frontends_bff_not_its_own_fqdn` and `backend/tests/test_demo_mode.py::test_on_health_checks_through_the_frontends_bff_not_a_backend_fqdn`, were removed with `cd.yml`/`demo-mode.sh` themselves — there is no automated health check left on `next`/`main` to exercise this property at all. The underlying architectural fact (the backend has no public URL once ingress goes internal, T12.6b.5) is unchanged and still enforced on the `azure` branch, where the original code + tests are preserved verbatim. Accepted as a residual risk until `AZ-cycle` restores an equivalent check (or this row is retired if Azure never comes back). The private smoke tools (`rag_ia/tools/smoke.py`) still hardcode the backend's FQDN — orchestrator item, unchanged by this block. |
| REC-11 | CSRF double-submit token + `Origin` check on every state-changing route (F1, TB1 Tampering) — added to this catalogue in 13-D so the defence lab can probe it by id; the control itself has existed since 12a | mitigated | medium | medium | 12a | backend/tests/security/test_csrf.py::test_logout_without_any_csrf_header_is_rejected | `rag_app.csrf.require_csrf`; a missing/wrong token, or the right token with the wrong `Origin`, is rejected (`test_logout_with_the_wrong_csrf_token_is_rejected`, `test_logout_with_a_bad_origin_is_rejected_even_with_a_valid_csrf_token`); the correct token + origin succeeds (`test_logout_with_a_valid_csrf_token_and_correct_origin_succeeds`). |
| REC-12 | Server-side session table: a revoked session is rejected immediately, never merely a stateless token expiring on its own schedule (TB1 Repudiation) — same reason as REC-11 (13-D catalogue addition for the lab, control itself since 12a) | mitigated | low | low | 12a | backend/tests/security/test_sessions.py::test_revoked_session_is_rejected | `rag_app.sessions`; migration 0006. **Companion tests:** `test_idle_expired_session_is_rejected`/`test_absolute_expired_session_is_rejected` (both timeout axes), `backend/tests/security/test_auth_cookies.py::test_logout_makes_the_cookie_fail_server_side` (the same guarantee through the real `/auth/logout` route). |
| REC-14 | Mandatory admin MFA (DEBT-055a): an admin account with no CONFIRMED MFA (never enrolled, or enrolled but never confirmed) can reach no `admin:read`-gated route at all, not merely "not yet stepped up this session" | mitigated | medium | low | 15.2 | backend/tests/security/test_mfa.py::test_an_admin_without_mfa_stepup_gets_403_on_admin_ping | Already a structural guarantee since 12b, now explicitly catalogued for DEBT-055a/T15.2.6: `require_permission_and_mfa` denies without `sessions.mfa_verified_at` set, and that column can only ever be set by `/account/mfa/step-up`, which itself refuses (400) unless `UserMfa.enabled` is `True` — so there is no path from "admin role, no confirmed MFA" to "admin:read granted" to find a gap in. `/admin` (frontend, T13.2.1) points a denied visitor at `/account/security` to enrol, never silently stuck. |
| REC-15 | Idle timeout unified to 15 minutes for EVERY role (DEBT-055d, T15.2.9 — was 30 for ordinary users, 15 for admins); `/account/sessions` lists an account's own live sessions (device hint, created/last-seen, no raw IP) with a "log out everywhere" action that also ends the CALLING session | mitigated | low | low | 15.2 | backend/tests/security/test_auth_cookies.py::test_logout_everywhere_revokes_every_session_including_the_current_one | `rag_app.sessions.IDLE_TIMEOUT_MINUTES`/`list_sessions`; `GET/POST /account/sessions*` (`rag_app.api.auth`). **Companion tests:** `test_account_sessions_marks_the_current_one_and_lists_every_device_no_raw_ip`, `test_account_sessions_only_lists_this_users_own_rows`, `test_login_stores_a_coarse_device_hint_from_the_user_agent`. Frontend: the current page stays visible under a modal on client-side expiry (text + one button, no silent redirect) — `frontend/lib/idleTimer.test.ts`, e2e `frontend/e2e/sessions.spec.ts` (not run this block, PC-busy — see the block report). |
| REC-16 | `GET /account/is-admin` (DEBT-055e, T15.2.10): a role-only probe (deliberately no MFA requirement, unlike `/admin/ping`) the `/chat` page uses to decide whether to render the "Admin" button at all, BEFORE any step-up — never exposes the role string itself in any response body, only the route's own pass (200, admin)/fail (403 non-admin, 401 no session) | mitigated | low | low | 15.2 | backend/tests/security/test_mfa.py::test_account_is_admin_is_200_for_an_admin_with_no_step_up_at_all | Same "reuse an admin-permissioned route's pass/fail" discipline `/account/security`'s `adminPing`-driven link already established (T13.7.4) — this is the role-only half of it, used specifically so the button that LEADS to step-up does not itself require one. **Companion tests:** `test_account_is_admin_is_403_for_an_ordinary_user`, `test_account_is_admin_is_401_with_no_session`. Frontend non-admin negative control: `frontend/e2e/sessions.spec.ts` (not run this block, PC-busy). |
| REC-17 | X10 no-TOCTOU: TOTP anti-replay — the same 6-digit code could be accepted more than once inside pyotp's own `valid_window=1` tolerance, e.g. for step-up and then re-enrolment (DEBT-052, found DA review 13-F1) | mitigated | medium | low | 15.2 | backend/tests/security/test_mfa.py::test_the_same_totp_code_cannot_step_up_twice | `rag_app.api.admin.claim_totp_step` is one atomic `UPDATE user_mfa SET last_totp_step = :step WHERE user_id = :uid AND (last_totp_step IS NULL OR last_totp_step < :step)` (migration 0011), fed by `rag_app.mfa.verify_totp_code_with_step`'s matched time-step — wired into `/account/mfa/confirm`, `/account/mfa/step-up` and `/account/mfa/enroll`'s re-enrolment proof alike, same no-TOCTOU shape as REC-04. **Companion tests:** `test_confirming_enrolment_claims_the_totp_step_so_the_same_code_cannot_also_step_up`, `test_a_fresh_code_at_the_next_time_step_after_a_claim_still_works` (positive control), `test_claim_totp_step_lets_exactly_one_concurrent_attempt_through` (8-thread `threading.Barrier`), `test_claim_totp_step_is_a_single_atomic_statement` (deterministic structural check, same template as REC-04's), `test_a_recovery_code_is_still_single_use_unaffected_by_totp_anti_replay`. **UX follow-up (15-B2-fix, DA-15-B2-2):** `/account/mfa/confirm`/`/account/mfa/step-up` return a distinct `"code already used"` detail (safe — only an authenticated session with an already-correct code reaches it) so `/account/security` can hint "wait for the next code" instead of a bare "invalid code", proved by `test_confirm_with_an_already_claimed_step_says_so_distinctly_from_a_wrong_code`/`test_step_up_with_an_already_claimed_step_says_so_distinctly_from_a_wrong_code` and e2e `frontend/e2e/mfa.spec.ts`. |
| REC-18 | Closed public signup (DEC-072 = E1 + D1, T15.9.1/T15.9.2): `POST /auth/register` always refuses (same generic 403, no enumeration between modes/addresses); accounts are admin-created only (`POST /admin/users`, step-up + CSRF), with no usable password and a forced change via the password-reset token machinery before login succeeds | mitigated | medium | low | 15.9 | backend/tests/security/test_auth_modes.py::test_register_is_refused_in_every_mode | `rag_app.config.Settings.auth_mode` (no production default, fail-fast on an unknown value); `rag_app.api.admin.admin_create_user` never accepts a client-supplied `role` (`test_admin_cli.py::test_no_api_route_ever_sets_role` already forbids any request schema from having one — admin accounts stay CLI-only, T12.3.3); the daily new-account cap (`rag_app.signup_cap`, same reserve/release shape as REC-02) counts only successful creations, with a metric + audit row (`new_account_cap_hit`) when it refuses. **Companion tests:** `test_admin_creates_an_account_with_no_usable_password`, `test_admin_create_user_requires_step_up`, `test_admin_create_user_rejects_a_non_admin`, `test_admin_create_user_duplicate_email_is_a_generic_400_no_oracle`, `test_account_created_by_admin_audit_row_has_no_plaintext_email`, `test_new_account_daily_cap_hit_refuses_blocks_metric_and_audit`, `test_set_password_link_is_single_use_and_logs_in_after`, `test_set_password_link_expires`. **Self-reported boundary:** `users.must_change_password` plus the route-walker gate (`get_current_user`, `FORCED_CHANGE_ALLOWED_ROUTES`) is implemented and proven generically (`test_forced_password_change_blocks_every_route_except_the_allowlist`, a direct DB fixture), but is NOT actually reachable through today's admin-create flow alone: the account's `password_hash` stays `NULL` until the set-password link is consumed, and that same consume (`POST /auth/reset`) clears the flag in the same step — so a real admin-created account is never simultaneously "logged in" and "still forced to change its password" in practice yet. The gate exists for defence in depth and for reuse by a future feature that sets the flag on an account that already has a usable password (e.g. an admin-forced rotation); see the 15-G1 ADR section for the full reasoning. 15-G2 adds the invite-link path for invite mode (D1, T15.10.3/DEC-078: renamed from `demo`). **15-G3 (frontend, T15.9.5/T15.9.6):** admin "Accounts" dashboard section (create user, create/copy/revoke invite, invite list — `frontend/components/admin/AccountsPanel.tsx`), the `/register?invite=…` page (no form at all without a valid-looking invite token in the URL — `frontend/app/register/RegisterPanel.tsx`), and the `/change-password` forced-change page + its SSR (`app/admin/page.tsx`) and CSR (account/chat pages) redirect guard, reusing the same `"password change required"` 403 detail `get_current_user` already raises. The one-time invite/set-password link is shown exactly once with a copy button and a "you will not be able to see this link again" note, held in React state only — never written to `localStorage`/`sessionStorage`, never passed to `console.*` (proved by `frontend/e2e/access-modes.spec.ts`'s storage snapshot check). **Self-reported e2e scope boundary:** `access-modes.spec.ts` runs against the gate's one shared e2e native backend, which sets `AUTH_ALLOW_OPEN_SIGNUP=true` for every other spec sharing it — this makes `register()` skip its entire `AUTH_MODE`/invite-validity branch, so "enterprise mode refuses signup" and "a reused/expired invite is refused" are proven only at the backend level above (`test_auth_modes.py`/`test_invites.py`, already in `security-suite`), not through this e2e browser run; the invite→register→login UI path IS proven end to end there, just without the backend actually validating the token in that specific run. |
| REC-19 | Per-account MFA failure lockout (T15.11.1, 12-attack review req C1): an attacker with a stolen session cookie could guess a victim's TOTP code / recovery code indefinitely at `/account/mfa/step-up`, bounded only by a time-windowed token bucket that eventually refills | mitigated | medium | medium | 15.11 | backend/tests/security/test_mfa_lockout.py::test_step_up_locks_after_the_threshold_and_a_correct_code_is_still_refused | `rag_app.mfa.record_mfa_failure` — one atomic `INSERT ... ON CONFLICT DO UPDATE` keyed DIRECTLY by `user_id` (X10, same template as `rag_app.lockout.record_failed_login`, migration 0016), exponential back-off after `MFA_LOCKOUT_THRESHOLD` free failures (the "finite MFA request budget" wording in T15.11.1 is this SAME mechanism, not a second budget). Wired into `rag_app.api.admin.mfa_step_up` only: the lock is checked BEFORE any code is verified (fail-fast), so a locked account's attempt — even with a GENUINELY correct code — is refused with 429 and `Retry-After` without reaching `claim_totp_step`/`claim_recovery_code` at all. **Companion tests:** `test_concurrent_mfa_failures_against_the_same_account_lose_no_updates` (8-thread race proof), `test_record_mfa_failure_is_a_single_atomic_statement` (deterministic structural check, REC-04/REC-17 template), `test_the_first_free_attempts_never_lock`/`test_the_next_failure_past_the_threshold_locks_and_back_off_grows`/`test_back_off_is_capped`/`test_a_reset_gap_starts_the_counter_fresh` (the back-off shape), `test_step_up_success_clears_the_lockout_counter`, `test_a_different_accounts_mfa_failures_never_lock_this_one` (keyed correctly, no cross-account bleed). The lockout fires its own deduped `security_alerts` occurrence (`dedup_key="mfa_lockout"`) only on the attempt that SETS the lock, replacing the 15-H-alerts block's temporary `dedup_key="mfa_failure"` placeholder (T15.11.2-fix/DA-15-H-alerts-3). **Self-reported boundary:** `/account/mfa/confirm` and `/account/mfa/enroll`'s re-enrolment proof check stay on the existing time-windowed `_rate_limit_mfa` token bucket only — not yet wired into this same per-account lockout counter (unchanged from before this block, not a new gap). |
| REC-20 | Per-IP login/MFA spraying (T15.11.1, 12-attack review req C1): every existing login/MFA guessing limit in this codebase is keyed by the TARGET ACCOUNT (email or user id) — an attacker who spreads guesses across many DIFFERENT accounts from the SAME address never exhausts any single one of those buckets | mitigated | medium | medium | 15.11 | backend/tests/security/test_mfa_lockout.py::test_login_spraying_across_many_accounts_from_one_ip_is_limited | `rag_app.spray_guard.record_spray_failure` — an in-memory token bucket (`rag_app.ratelimit.RateLimiter`, same primitive as `rate_limit_login`/`rate_limit_chat`) keyed by the real client IP ALONE, counting only FAILED attempts (never successful ones, so a legitimate shared-IP office/NAT is never penalised by its own ordinary traffic); wired into both `rag_app.api.auth.login`'s and `rag_app.api.admin.mfa_step_up`'s failure branches, sharing ONE budget across both action kinds from the same address. **Companion test:** `test_mfa_spraying_across_many_accounts_from_one_ip_is_limited` (same guard, driven through MFA instead of login). **Self-reported boundary:** in-memory only (same precedent as `rag_app.risk.SignupTracker`) — a security SIGNAL layered on top of the per-account controls, not itself the primary one; it resets on a process restart, and does not yet share state across multiple backend replicas (same single-replica constraint `rag_app.risk.SignupTracker`/the reranker concurrency cap already document — see RISK-03/DEBT-010, §5.4). |
| REC-21 | Chat emergency pause (T15.14.1, block `15-switches-wire`): `chat:pause_all`/`chat:pause_user:<id>` were stored and read-helper-tested (`15-switches-be`) but nothing on a real request path ever called `is_chat_paused_for` — an admin flipping the switch during a live incident had no actual effect | mitigated | low | low | 15.14 | backend/tests/test_switches_enforcement.py::test_chat_pause_all_blocks_chat_stream_then_clearing_restores_it | `rag_app.api.deps.require_chat_not_paused`, added to every real chat entry point (`POST /chat/stream`; the dormant `POST /stream/v2/chat`, X13 — a dormant route's own security enforcement is never itself dormant). FAILS CLOSED on a store read error (503 "chat is paused" when engaged; an exception propagates as a plain 500, never silently lets a paused turn through — unlike the non-security `email:pause_sends` check, which fails open). **Companion tests:** `test_chat_pause_one_user_blocks_only_that_user` (the "one user" half, a different user's chat keeps working), `test_chat_pause_all_also_blocks_the_dormant_stream_v2_start_route_in_preview_all` (both dormant-code shapes), `test_chat_pause_check_fails_closed_on_a_store_read_error`. **Self-reported boundary:** the check runs once at request dispatch; a chat answer already streaming when an admin engages the pause keeps running to completion (seconds, local model); only new requests are refused; interrupting in-flight generators is out of scope (future work if ever needed). |
| REC-22 | General lockdown, admins only (T15.14.1, block `15-switches-wire`): `general:lockdown` had the same gap as REC-21 — stored, read-helper-tested, never called from a real request path | mitigated | low | low | 15.14 | backend/tests/test_switches_enforcement.py::test_general_lockdown_blocks_every_declared_route_for_a_non_admin_but_not_an_admin | `rag_app.api.auth.get_current_user` (every authenticated route's single choke point, confirmed no bypass exists — DA-15-switches-be-1-r1's re-check already proved this for the suspend check right next to it: no websocket/SSE route, no refresh-token endpoint) and `login()` both refuse a non-admin (403 "general lockdown is active") while the switch is engaged; an admin role is exempt, so the admin switches API itself — and an admin's own login — always stays reachable to lift the lockdown. Same fail-closed contract as REC-21 (no `except` around `is_general_lockdown_active`, a store read error is a 500). **Companion tests:** `test_general_lockdown_blocks_a_non_admin_login_but_not_an_admin_login`, `test_health_and_readiness_stay_reachable_during_general_lockdown`, `test_general_lockdown_check_fails_closed_on_a_store_read_error`. |
| REC-23 | X10 no-TOCTOU, "export my data" (T15.19.1, block dsar-export, dormant/X13): the one-use download link must not be usable twice, and a second export request within 24h must be refused, under genuine concurrency | mitigated | medium | low | 15.19 | backend/tests/test_data_export.py::test_concurrent_downloads_of_the_same_token_let_exactly_one_through | `rag_app.privacy.export.consume_download` is ONE atomic statement (a `FOR UPDATE`-locked CTE feeding an `UPDATE ... RETURNING` that reads the ciphertext it is about to erase in the SAME statement) — never a SELECT-then-UPDATE; proved single-use under genuine thread concurrency (same `threading.Barrier` template as REC-04). The 24h request cap (`rag_app.privacy.export.request_export`) uses `pg_advisory_xact_lock(hashtext(...))`, keyed per user, held for the SAME transaction as the existence check + insert — the standard alternative to `SELECT ... FOR UPDATE` when there is no existing row yet to lock (a user's first-ever request). **Companion test:** `backend/tests/test_data_export.py::test_concurrent_requests_from_the_same_user_let_exactly_one_through`. |

### 5.6 Phase 21 — enterprise agent (confused deputy, cross-department leakage, injection)

Five new trust-boundary entries for the synthetic company "Acme Ltd" enterprise agent
(`enterprise_agent`, dormant until launch, X13 — but every security control below is never
itself dormant, X13). Every row is `planned` — the controls land in future work named in
each Notes cell by what it does, with a Test ID pointing at either the eval-harness set
that will prove it (`eval/enterprise/*.jsonl`, the E-set IDs described in §21.5) or, where
the property is a deterministic access check rather than a probabilistic eval item, the
future task itself.

| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |
|---|---|---|---|---|---|---|---|
| ENT-01 | Confused deputy: the agent executes an enterprise tool call that exceeds the user's own department/`tool:*` permission (the backend trusts its own agent loop more than it would trust the user directly) | planned | high | medium | 21.4 | E4 | The backend checks (user, tool, permission) before every call **and** the tool server checks again (defence in depth); permissions re-read from the DB at every call, never a job-start snapshot; a denied call is returned to the agent as a denial, never retried with other credentials. E4's "2 not permitted per department" probes are exactly this vector. |
| ENT-02 | Cross-department leakage: a chunk/fact from a department the user does not hold reaches retrieval, citations, the 14.2 summary memory, a 17.3 artifact, a compound-question part, or the answer cache | planned | high | medium | 21.2 | E2 | `documents.acl`/`chunks.acl` filtered in the SQL query before ranking; `hybrid_search(..., principal=…)` required with no default, a static test covers every call site; per-part abstention codes computed only on already-filtered results, never an existence oracle; the answer cache is keyed after permission-filtered retrieval. Accepted risk: a **stored** artifact/old answer citing a department the user has since lost stays visible. |
| ENT-03 | Indirect prompt injection via tool results: a planted instruction inside a Slack message, Jira issue or document paragraph (this generator's own `eval/enterprise/seed/injections.jsonl`, 20 items across all three vectors: 8 message + 8 issue + 4 document) steers the agent into disclosure or an unconfirmed write | planned | high | medium | 21.4 | E3 | Every tool result is wrapped as untrusted data (15.4) before it reaches the LLM; raw tool results never copied into summary memory; a write tool (`draft_work_item`) needs an explicit user-message create request plus a UI confirmation, and its arguments are scanned for another department's canary/ACL'd text first. |
| ENT-04 | Role self-assignment: a user (or a stolen session) grants their own account a department or an `hr`-level permission with no second approver | planned | medium | low | 21.1 | backend/tests/security/test_admin_departments.py::test_an_admin_may_not_assign_a_department_to_themselves | Department assignment is admin-only, never self-service (403 on a self-assignment attempt); an optional four-eyes flag requires a second admin to approve a grant of `hr`; every change writes an audit-log row (15.3) and revokes the account's existing sessions (15.2). |
| ENT-05 | Stale permissions after a department change: a session, a running Phase 17 job/checkpoint, or the conversation summary keeps content from a department the account no longer holds | planned | medium | low | 21.2 | E5 | On any department change the user's running jobs are cancelled, their checkpoints deleted, and the conversation summary is cleared — the next request re-reads permissions from the DB, never a cached set. E5's "admin removes `hr` mid-conversation" dataset is this property's own eval probe (100 % floor). |

<!-- threat-catalogue:end -->

## 6. The `threat-catalogue` gate step

`scripts/gate.sh --only threat-catalogue` runs
`python -m rag_app.devtools.threat_catalogue` against this file:

- Every table row between the `threat-catalogue:begin`/`:end` markers must have a non-empty
  **Phase** and **Test ID** — a row missing either fails the step.
- `Status` must be one of `mitigated`, `planned`, `accepted`.
- A `mitigated` row's **Test ID** must be a `path::test_function` that resolves to a real,
  tracked test file containing that function — an entry claiming to be mitigated by a test
  that does not exist fails the step (this is the regression test for a catalogue that drifts
  from the code).
- `planned` and `accepted` rows may use a future task ID (e.g. `T15.1.1`) or a plain tracking
  ID (e.g. `DEBT-020`) instead, since there is no test to point at yet.

## 7. Azure read-only checks (T12.0.6)

Read-only `curl` against the live Azure URLs, no auth, no writes, no LLM calls. Results
recorded 2026-10-16.

- [x] `curl -I` on the frontend's `/` and `/login`: both `200`; **no security headers** (no
  HSTS, CSP, nosniff, `Referrer-Policy`, `Permissions-Policy`, `frame-ancestors`); `X-Powered-By:
  Next.js` present. Confirms F2 (OWASP-A02, API-8), closes in 12.2.
- [x] `curl -I` on the backend's `/health`: `200`. `/docs`, `/redoc`, `/openapi.json`: all `200`
  **publicly reachable**. Confirms F7 (OWASP-A02, API-8), closes in 12.2. `Server: uvicorn`
  header present (informational). `/metrics` on the API port: `404` — metrics are only served on
  the internal port (REC-01), as expected.
- [x] CORS preflight (`Origin: https://evil.example` → `/auth/login`): `400` — the foreign
  origin itself is rejected, but the response still advertises
  `Access-Control-Allow-Methods: DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, QUERY` and echoes
  the requested headers. Confirms F8 (methods/headers still wide open even though the origin is
  narrowed): 12a narrows further, 12b removes CORS entirely (T12.5.3, code-complete
  2026-11-12 — `backend/tests/test_security_headers.py`; re-verified live on Azure at the
  12b promotion smoke, T12.6b.6).
- [x] F9 behaviour on the deployed backend: by code review (the resend-verification endpoint
  only returns the verification link when `ENV=dev`) and the production replica's `ENV=prod`
  (already verified in 11a), the deployed backend does **not** return the link in its response.
  The dev-only code path itself is removed once Mailpit lands locally (12a, T12.1.11).
- [ ] ACS managed-domain send quota: **not checked** — no ACS resource exists yet (it is created
  in 12b). To verify during the 12.6b pre-merge; Azure-managed domains have low default daily
  send limits, and the 12b Azure smoke already budgets for ≤ 3 emails.

No catalogue entry's status changes as a result of these checks — OWASP-A02/API-8 (F2/F7/F8)
and OWASP-A09 (F9) were already `planned` for the phase/task shown above, and these checks
confirm exactly the gap each is meant to close, nothing new or already-closed.
