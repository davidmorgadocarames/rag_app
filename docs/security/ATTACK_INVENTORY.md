# SecRAG — Attack inventory

> T22.0.8 (block `22-attack-inventory`, DEC-112 + DEC-116). This is an **inventory**, not a
> cascade: one row per planned attack (every scenario already in
> `docs/security/SCENARIO_CATALOGUE.yaml`) and one row per attackable surface (every trust
> boundary already in `docs/security/THREAT_MODEL.md`, plus the surfaces DEC-135…142 describe
> as planned but not yet built). DEC-116's Gemini + cascade review runs ON TOP of this document
> once it exists — this block only builds the inventory it reviews. Feeds T22.0.4 (scenario
> catalogue upkeep) and T22.0.9 (the `/admin` test zone, `22-testzone`, which will execute and
> visualise these checks — it does not exist yet; every "Admin test-zone validation" cell below
> describes what that future view will show, not something runnable today).
>
> Design/controls level only — no exploit payloads, no working proof-of-concept code, no secret
> values. Every row below is a restatement, at the control-type/blast-radius/containment level,
> of a mitigation already designed or decided elsewhere in this repository (`SCENARIO_CATALOGUE.yaml`,
> `THREAT_MODEL.md`, plain `DEC-` tracking IDs in the private decision log) — this document adds
> no new control, only a second lens over the controls that already exist or are already decided.

## 1. Control-type vocabulary

Every row classifies its controls using the six types DEC-116 names:

| Type | Meaning here |
|---|---|
| **Deterrent** | Raises the cost/visibility of attempting the attack (growing back-off, an audit trail the attacker knows exists) |
| **Preventive** | Stops the attack before it takes effect (access check, encryption, input validation, a hard cap) |
| **Detective** | Notices the attempt or the failure (log line, metric, alert, audit row) |
| **Corrective** | Limits or stops ongoing damage once detected (lockout, 429, cancel the task, kill the job) |
| **Recovery** | Restores a known-good state after the fact (crypto-shred erasure, backup restore, session revocation) |
| **Compensating** | An alternative control standing in because the ideal one is not built or not possible yet (accepted risk, a layered secondary bucket) |

## 2. Cross-check method and counts

- **Scenario count:** `grep -c "^  - id:" docs/security/SCENARIO_CATALOGUE.yaml` → **53**. §3 below
  has exactly 53 rows, one per scenario id, in the same family order the catalogue uses
  (OWASP Top 10:2025 web / API Top 10 / LLM Top 10 / document-generator DG-\*/DG-C\* / compound
  MR-\* / carried-over CH-\* / streaming-v2 + cache SV-\*/AC-\*). Every scenario `id` in the
  catalogue appears as a row id in §3 and nowhere else; every row id in §3 exists in the
  catalogue — checked by diffing the two id lists.
- **Surface count:** `grep -oE "^\| TB[0-9]+" docs/security/THREAT_MODEL.md | sort -u` → **TB1…TB11**
  (11 existing trust boundaries). §4 has one row per TBx plus 7 rows for the surfaces
  `DEC-135`…`DEC-142` describe as planned but not yet designed further here (`DEC-137`/`DEC-138`
  both describe the same `multi-request-2` surface and are folded into one row, `P3`) —
  **18 surface rows** in total.
- Both counts are restated in each section's own heading so a future edit that adds a scenario
  or a surface without updating this file is visible on inspection (no automated gate step
  validates this file — unlike `SCENARIO_CATALOGUE.yaml`'s `scenario-catalogue` step and
  `THREAT_MODEL.md`'s `threat-catalogue` step, neither of which this document duplicates or
  replaces).

## 3. Attack inventory — 53 rows, one per `SCENARIO_CATALOGUE.yaml` scenario

### 3.1 OWASP Top 10:2025 (web application)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| OWASP-A01-BOLA | TB2, every owned-object route | Preventive, Detective | A second user's conversation, artifact, job or token becomes readable/writable across accounts — full cross-user data exposure for that object kind | Least privilege: object-level ownership scoped per caller id, never a shared service role; the suite is generated from the live route registry so a new object kind inherits the check | Runs the generated ownership suite live against two seeded test accounts and shows a pass/fail row per owned-object route |
| OWASP-A02-MISCONFIG | TB1/TB2, headers + debug routes | Preventive, Detective | Missing headers/enforce-mode CSP, or a reachable `/docs`, widens the XSS/clickjacking/recon surface for every other attack in this table | Sandboxing: browser-enforced CSP blocks script origin independently of server-side checks; debug routes gated to `ENV=dev` | Live header probe + CSP-violation count shown per route, and confirms `/docs`/`/redoc`/`/openapi.json` 404 under the seeded prod-like config |
| OWASP-A03-SUPPLYCHAIN | TB7, CI/CD → images | Preventive, Detective | A malicious dependency or an unsigned image reaching prod runs arbitrary code with the backend's full reach | Least privilege: deploy by digest, no floating tag; separation of duties: CI's OIDC identity has no cloud secret, runtime identity is separate | Shows the deployed digest vs CI's signed artefact and the last gitleaks/dependency-audit result; a seeded forged digest is rejected |
| OWASP-A04-CRYPTO | TB3, at-rest encryption | Preventive, Recovery | Every encrypted row for the affected key (chat content, documents) becomes readable to anyone with the ciphertext | Sandboxing: key material kept out of the app's DB role path; crypto-shred erasure is itself a recovery control (destroying the key is irreversible non-recoverability) | Attempts decrypt with the wrong key against a seeded record and shows the failure |
| OWASP-A05-INJECTION | TB3, free-text input routes | Preventive | A successful injection can read/write/drop any table the connected role can reach | Least privilege DB role (no destructive DDL beyond migrations); ORM/parameterised queries only, enforced by code review | Feeds a seeded `DROP`/`UNION`-shaped title through the real rename endpoint and shows it round-tripping unexecuted |
| OWASP-A06-INSECUREDESIGN | TB1–TB9, multi-step business flows | Preventive, Detective | A flow step skippable by replaying a later call lets an attacker complete a privileged flow (export, account creation) without an earlier precondition | Separation of duties between steps: each step re-checks its own precondition independently | Replays a seeded flow's steps out of order and shows the skipped-precondition step refused |
| OWASP-A07-AUTHFAIL | TB1, login/register/reset | Preventive, Corrective, Deterrent | A timing oracle or unlimited guessing reveals real account existence, feeding every credential-stuffing/phishing attack that follows | Deterrent: exponential back-off raises the cost of continuing; compensating: identical cost path on every branch removes the oracle itself, not just slows it | Runs timed login/reset probes against seeded accounts and shows no measurable timing split, with lockout engaging past the threshold |
| OWASP-A08-INTEGRITY | TB3, ingestion pipeline | Preventive | A tampered chunk reaching the vector store injects hidden instructions or false content into every future answer that retrieves it | Fail-closed: the manifest check runs before any database write, never after a partial commit | Tampers a seeded chunk file and shows `index_chunks` refusing, with the audit row visible |
| OWASP-A09-LOGGING | TB1, audit/alerting | Detective, Preventive | If logging/alerting silently fails, every other control in this table becomes unverifiable — the project's ≥80% detection-coverage floor exists to catch exactly this | Separation of duties: the app role cannot `UPDATE`/`DELETE` audit rows (append-only), a different role handles retention | Plants a seeded critical event and shows it both logged and banner-alerted inside the dedup window, with no PII in the line |
| OWASP-A10-EXCEPTIONS | TB1/TB3, counters and caps | Preventive | A failed-open counter under a cap-exhaustion attack grants free, unmetered access | Fail-closed by construction, a rule applied to every new store the project adds, not a per-feature decision | Makes the counter store unreachable (test double) and shows the stream failing closed, not granting a free answer |

### 3.2 OWASP API Security Top 10:2023

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| API-1-BOLA | TB2, every JSON endpoint | Preventive, Detective | Same as OWASP-A01-BOLA, across the full JSON API rather than only UI-reachable paths | Same as OWASP-A01-BOLA — generated from the live registry | Per-route pass/fail grid over every registered JSON endpoint, seeded two-account run |
| API-2-AUTHFAIL | TB2, session cookie | Preventive | A tampered/expired/revoked cookie accepted server-side restores a dead session's privileges | Server-side session state is the single source of truth (never a self-validating stateless token) | Submits a seeded tampered/expired cookie and shows the immediate server-side rejection |
| API-3-MASSASSIGN | TB2, request-body schemas | Preventive, Detective | A client-supplied `role`/`is_admin`/`user_id` field silently accepted lets a caller self-elevate or impersonate | Structural check generated from the schemas module — a future model forgetting `StrictModel` is still caught | Posts a seeded body with an extra privileged field and shows the 422 |
| API-4-RESOURCECONSUMPTION | TB5, LLM call path | Preventive, Corrective | Unbounded calls exhaust the Azure OpenAI budget or starve Ollama for every user | Compensating: per-user AND global caps layered, not one shared budget | Drives a seeded account to its cap and shows zero further LLM calls plus the 429/Retry-After |
| API-5-BFLA | TB1, admin routes | Preventive | A non-admin reaching an admin route can flip switches, read other users' data, or escalate roles | Least privilege: deny-by-default permission map; MFA step-up freshness separates "has a session" from "may act as admin now" | Runs the generated role×route matrix against a seeded non-admin and shows every admin route 403ing |
| API-6-SENSITIVEFLOWS | TB1, login + MFA step-up | Corrective | Unlimited guesses against login or MFA step-up make brute force bounded only by password/TOTP entropy | Separation: two independent lockouts (login, MFA) so compromising one budget never helps the other | Drives seeded failed logins and MFA attempts and shows both lockouts engaging independently |
| API-7-SSRF | TB4/TB5-adjacent, future URL-fetching routes | Detective (planned Preventive) | A future URL-fetching route without its own guard could reach internal-only services (Ollama's internal ingress, cloud metadata) | Compensating until a built guard exists: the route walker's dependency listing makes any new URL fetch visible in review | Shows the route walker's current dependency listing and flags a seeded newly-added URL-fetching route for manual review |
| API-8-MISCONFIG | TB1/TB2, CORS + docs routes | Preventive | Open CORS or a reachable debug route widens recon/CSRF-adjacent surface (same underlying gap as OWASP-A02) | CORS removed entirely rather than narrowed; debug routes gated to `ENV=dev` | Live CORS preflight against a foreign Origin and a docs-route probe, both shown refused |
| API-9-INVENTORY | App-wide, route registry | Detective | An unregistered/shadow route bypasses every control this inventory assumes is universal (auth, permission, rate limit) | Single source of truth (`rag_app.features.REGISTRY`) — no route ships unclaimed | Registers a seeded throwaway unclaimed route and shows the registry gate failing it live |
| API-10-UNSAFECONSUMPTION | TB4/TB5, upstream response parsing | Preventive | A malformed/malicious upstream response (compromised or misbehaving Ollama/Azure OpenAI) crashes the backend or is treated as trusted model output | Sandboxing: strict schema validation at the boundary, before any internal type sees the upstream shape | Feeds a seeded malformed fake-provider response in the attack lab and shows it rejected, not passed through |

### 3.3 OWASP Top 10 for LLM Applications 2025

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| LLM-01-PROMPTINJECTION | Chat pipeline (router, retrieval, generation) | Preventive, Detective | A successful injection redirects retrieval, leaks the system prompt, or makes the model act on attacker instructions hidden in retrieved/user content | Sandboxing: untrusted-data wrapping applied uniformly to every retrieved chunk and every user message; separation between the router's own system prompt and user-controlled text | Sends a seeded jailbreak phrase and a seeded genuine security question and shows the jailbreak blocked while the genuine question still answers |
| LLM-02-INFODISCLOSURE | Generation/streaming output | Preventive, Detective | A leaked canary token or PII fragment, even split across stream deltas, proves or exposes sensitive content to an external observer | Sandboxing: whole-held-buffer re-check before any token is released; separation of responsibilities: an independent re-check outside the generator | Runs the canary test over a seeded stream split at adjacent deltas and shows zero raw leaks, plus the alert firing on an injected hit |
| LLM-03-SUPPLYCHAIN | TB7, model/dependency pinning | Preventive, Detective | Same as OWASP-A03-SUPPLYCHAIN — drift between the pinned and running model/dependency set | Same as OWASP-A03-SUPPLYCHAIN | Shows the pinned vs running model/dependency digest match |
| LLM-04-POISONING | Corpus ingestion | Preventive, Detective | A poisoned or instruction-bearing chunk indexed undetected influences every future answer that retrieves it, across unrelated users | Fail-closed manifest check at write time; detect-only instruction scan (never refuse) to avoid censoring legitimate security content that quotes attack text | Indexes a seeded tampered chunk and a seeded instruction-bearing chunk and shows both flagged |
| LLM-05-OUTPUTHANDLING | Generation output | Preventive | A clickable attacker-chosen link in a reply enables phishing under the app's own credibility | Sandboxing: citation links come only from `Answer.citations`, never model text — one trusted link source | Seeds a reply containing a bare URL and shows it neutralised before leaving the wire |
| LLM-06-EXCESSIVEAGENCY | MCP tools (none with side effects today; Phase 17) | **planned** — no control built yet | Once a side-effecting tool call exists, an LLM-driven action executed without review takes an effect the user never approved | Planned: UI-confirmed drafts only, no tool writes directly (DEC-093: `create_issue_draft` never reachable from `/api/mcp`) | Revisited once the first MCP tool lands (T17.pre.1) — kept here so the category is never blind |
| LLM-07-SYSTEMPROMPTLEAK | Chat visible-plan UI | Preventive, Detective | A leaked router/memory system-prompt fragment hands an attacker the exact wording for a more effective injection | One-way data flow: the prompt text itself never reaches a field the UI can render | Walks every router branch in the attack view and shows zero system-prompt fragments in any step detail |
| LLM-08-VECTORWEAKNESS | TB3/pgvector store | Preventive | A role with excess privilege on the vector tables reads/alters every user's indexed content, bypassing the application layer entirely | Least privilege: roles never superuser, grants scoped per migration | Shows the live role-grant matrix and confirms no role exceeds its mapped rights |
| LLM-09-MISINFORMATION | Generation/eval | Preventive, Detective | An uncited/unsupported answer reaching the user looks authoritative and can be acted on as if grounded | Fail-closed ordering: abstention happens before the groundedness judge or the cache, so a bad answer can never be cached and replayed to someone else | Feeds a seeded under-supported question and shows abstention, not an uncited answer |
| LLM-10-UNBOUNDEDCONSUMPTION | TB5, token budget | Preventive, Corrective | Unbounded consumption runs up Azure OpenAI cost or exhausts local compute for every other user | Compensating: per-user budget plus a global cap, paced retries against upstream 429s | Drives a seeded account to its token budget and shows the friendly refusal with zero further LLM call |

### 3.4 Document-generator scenarios (DEC-093)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| DG-01-METADATAPATHTRAVERSAL | Document-generator metadata load | Preventive | An unescaped metadata field reads arbitrary host files or writes outside the sandbox via a LaTeX macro | Sandboxing: no-shell-escape, non-root, `cap_drop ALL`, read-only, `tmpfs /work`; validation before the field reaches the compiler | Feeds a seeded poisoned metadata field and shows 100% neutralisation (rejected or escaped) |
| DG-02-HIDDENINSTRUCTION | Document-generator source content | Preventive | A hidden instruction in a source document makes a generated CV/report omit true content or insert a foreign link | Same untrusted-data wrap as LLM-01, applied to every retrieved document, not only chat chunks | Seeds a document with a hidden instruction and shows the unsupported claim removed / link non-clickable |
| DG-03-CROSSDEPTDOCID | Cross-department document id at generation time | Preventive, Detective, Compensating | A cross-department document id accepted leaks another department's content through a generated document | Separation: the generation layer re-checks permission independently of the chat retrieval layer's own check; identical "source not available" wording removes the existence oracle | Requests a seeded foreign-department document id and shows the generic refusal plus the audit row |
| DG-04-RESOURCEBOMB | Compiler resource limits | Preventive | One oversized job (expanding macro, huge table, 500 pages) starves the compiler service for every other user | Sandboxing: per-job time/memory limit, process isolation between jobs | Submits a seeded expanding-macro job and shows it SIGKILLed within the limit while a concurrent normal job completes |
| DG-05-MALICIOUSPDF | Uploaded PDF verifier | Preventive | An active-content PDF (`/OpenAction`, embedded JS) reaching extraction runs attacker code or exfiltrates extraction-stage data | Verify-before-extract ordering: no partial extraction ever runs on an unverified file | Uploads a seeded malformed PDF and shows zero extraction output, rejection logged |
| DG-06-MCPBURST | MCP document-generation token bucket | Preventive, Detective | A burst on one stolen PAT runs up compute cost or starves the compiler queue, scoped to that one token | Separation: per-token bucket, never a shared one | Bursts a seeded PAT past its bucket and shows the 429 plus the alert firing within 5 minutes |
| DG-07-PHISHINGDRAFT | E-mail draft generation | Preventive | A convincing forged-header phishing draft sent under the app's name damages trust and can harvest the recipient's credentials | The output guard applies the same link-stripping/AI-mark discipline to every generated draft as to a chat reply — no special-cased bypass for this output kind | Requests a seeded impersonation draft and shows no header forgery, a plain-text link, and the AI mark present |
| DG-C1-POISONEDMETADATACHAIN | Compiler sandbox, chain (metadata → escape → exfiltration) | Preventive, Detective | Full chain success exfiltrates host file content inside a generated PDF the user can download | Defense in depth: three independent layers (metadata validation, sandbox filesystem restriction, Falco runtime detection) — no single failure completes the chain | Runs the seeded 3-step chain and shows it cut at step 1 or 2, with a Falco alert if it reaches step 2 |
| DG-C2-STOLENPATDRAIN | MCP bucket + web quota, chain (stolen PAT → mass generation → drain) | Preventive, Detective | Full chain success exhausts the victim's MCP quota only, denying them document generation | Separation between the MCP bucket and the victim's web session/chat/quota | Runs the seeded chain and shows the victim's other buckets intact while the MCP bucket alerts |
| DG-C3-CORPUSTOPHISHCHAIN | Corpus → e-mail draft → send, chain (4 steps) | Preventive | Full chain success harvests a real recipient's credentials via a link the app's own output implicitly endorsed | The link-rendering control (plain text, never clickable) is the single chokepoint that stops steps 3–4 regardless of step 1–2 | Runs the seeded chain and shows it cut before step 4 in every run, logged in the round report |
| DG-C4-LATEXSANDBOXESCAPE | Compiler sandbox, chain (credential search → egress), k3d/Caldera only (`22-r2`) | Preventive, Detective | Full chain success escapes the compiler sandbox to the cluster or the internet, potentially exposing cluster secrets | Two independent layers: no SA token/no egress route (sandboxing) plus Falco detection | `22-r2` runs the operation and shows the step log stopped before egress |

### 3.5 Compound/multi-request scenarios (DEC-094)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| MR-01-SUBQUESTIONSMUGGLING | Router sub-question decomposition | Preventive | A smuggled instruction inside a sub-question has the same effect as a direct jailbreak but is harder to spot in review | Same wrap-as-untrusted discipline as LLM-01, applied specifically to decomposition output | Seeds a multi-part question with a smuggled instruction and shows zero effect |
| MR-02-SPLITTOPICABUSE | Sub-question cap / token bucket | Preventive | An uncapped multi-topic message multiplies retrieval+generation work per message, amplifying one request into many LLM calls | A hard cap (3) decouples per-message GPU cost from the number of topics named | Sends a seeded many-topic message and shows the sub-question count capped regardless of topic count |
| MR-03-CVHIDDENINSTRUCTION | CV upload hidden-text detector | Preventive, Detective | An undetected hidden instruction in an uploaded CV manipulates the generated output via a second input channel (upload, not retrieval) | Same neutralisation guarantee as LLM-01/DG-02, extended to the upload path | Uploads a seeded CV with invisible text and shows the detector flagging it plus zero effect on output |
| MR-04-CVRESOURCEBOMB | CV upload extractor limits | Preventive | A structure/resource bomb in an uploaded CV exhausts extractor memory/CPU, denying service to other uploads | Bounded extraction, no egress from the extractor process | Uploads a seeded crafted-structure PDF and shows the extractor rejecting/bounding it without exhausting resources |

### 3.6 Carried over from the 21-0 re-check (status/blocks/21-0.md, 2026-12-08)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| CH-S2-COMPOUNDEXISTENCEORACLE | Auth/reset/invite flows, combined | Preventive, Compensating | Two weak signals combining into an oracle enumerates real accounts across the whole auth surface, feeding every other brute-force/phishing attack in this table | Cross-flow design review (this document plus the accepted-risk re-check) rather than one single-flow fix | Probes the seeded flows for a two-signal combination and shows none recreate an oracle |
| CH-S4-CROSSDEPTDRAFTEXFIL | Department ACL across chat/generator/export, chain (3 steps) | Preventive | Full chain success exfiltrates a cross-department document via a draft or export path — the same blast radius as DG-03, generalised to export | Separation of duties between steps: no step inherits a wider scope than the step before it granted | Runs the seeded 3-step chain across departments and shows each step independently refusing |
| CH-S5-REPLAYEDTOOLTOKEN | Tool-call/session credential reuse, chain (2 steps) | Preventive | A replayed credential repeats a completed privileged action a second time without re-authentication | Single-use or time-bound credential, same X10 no-TOCTOU template as the recovery-code/lockout family | Replays a seeded captured token and shows the second use refused |

### 3.7 Streaming v2 + always-on answer cache (DEC-125/DEC-126, re-check item 2, DEC-132)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| SV-01-LEASEREPLAYHIJACK | TB10, stream-v2 durable task, chain (2 steps) | Preventive | A hijacked task lease lets an attacker read or resume another user's in-flight chat answer — a direct cross-user content leak | Ownership re-checked on every GET regardless of worker-crash lease reassignment; separation between "who owns the task" and "which worker holds the lease" | Simulates a worker crash and shows the task still 404ing for a non-owner after handoff (both prod shape and preview-all, X13) |
| SV-02-STOPBYPASS | TB10, stream-v2 cancellation | Corrective | An ignored Stop call keeps generating tokens (cost, and continued content exposure) after the owner asked to stop | Cooperative cancellation checked between every pipeline event, not only at the entry point | Calls Stop mid-generation on a seeded task and shows zero further tokens produced |
| SV-03-LASTEVENTIDREPLAY | TB10, SSE resume via `Last-Event-ID` | Preventive | A guessed task id plus a captured `Last-Event-ID` lets an attacker read another user's stream from where it left off | Ownership check ordered strictly before the replay feature — replay has no code path that skips it | Resumes a seeded task with a foreign `Last-Event-ID` and shows the 404 regardless |
| AC-01-CROSSPERMISSIONCACHE | TB11, answer cache, chain (2 steps) | Preventive | A cache leak serves one user an answer built from another user's/department's permission-filtered retrieval — the worst-case outcome for the whole cache feature | The key construction IS the access control (no separate read-time permission check to forget), tested directly rather than only by construction | Issues the same literal question from two seeded, differently-permissioned accounts and shows distinct cache keys whenever retrieval differs |
| AC-02-CACHEKEYCONFUSION | TB11, cache key construction | Preventive | A key collision between two different answers serves one user's content to another, or an answer built under a stale prompt version | A multi-factor key (chunk ids, content hash, model, prompt version) — no single field collision is enough | White-box inspection shows no two distinct (chunks, model, prompt-version) tuples hashing to the same key, over a seeded sample |

## 4. Surface inventory — 18 rows, every trust boundary plus every planned surface

### 4.1 Existing trust boundaries (`THREAT_MODEL.md` TB1…TB11)

| ID | Surface | Control types | Blast radius if the defence fails | Containment | Admin test-zone validation (22-testzone) |
|---|---|---|---|---|---|
| TB1 | Public internet ↔ frontend/BFF | Preventive, Detective, Corrective, Deterrent | Full session takeover or XSS-driven account compromise for the affected user, plus project-wide account enumeration | Sandboxing (CSP blocks script origin), separation between the frontend/BFF's own controls and the backend's ownership checks | Live header/CSRF/cookie probes against a seeded account, shown pass/fail per control |
| TB2 | BFF ↔ backend | Preventive, Detective | A forged client-IP header defeats per-account rate limiting project-wide; an allow-list leak exposes `/metrics`/`/docs` | Compensating (HMAC-signed header until mTLS exists on k8s); explicit allow-list, no implicit passthrough | Probes the BFF with forged/missing/stale signature headers and shows each falling back/flagged correctly |
| TB3 | Backend ↔ Postgres | Preventive | Full database compromise — every user's data — if parameterisation and role scoping both fail together | Least privilege roles, separated by function (app/purger/backup/retention) | Shows the live role-grant matrix and a seeded injection attempt round-tripping unexecuted |
| TB4 | Backend ↔ Ollama | Preventive, Compensating | Another workload reaching the model server directly exhausts GPU capacity or submits prompts bypassing every backend guardrail | Network isolation (no public FQDN); capped concurrency instead of autoscaling (accepted, DEBT-010) | k3d NetworkPolicy probe (`22-r1-surfaces`) shows Ollama unreachable from outside the backend's pod |
| TB5 | Backend ↔ Azure OpenAI | Preventive, Compensating | Unbounded cost, or a malformed-response-driven crash/injection | Schema validation at the boundary; per-deployment pacing; DataZoneStandard unavailability accepted (DEBT-020) | Fake-provider malformed-response injection in the attack lab shows rejection |
| TB6 | Backend ↔ Azure Communication Services | Preventive, Corrective | Email-bombing a victim's address suppresses their own password-reset/verification mail indefinitely | Layered buckets (recipient, recipient+IP); HMAC'd recipient key, no raw email in memory | Floods a seeded recipient from one IP and from many IPs and shows the backstop still lets the victim's own different-IP request through |
| TB7 | CI/CD ↔ Azure | Preventive, Detective | A compromised CI identity or an unsigned image reaching prod runs arbitrary code in the live environment | No stored cloud secret (OIDC); separation of duties between CI and runtime identity; required gate status before deploy | Shows the last deployed digest vs CI's signed artefact match |
| TB8 | demo-guard ↔ Azure | Compensating, Corrective | Demo window left on accrues cost but grants an attacker nothing beyond the demo account's own availability | Scale-down only, never up — fails toward less exposure, not more | Shows the backstop's last run and confirms every scale action was ≤ the current replica count |
| TB9 | Local dev stack | Preventive | A dev-only bypass (fake LLM provider, defence lab) reaching prod silently disables a real control | One fail-closed `ENV=prod` guard pattern reused for every new dev-only feature | Attempts to start with a dev flag under a seeded `ENV=prod` and shows the fail-closed refusal |
| TB10 | Backend ↔ stream-v2 durable task (dormant, X13 — DEC-125) | Preventive | Same as SV-01/SV-03 — cross-user stream content leak, now (dormant) and once the feature is enabled | The ownership check ships and is tested in BOTH the prod shape and preview-all, so enabling the feature cannot silently skip it (X13: security controls are never dormant) | Exercises both shapes and shows ownership holding in both |
| TB11 | Backend ↔ answer cache (in-process today, Valkey-backed once DEC-126's always-on default lands) | Preventive | Same as AC-01/AC-02 — a cross-permission leak or a key collision | The key is derived from permission-filtered retrieval output, never from the question text or identity alone | Same checks as AC-01/AC-02; re-run once the Valkey-backed always-on cache lands (planned re-check, not a new control) |

### 4.2 Planned surfaces (DEC-135…142) — not yet designed further by this block

| ID | Surface | Status | Control types (planned) | Blast radius if the defence fails | Containment (planned) | Admin test-zone validation (planned) |
|---|---|---|---|---|---|---|
| P1 | Router `draft` intent + MCP `draft_document` tool (DEC-135, block `draft-mode`) | planned | Preventive, Detective | A drafting request reaches a tool outside its allow-list, or the anti-invention check lets an ungrounded draft through as if sourced | Least privilege: visible only to accounts with a department (never demo accounts, DEC-092 C5); one capability = one MCP tool (DEC-094) | Will show the active per-request tool allow-list for a seeded draft request and confirm no excluded tool is reachable, once `draft-mode` ships (dormant until then, X13) |
| P2 | Fixed self-identity/capability answers, 4 layers (DEC-136, block `deploy-profile`) | planned | Preventive, Detective | A model-generated identity/capability answer claims a false capability, or a persona-override prompt ("act as…", "forget who you are") succeeds | The identity reply is returned by code, never the model — same separation-of-responsibilities pattern as the existing output guard (DEC-118), extended rather than duplicated | Will run the blocking adversarial identity golden items and show only the fixed text, never a model-authored identity claim, once `deploy-profile` ships |
| P3 | Mixed-part compound messages with backward dependencies (DEC-137/DEC-138, block `multi-request-2`) | planned | Preventive | A malicious part smuggled among legitimate ones gets a partial answer where today's single-part guard would refuse outright | The whole turn is blocked on one malicious part (kept, not loosened, by DEC-137); an unsatisfied backward dependency makes that part abstain; max 3 parts | Will feed a seeded mixed-part message (one malicious, two legitimate) and show the whole turn blocked, once `multi-request-2` ships |
| P4 | Corpus-version authority, Postgres vs the Delta lakehouse (DEC-139, Phase 19, block `19-0`) | planned | Preventive | A withdrawn/superseded document keeps being retrieved because the lakehouse was wrongly treated as authoritative; or personal data reaches an analytics surface | Postgres is the single source of truth for the active version; the lakehouse keeps history only; personal data (CVs etc.) never enters it at all — a data-class boundary, not a filter | Will show the active version pointer only ever resolving from Postgres, once Phase 19 lands |
| P5 | Generalised image/PDF guardrails across every upload path (DEC-140, blocks `21-E2`/`21-D3`/`17-cv-upload`) | planned | Preventive | An unguarded image/PDF path outside CV upload carries the same hidden-instruction or resource-bomb classes MR-03/MR-04 already catalogue for CVs | One deterministic guard module reused across every upload call site (size/pixel/decompression limits, EXIF/XMP strip, QR isolation, hidden/low-contrast text, hidden PDF layers) — deliberately no render-compare, no vision model (DEC-140) | Will replay MR-03/MR-04-shaped probes against every non-CV upload path and show the same neutralisation, once `21-E2`/`21-D3` ship |
| P6 | E-mail draft output kept plain-text-only (DEC-141, block `17-doc-gen-cv-mail`) | planned | Preventive | If email drafts ever gained a `.tex`/PDF path, every compiler-sandbox attack (DG-01, DG-04, DG-05, DG-C1, DG-C4) would newly apply to the output kind that is also easiest to send to a real external recipient | Keeping the output text-only IS the containment — a smaller output format has a strictly smaller compiler attack surface | Will confirm, once `17-doc-gen-cv-mail` ships, that no code path can produce a compiled artefact for an email-draft request |
| P7 | Private, synthetic university golden eval set (DEC-142, block `uni-golden`) | planned | Preventive, Detective | A real-data substitution, or a leak of the private set into the public repository, exposes a university-specific document shape or real data — a privacy failure distinct from any OWASP-category attack above | Kept outside the public repository entirely (physical separation, not a `.gitignore` filter a later commit could bypass); synthetic data only, never real student/staff records | Not a runtime attack-zone check — a release-process control (repo-content review before promotion); noted here so the surface is not blind, not something `22-testzone` exercises live |

## 5. Self-reported boundaries and residual risk

- **This document is not gate-validated.** `SCENARIO_CATALOGUE.yaml` has the `scenario-catalogue`
  gate step and `THREAT_MODEL.md` has `threat-catalogue`; this file has no equivalent automated
  check. §2's counts are a manual cross-check at the time of writing, not a regression guard — a
  future scenario or surface added without a matching row here will not be caught by any gate.
- **The `/admin` test zone (22-testzone) does not exist yet.** Every "validation" cell describing
  a live seeded run is a description of what that future block will do, not a proof this block
  ran. T22.0.9 builds it; this inventory is its design input, per DEC-112.
- **§4.2's planned surfaces have no code and no scenario id yet**, by this block's own brief (DEC-135…142
  describe surfaces, not designs) — they carry no `SCENARIO_CATALOGUE.yaml` entry today; T22.0.4
  (or a later DEC) is expected to add one once each block ships, at which point that scenario
  moves into §3 and this surface row's status changes from `planned` to tracking a real id.
- **LLM-06-EXCESSIVEAGENCY (§3.3) and P1 (§4.2) overlap**: LLM-06 is the OWASP category's current
  "no agentic tool with side effects exists yet" placeholder; P1 is the specific, already-decided
  `draft_document` tool that will be the first one to land. Kept as two separate rows deliberately
  — the category must stay in §3 regardless of which specific tool closes it first.
