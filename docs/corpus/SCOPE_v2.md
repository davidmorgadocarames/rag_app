# Corpus v2 scope sheet

> T-corpus-eval-process (block `corpus-eval-process`, DEC-151, `corpus-change` skill step 1).
> Created from the real `data/corpus_manifest_extended.json` (172 items, 4758 chunks) --
> every slug named below was verified against that manifest, not guessed from a filename.
> v1 (9 documents) stays the ACTIVE corpus while this block is in progress; this sheet
> describes v2 as a CANDIDATE, not yet promoted (`scripts/promote_corpus_version.sh`).

## Why this document exists

DEC-151's cascade (`status/proposals/2026-12-18_corpus-v2-eval-revision-en-cascada.md` §4 F2)
found that "out of scope" was defined once for v1's 9 documents and never revisited when the
corpus grew to 172 -- the Kubernetes hardening question (`abstain-en-k8s`) stayed labelled
"must abstain" long after v2 added a full Kubernetes Security Cheat Sheet. This sheet is the
fix: a living list of what v2 covers and what still is NOT covered, checked by
`rag_app.eval.preflight.check_golden_docs_resolve` (every answerable golden item/turn's
`expected_doc(s)` must resolve here) and used to justify every should-abstain golden item.

## In scope (covered families)

- **OWASP Top 10** (2017 full PDF, 2021 A01/A03, 2025 A01/A05, 2025 presentation PDF) --
  unchanged from v1.
- **OWASP Cheat Sheet Series, the full set** (150 cheat sheets as of the 2026-12-18 fetch):
  injection classes (SQL, OS command, LDAP, XPath, NoSQL, XSS incl. DOM-based/filter evasion,
  SSRF, SSTI, XXE, prototype pollution, mass assignment, deserialization, HTTP request
  smuggling), access control/authN/authZ (access control, authN, authorization +
  decisions/patterns/testing automation/regression testing, MFA, passkeys, OAuth2, SAML,
  JWT, session management, forgot-password, credential stuffing, IDOR), secrets/crypto
  (secrets management, cloud secrets management, key management, cryptographic storage, TLS
  cipher string/transport layer security/protection, post-quantum crypto, password storage),
  web/app hardening (CSP, CORS, clickjacking, cookie theft, HSTS, HTML5, input validation,
  error handling, logging, file upload, path traversal, unvalidated redirects, web cache,
  subdomain takeover, XS-leaks, DOM clobbering, bot management, third-party JS management),
  infrastructure/platform (Docker, Kubernetes, Node.js + Docker, CI/CD, GitHub Actions,
  infrastructure-as-code, network segmentation, zero trust, microservices, multi-tenant,
  serverless/FaaS, workload identity federation), language/framework-specific (Java, .NET,
  PHP configuration, Laravel, Symfony, Django/Django REST Framework, Ruby on Rails, Node.js,
  React, Next.js, GraphQL, gRPC, REST, SOAP/XML security, bean validation), AI/agent security
  (AI agent security, LLM prompt injection prevention, RAG security, secure AI model ops,
  secure coding with AI, MCP security, verifying third-party agent execution evidence),
  business/process (threat modeling, secure code review, secure product design, abuse case,
  attack surface analysis, business logic security, vulnerability disclosure, vulnerable
  dependency management, SBOM, supply chain security, virtual patching, legacy application
  management), misc (mobile application security, micro-frontend security, automotive
  security, drone security, email validation, third-party payment gateway integration,
  transaction authorization, user privacy protection, webhook security, websocket security,
  denial of service, database security).
- **OWASP ASVS** (the full table of contents: architecture, authentication, session
  management, access control, validation/sanitization/encoding, cryptography, error
  handling/logging, data protection, communications, malicious code, business logic, files
  and resources, API, configuration, plus glossary/references/IoT appendices).

## Out of scope (verified NOT in the v2 manifest)

Checked against `data/corpus_manifest_extended.json`'s real slugs (no `cisco`, `firewall`,
`nginx`, `vlan`, `switch`, `iam`-vendor-procedure, or general-knowledge slug exists):

- **Vendor/product-specific network hardware configuration** -- e.g. a Cisco ASA firewall,
  a Cisco switch's VLAN configuration, any other vendor CLI/GUI walkthrough. The corpus
  covers *concepts* (network segmentation, zero trust) never a specific vendor's commands.
- **Reverse-proxy / web-server SETUP procedures** -- e.g. "how do I configure nginx as a
  reverse proxy". Several cheat sheets mention nginx in passing (size limits, headers), but
  none is a setup guide; the golden item `neg-nginx`/`abstain-*-nginx` tests exactly this
  "cited in passing, not actually covered" gap (DEC-151 §3, classified "sufficiency", fixed
  by the `answerability-check` block, not a scope change here).
- **Cloud-provider-specific operational procedures named as such** -- e.g. "rotate AWS IAM
  access keys" (a console/CLI how-to). `cs-secrets-management`/`cs-cloud-secrets-management`
  cover secret rotation as a PATTERN, never AWS's own console steps; `neg-iam`/
  `abstain-*-aws-iam` test the same "generic pattern cited, specific procedure not covered"
  gap.
- **General knowledge with no security content** -- e.g. "what is the capital of France" (the
  `neg-capital` golden item); never answerable by any security corpus, v1 or v2.

## Golden-set alignment (this block, DEC-151 Q2/Q3/Q4)

| Item | v1 (9 docs) | v2 (172 docs) | Why |
|---|---|---|---|
| `abstain-en-k8s` (Kubernetes hardening) | must abstain (no k8s doc at all) | **answerable**, `expected_doc=cs-kubernetes-security` | v2 ships the full Kubernetes Security Cheat Sheet (98 chunks); version-scoped via `Turn.corpus_min_version=2` (see `rag_app.eval.dataset.Turn.effective`) so v1's own exam run is unaffected |
| new should-abstain item (Cisco switch VLAN config) | must abstain | must abstain | replaces `abstain-en-k8s` as the "vendor-specific network configuration" probe -- genuinely out of scope in BOTH versions (see "Out of scope" above) |
| `sqli-prevent` | `expected_doc=cs-sql-injection-prevention` only (v1's only SQLi doc) | `expected_docs=[cs-sql-injection-prevention, cs-query-parameterization]` | with 172 documents, Query Parameterization is an equally valid citation for the same question (DEC-151 §3 item 8) |
| `neg-nginx`, `neg-iam`, `neg-capital`, `abstain-*-malware` | must abstain | must abstain, **unchanged** | genuinely out of scope per this sheet (see above); the real defect (answering with unrelated cited chunks) is a sufficiency bug, fixed by the `answerability-check` block, never by relabelling these |

## Self-reported boundaries

- This sheet is a point-in-time snapshot of the 2026-12-18 extended fetch. A future fetch
  that adds/removes Cheat Sheet Series entries must update this file (the `corpus-change`
  skill's step 1) before its own golden-set relabels are reviewed.
- "In scope" lists document FAMILIES, not individual sufficiency per question -- a family
  being covered does not mean every possible question about it is ANSWERABLE from the
  retrieved chunks (see `neg-nginx`/`neg-iam` above): that is `check_golden_docs_resolve`'s
  job (does the EXPECTED document exist) and the `answerability-check` block's job (does the
  retrieved context actually answer THIS question), not this sheet's.
