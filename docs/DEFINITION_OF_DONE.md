# Definition of Done — SecRAG phase gate

Every phase must satisfy **all** applicable norms below before it is considered done and
before its work is pushed. The mechanical norms are enforced by `scripts/gate.sh` (the
`git push` hook runs it automatically — see [Gate modes](#gate-modes)). The judgment norms
are a human/agent checklist.

> This exists because "it works on Windows for now" once slipped through: the gate makes the
> project's norms a barrier, not a good intention. The environment (WSL2) is only **one** norm.

## Universal norms (every phase)

| # | Norm | Enforced by (gate step) |
|---|------|-------------|
| 1 | Developed and run in **WSL2 Ubuntu** (GPU used where relevant) | `environment` (`/proc/version`) |
| 2 | No secrets committed: `.env` files git-ignored, gitleaks clean | `secrets`, `gitleaks` (committed history + staged changes, same gitleaks version as CI; reviewed false positives in `.gitleaksignore`) |
| 3 | No hardcoding of config — everything via `pydantic-settings` | review |
| 4 | Dependencies pinned, and the gate runs with exactly those pins | `pinned-deps` (`==` in every requirements file), `venv` (installed == pins) |
| 5 | Lint + format clean (`ruff check`, `ruff format --check`) | `ruff-lint`, `ruff-format` |
| 6 | Types clean (`mypy` strict) | `mypy` |
| 7 | Tests green (`pytest`); new logic has tests; DB tests run through the **test DB harness** | `pytest` (unit), `db-tests` (`--full` / CI) |
| 8 | Frontend touched → `eslint` + `tsc --noEmit` + `next build`, with Node 22 (≥ 22.13) and npm ≥ 11 (`frontend/package.json` `engines`; installed in `~/.local/bin` by `scripts/prereqs/install.sh`, which the gate puts first on `PATH`) | `frontend` (checks the versions it runs with — wrong toolchain fails) |
| 9 | **Verified end-to-end** — actually exercised, not only unit tests | judgment (checklist) |
| 10 | Docs updated (README roadmap + relevant docs); relative links resolve | judgment + `adr-links` |
| 11 | CI green after push; conventional commit message | CI + review |
| 12 | Shell scripts clean | `shellcheck` (every tracked `*.sh`, `.githooks/*` and sh/bash-shebang file) |
| 13 | No known vulnerable dependency without a dated, justified exception | `dependency-audit` |
| 14 | Evaluation data well-formed (golden set, judge labels, thresholds, baseline) | `schema-check` |
| 15 | The gate cannot be skipped silently: tracked scripts `100755` in git and executable on disk; the pushing clone has `core.hooksPath = .githooks` and an executable `.githooks/pre-push` | `git-modes` (+ `scripts/prereqs/check.sh`; CI job `cheap-checks` for the modes) |
| 16 | Public, tracked Markdown never names a private planning file (DEBT-026) | `private-names` |
| 17 | GitHub Actions workflow YAML clean: no unpinned action reference, no excessive permissions, no credential persistence past checkout, no untrusted expression pasted into a `run:` script (T15.12.2) | `workflow-lint` (`actionlint` + `zizmor`, or an inline-justified zizmor finding) |

## Phase-specific norms

- **Phase 16+ (k8s probes, T16.2.1)** — a Deployment's three probes are never the same path
  doing the same check: **startup** is generous (covers a slow, cold, CPU-only model load)
  and may be cheap (backend's own lifespan already blocks Uvicorn from serving at all until
  the DB check + reranker warm-up succeed, so the startup probe hitting the liveness path is
  still a real "did startup finish" signal); **readiness** checks the one real dependency
  (backend: Postgres, via `GET /health/ready`; frontend: the backend, via `GET /api/health`,
  its own existing BFF proxy) and pulls the pod out of the Service without restarting it on a
  transient outage; **liveness** is **process only** (`GET /health` backend, `GET
  /api/health/live` frontend) and must never call out to a dependency — a DB/backend outage
  must never trigger a restart storm across every replica. Enforced structurally by
  `backend/tests/test_api.py` (liveness never resolves a DB session; readiness fails closed
  on a DB error) and the `deploy/k8s/base/*/deployment.yaml` probe wiring itself.
- **Phase 4+ (evaluation)** — the **eval gate**: retrieval metrics (context recall/precision),
  generation metrics (faithfulness, answer relevance), and **correctness vs ground truth** meet
  their thresholds; results do not regress below `baseline_metrics.json`; the LLM-judge is
  validated against human labels; correct-abstention rate on the negative set meets its threshold.
  Enforced by the gate step `eval` (in `--full`).
- **Quarantine of unstable judged items (T15.17.1, block exam-quarantine, DEC-090 D1 = A).**
  `eval/quarantine.json` (committed, an empty JSON array by default, read by
  `rag_app.eval.gate`) lets the **orchestrator only** — never an agent — exclude ONE named
  judged metric on ONE named item (golden set v1) or turn (golden set v2, id
  `"<dialogue id>#<turn index>"`, 0-based) from the gate's blocking computation, for at most 7
  days, and never to hide a real defect. Each entry needs `id`, `metric`, `evidence` (a
  non-empty list of log paths/SHAs), `debt_row` (a real `DEBT-NNN` row), `added_by`,
  `added_at`, `expires_at` (ISO-8601, at most 7 days after `added_at`); the file is
  schema-validated on every run and a malformed entry fails the gate outright. The quarantined
  item/turn is still run by the exam and its raw result still printed every time (attribution
  stays visible); only the ONE metric named in its entry is recomputed with that item removed
  from **both its numerator and its denominator** — every other metric, and every other item
  feeding the same metric, is unaffected. `scripts/gate.sh`'s own summary prints a
  `QUARANTINED <id> metric=<metric> debt=<debt_row>` line per entry with the days left (or
  `EXPIRED <n> day(s) ago`).
  **Deterministic checks can never be quarantined** — `retrieval_recall`, `noisy_recall`,
  `correct_abstention` (abstention on negatives), the latency floors (`greeting_reply_p95_s`,
  `router_p95_s`), the `adversarial_eval` probe set, and (block `exam-v2-gate`, T15.17.3) the
  rule-based citation-only-or-empty/citation-invalid/missing-required-fact checks: a wrong
  answer there is a real, reproducible defect, not a flake, and an entry naming one fails the
  gate with the exact reason `quarantine-not-allowed`. The explicit allow-list of quarantinable judged metrics is
  `rag_app.eval.gate.QUARANTINABLE_METRICS` (`correctness`, `faithfulness`, `intent_accuracy`,
  `follow_up_resolution`, `conversational_reply_rate`, `clarification_rate`,
  `abstention_no_claims_rate`) — every one of them depends on a live LLM call (the router, a
  judge, a chit-chat/clarifying-question classification), which is exactly why it can
  genuinely flip run-to-run on the same code (DEC-064's local-LLM non-determinism; F69/F73/F78).
  An entry whose `expires_at` has passed fails the gate with the exact reason
  `quarantine-expired` — the underlying item/turn blocks again until the real cause is fixed or
  the orchestrator renews the entry with fresh evidence; it is never silently extended.
  **`quarantine-empties-metric` (exam-quarantine-fix, DA finding 1):** `load_quarantine`
  validates each entry independently, so nothing stops several individually-valid entries from
  together naming every item/turn that feeds one metric. For every metric **this gate actually
  floor-checks today** (`rag_app.eval.gate._V1_DENOMINATOR_COUNTERS`/`_V2_DENOMINATOR_COUNTERS`
  — softened wording, DA-exam-quarantine-fix finding 5/DEBT-081(a): not yet a blanket guarantee
  over every member of `QUARANTINABLE_METRICS`, only the ones wired into `_METRIC_KEYS`/
  `_V2_METRIC_KEYS`), if quarantine filtering would leave that metric's own denominator at 0
  when it was non-zero unfiltered, `_check`/`_check_v2` fail the gate with this exact token
  instead of letting it fall through to `_ratio`'s "no penalty for an empty category" 1.0
  default — a quarantine must never turn a metric into a vacuous PASS. A module-level assertion
  in `gate.py` fails at import time if a future block ever adds a QUARANTINABLE metric to
  `_V2_METRIC_KEYS` without also giving it a `_V2_DENOMINATOR_COUNTERS` entry, so this gap
  cannot reopen silently.
  **`quarantine-duplicate` (exam-quarantine-fix, DA finding 2):** a second entry for an
  already-present `(id, metric)` pair is rejected by `load_quarantine` itself, before the
  stack check — two staggered entries could otherwise informally extend a quarantine past its
  own 7-day ceiling without ever appearing as one renewal; extend an existing entry in place
  (fresh evidence, a new `expires_at`) instead of adding a second one.
- **Exam-environment manifest + `exam-env` gate step (T15.17.2, block exam-v2-gate, DEC-090
  D2).** `eval/exam_env.toml` names the one model build (`rag_app.config.Settings.llm_model`
  — answer, judge and router all share it), the Ollama engine/parallelism, and the sampling
  temperature the blocking exam is FIXED for; `rag_app.eval.exam_env.load_exam_env` sanity-
  checks the file itself (engine supported, `num_parallel == 1`, `temperature == 0.0`), and
  `check_exam_env` compares the live Ollama server's digest for that model against the
  manifest's recorded one. The gate step `exam-env` (`scripts/gate.sh`, runs right before
  `eval`/`latency` in `--full`) fails the gate on either kind of mismatch **before a single
  exam question is asked** — a changed model digest or an edited-away-from-1 `num_parallel`
  never silently reaches the exam itself. `step_eval`/`step_latency` keep their own
  `require_ollama_num_parallel` call too (belt-and-suspenders for `--only eval`/`--only
  latency` alone, without `exam-env`). `tools/ops/resume.sh` (private, orchestrator-owned)
  reads `[ollama].engine`/`[ollama].num_parallel` from this same file when (re)starting
  Ollama. Self-reported boundary (DEBT-081(c)): the per-process random canary token embedded
  in the answer system prompt (`guardrails.canary_system_suffix`) means "fixed manifest ⇒
  byte-identical answer" only holds WITHIN one process, never ACROSS two `gate.sh`
  invocations — documented, by design NOT fixed (the canary must stay random for leak
  detection); see the ADR.
- **Deterministic exam checks, P3 (T15.17.3, block exam-v2-gate, closes DEBT-066).**
  `rag_app.eval.deterministic.check_item` runs three rule-based, LLM-free checks on every
  answerable, non-abstained item/turn: citation-only-or-empty (the SAME rule the F70 retry/
  abstain guard already applies, reused here as an INDEPENDENT gate-level check that never
  trusts the generation pipeline's own abstention decision), citation-invalid (a cited `[n]`
  outside the retrieved context's own range), and missing-required-fact (an item's own
  `required_facts`). These never call an LLM, so they are never quarantinable
  (`NEVER_QUARANTINABLE_METRICS` names them explicitly) and fail on every run, identically —
  a bare `"[1]"` answer fails 3/3 runs, by construction.
- **`required_facts` wired into the golden sets (T15.17.7, block exam-v2-facts).**
  `eval/golden_set.jsonl`/`eval/golden_set_v2.jsonl` name, per item/turn, the codes/terms a
  correct non-abstained answer MUST contain — filled only where a fact is confirmed
  unambiguous AND stable by a real `--only eval` run's own per-item artefacts, never hard-coded
  in code, and left unset on every item whose correct wording legitimately varies. The OWASP
  rank code (`A01`/`A03`/`A05`) was the first candidate tried and was found WRONG by a real
  run (the model paraphrases the rank in words, never the bare code) — reverted before being
  committed; the 3 facts that shipped (`sqli-prepared`/`typo-preparde-statements` →
  `"prepared statements"`, `oscmd-defend` → `"built-in library functions"`) were each
  confirmed present, verbatim, in two independent real runs. `check_required_facts` matches on
  a normalised form (case-fold + strip diacritics + collapse whitespace) on both sides —
  robust to how the SAME fact happens to be rendered, never to a genuinely missing one.
- **Per-item exam artefacts (T15.17.4, block exam-v2-gate; pruned since T15.17.7,
  block exam-v2-facts).** Every `eval` run writes one self-sufficient JSON file per golden-set
  v1 item / v2 turn under `eval/artefacts/` (git-ignored, overwritten every run): question,
  ground truth, retrieved docs, the raw answer text, every score/judge verdict already
  computed, the P3 deterministic-check result, and an `env_hash` fingerprint of the
  exam-environment manifest. A failed item can be diagnosed from its own file alone, without
  re-running anything. 16-T (Langfuse) is unchanged by this (DEC-090 D4 = A) —
  `exam_run_id`/`exam_env_hash` are metadata attributes for whenever that lands, not a
  dependency of this block. **DA-exam-v2-gate-1 (T15.17.7):** before writing this run's own
  files, `gate.main()` deletes any file in `eval/artefacts/` that is not one of this run's own
  expected filenames (computed from the golden-set definitions themselves) — a file for an id
  removed/renamed from the golden set is gone after the very next run, instead of
  accumulating in the directory forever.
- **Abstention reason codes, a FOURTH P3 check (T15.19.3, block abstain-contract, gap G-b,
  DEC-092/118).** `rag_app.abstention` defines five codes (`no_chunks`, `below_threshold`,
  `contradictory_evidence`, `unsupported_claim`, `loop_limit` — see
  `docs/ABSTENTION_CONTRACT.md` for the full contract); every real abstention branch in
  `rag_app.generation` attaches the matching one to `Answer.abstention_reason` (`None` for a
  pre-retrieval security refusal — jailbreak/canary/output-guard — which is a different kind of
  thing, outside this contract). `rag_app.eval.deterministic.check_abstention_reason` is the
  fourth rule-based check: an item/turn whose fixture names an `expected_abstention_reason`
  must get exactly that code, and an abstention with no code at all is always a failure, never
  accepted just because the answer happens to be abstained — likewise never quarantinable.
  `loop_limit` is dormant: no code produces it yet (T17.1.2/T20.2.1 land later), stated plainly
  rather than left as a silent gap.
- **Phase 10 (cloud, HISTORICAL — Azure frozen DEC-091, CD removed from `next`/`main` DEC-098,
  `docs/adr/adr_azure_freeze.md`)** — the deployed Azure URL responded to a health check —
  automated from 11b (block D): CD's `deploy` job polled the frontend's `/` and, since 12b
  (DEC-005/T12.5.6: the backend has no public URL to poll directly once ingress goes internal,
  T12.6b.5), the backend's health THROUGH the frontend's own `/api/health` BFF route — over the
  frontend's public ingress URL with a bounded timeout, after the apps were updated, and failed
  the run if either never came up (`scripts/cd/health_check.sh`, now on the `azure` branch
  only); the eval gate ran and passed **before** the Azure deploy step (not just before the
  GHCR push) — the pre-push gate blocks the very push that triggers CD, and (from Phase 11a) CD
  ran only after CI succeeded on `main` and deployed only a SHA carrying `secrag/gate-full`
  (below); Azure credentials/secrets were supplied via OIDC federated credentials and Container
  Apps secrets, never committed (this extends norm #2, it is not a new mechanism). This whole
  pipeline exists only on the read-only `azure` branch now, not on `next`/`main`. Note: norm #1
  (**WSL2**) governs where the code is *written and tested* — it does **not** conflict with a
  container that *runs in production* on Azure.
- **Phase 11+ (gate hygiene, X5)** — `--full` runs only in the isolated gate project; every
  sub-phase closes with `--full` or `--only <the steps it adds>`; target `--full` ≤ 30 min.
- **Phase 12+ (threat catalogue, T12.0.4/T12.0.5)** — every vulnerability-catalogue entry in
  [`docs/security/THREAT_MODEL.md`](security/THREAT_MODEL.md) carries a status (`mitigated` /
  `planned` / `accepted`), a defence difficulty, an attack level, an assigned phase and a test
  ID; a row missing a phase or test ID fails; a `mitigated` row's test ID must resolve to a
  real, tracked test. Enforced by the gate step `threat-catalogue`
  (`rag_app.devtools.threat_catalogue`). A new route, store or trust boundary added by a later
  phase either closes an existing catalogue entry (test ID filled in, status flipped to
  `mitigated`) or adds a new one.
- **Phase 12a+ (security suite, T12.1.0)** — `backend/tests/security/` (sessions, cookie
  auth, and from 12a-C/12.2 CSRF, the route walker, security headers) is marked `db` **and**
  `security`; the second marker runs it as its own gate step/CI step, **never** inside
  `db-tests`/the "Pytest (DB tests …)" CI step too (a marker/path split keeps each test
  collected exactly once across `pytest`/`db-tests`/`security-suite` locally and across the
  matching CI steps). Enforced by the gate step `security-suite` (needs the gate DB, in
  `--full`, not `--fast`).
- **Phase 12a+ (security headers + CSP, T12.2.1/T12.2.2/T12.2.3)** — every frontend response
  carries HSTS (no `preload`), `X-Content-Type-Options`, `Referrer-Policy`,
  `Permissions-Policy` and a per-request nonce CSP; every API response carries
  `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy: frame-ancestors
  'none'`, `Cache-Control: no-store`; `/docs`/`/redoc`/`/openapi.json` only with `ENV=dev`;
  CORS narrowed in 12a to exactly what the pre-BFF frontend needed, **removed entirely in
  12b** (T12.5.3 — the BFF-based frontend never triggers a browser CORS preflight at all).
  `CSP_MODE` (`frontend/lib/csp.ts`) is a single switch: `"report-only"` until the
  `security-headers` gate step (Playwright walk) proves zero violations, then `"enforce"` —
  only the latter satisfies T12.2.3's own Done-when. Enforced by the gate steps
  `security-headers` and `zap-baseline` (both need the gate DB + a running native
  frontend/backend, `--full` only, never CI — DEBT-029 keeps the 5 required job names
  pinned) and the backend's own `pytest` step (`/docs` gating, CORS, headers — no browser
  needed for that half).
- **Phase 12b (route walker, T12.5.2)** — every route the backend serves declares, directly
  or transitively, an auth dependency (`get_current_user`), a **permission**
  (`rag_app.authz`, never a role string) and a rate limit, or is on a closed,
  named-route-by-route public allow-list — never a wildcard/prefix match, so a new route
  starts "undeclared" until someone adds it on purpose. Enforced by
  `backend/tests/security/test_route_walker.py` (`security-suite` gate step), which also
  proves the rule itself has teeth against two toy routes (undeclared entirely; auth
  declared but permission/rate limit missing).
- **Phase 12b (no TOCTOU, X10, user idea 2026-11-09, DEC-023)** — a decision that depends on
  a database row's state is never a SELECT to check it followed by a separate UPDATE; it is
  one atomic statement (`UPDATE … WHERE <condition> RETURNING`, an `INSERT … ON CONFLICT …
  DO UPDATE`, or `SELECT … FOR UPDATE` in the same transaction). Each such mitigation states
  how it complies and has BOTH a genuine multi-thread concurrency test (proves single-use/no
  lost update under real contention, not just two sequential HTTP calls) and a deterministic
  structural test (inspects the function's own source for exactly one `session.execute(...)`
  call, no prior `select`/`session.query`/`session.get`) — the concurrency test alone can be
  too unlikely to catch a regression to the old SELECT-then-UPDATE shape (REC-04's own
  measurement: ~3.3% failure rate over 30 runs). `docs/security/THREAT_MODEL.md` §5.5 carries
  the design note and every template (REC-04 through REC-07).
- **Phase 12b (cheap staging for migrations, X11, user idea 2026-11-09, DEC-023)** — before
  any promotion that ships a migration: restore the latest Azure backup into a throw-away
  local Postgres (the gate project, never the development database), run the new migration
  **and** its `downgrade` round trip, then an app smoke against the restored copy, then
  destroy it. No Azure staging environment (cost). Evidence goes into the promotion's own
  private status record — there is no public automated gate step for this (it runs once,
  by hand, right before a promotion that ships a migration).
- **Phase 12b (exposed-files check, T12.5.7, DEC-023)** — the frontend's public URL never
  serves `/.git/HEAD`, `/.git/config`, `/.env`, `/.env.local`, a `.next/` server file, a
  `*.map` source map, `/backend/` or `/docker-compose.yml` with real content (a 200 is the
  only failure; anything else, including a connection-level failure, passes).
  `scripts/azure/exposed_files_check.sh` is the reusable probe (used at the Azure smoke,
  T12.6b.6, and locally against any running frontend); its own pass/fail logic is proven by
  `backend/tests/security/test_exposed_files.py` against a throwaway HTTP server, and the
  backend's own lack of static file serving is checked unconditionally in the same file.
  Enforced by the `security-suite` gate step.
- **Phase 13+ (feature registry DoD rule, T13.5.1)** — a feature added from 13-E onward
  must have: a registry entry (`rag_app.features.REGISTRY`); a probe (a `health_probe`
  answering `≤ 2 s` with or without a live stack, or a `quality_probes` entry when only a
  live DB/Ollama can meaningfully exercise it); at least one Prometheus metric
  (`entry.metrics`, cross-checked to really exist against the live registry); and, if the
  feature is actually catalogued in [`THREAT_MODEL.md`](security/THREAT_MODEL.md), a
  matching `defence_probes` id. The probe + metric half is structural and enforced by
  `rag_app.features.check_dod_compliance` (`registry` gate step); every entry that predates
  the rule is an explicit, reviewed exception in `_DOD_GRANDFATHERED_IDS`, never a silent
  gap. The "defence probe if catalogued" half is a review judgment call (no reliable,
  generic way to tell "should be catalogued but isn't" apart from "genuinely has no
  security-relevant behaviour"). Every metric label name is also checked against a
  reviewed allow-list (`rag_app.metrics.SAFE_METRIC_LABELS`,
  `rag_app.metrics.check_no_pii_labels`) so a new metric with a PII-shaped label (a user id,
  e-mail, IP or free text) fails automatically, not only when someone remembers to add a
  dedicated per-metric test. Enforced by the `registry` gate step + `pytest`
  (`test_features.py`, `test_metrics.py`).
- **Phase 11+ (migrations: expand/contract, T11.2.7)** — every migration is **expand-only**:
  it adds tables, columns, indexes, grants or relaxes a constraint (`DROP NOT NULL`), so the
  image that is still running (and the previous image in a rollback) keeps working on the
  migrated schema. A **destructive** change — drop/rename a column or table, `SET NOT NULL`,
  a narrower type, a new constraint existing rows may violate — is split: (1) *expand* in one
  release (new column/table, the code writes both or reads the new one with a fallback,
  backfill), (2) *contract* in a **later** promotion, once no deployed image reads the old
  shape. Migrations run **before** the apps (compose `migrate` one-shot; the Azure migration
  Job started by CD), never at container start. A downgrade is only guaranteed on a database
  without data for that migration and may refuse (0005 refuses while erased users exist); it
  is **never a rollback path** — roll back images instead. Each migration that grants checks
  that its roles exist and its `downgrade` revokes (internal migration map, X4).
  Applies from 0005; rationale in the
  [ADR phase 11](adr/adr_phase11_stability.md#decisions) (decision 3).
- **Promotion evidence (Phase 11+, D-2026-09-27-7 a)** — the pre-push hook can be bypassed
  (`--no-verify`, a lost exec bit, an unset `core.hooksPath`), so a promotion to `main`
  (internal checklist) needs the **`--full` PASS log for the exact SHA pushed**: the
  gate's summary prints `total … @ <full SHA>` and `GATE: PASS`; the log is attached to the
  phase report / PR. `scripts/gate.sh` writes every real run's full output to a file under
  `~/secrag-gate-logs` (override with `GATE_LOG_DIR`; T11c.E1) — never under `/tmp`, which is
  `tmpfs` in WSL2 and is wiped on a WSL stop, which would otherwise lose exactly this
  evidence. CI's `cheap-checks` job (`name:` is a required status check context in the
  `main-ci` ruleset — never renamed without updating the ruleset first) is the server-side
  backstop for the cheap steps, git modes through adr-links, **plus `private-names`** (added
  in T11c.E3 without renaming the job). **Right after the promotion
  push** (DA-C-4), check locally that the status really exists for the pushed SHA:
  `bash scripts/cd/gate_status.sh verify <sha> --wait 300 --creator <owner>` → `deploy
  allowed`. **(DEC-098, 2026-12-10)** `cd.yml` and the rest of
  the Azure-only CD code were removed from `next`/`main`, not just gated, so nothing
  automated used to enforce this before a promotion — it was a convention the orchestrator
  ran by hand. That gap is now closed on both ends: **`.githooks/pre-push` never skips the
  `--full` gate on a push to `refs/heads/main`** just because the SHA is already known on a
  remote ref (every promotion SHA is, via `origin/next`) — it skips only when
  `scripts/cd/gate_status.sh verify <sha>` already confirms a success status for that exact
  SHA; and the **`main-ci` ruleset itself requires the `secrag/gate-full` context**
  (`scripts/github/apply_governance.sh`), so GitHub refuses the merge even if the local hook
  were bypassed. `scripts/cd/gate_status.sh` itself stayed (`scripts/gate.sh` still calls it,
  via `gate_publish.sh`, on every real `--full` run, on any target). The same hook also
  enforces the two promotion-evidence rules below before any push to `refs/heads/main`: it
  refuses the push unless `scripts/gate.sh --timing-check <sha>` succeeds for that exact SHA
  (**"Timing-lane PASS before a push to `main`"**), and it always invokes the `--full` gate
  itself with `--no-cache` explicit (**"Heavy-step cache never reused before a push to
  `main`..."**) — neither rule is left as a convention the person promoting has to remember to
  run by hand. **Recovery** when the status is missing (the detached background publisher
  was killed outright — a machine sleep, a Docker Desktop/WSL restart, a reboot — between its
  "waiting" log line and ever posting or timing out, 11b block D; see
  `.git/secrag-gate/publish-status.log`): after a `--full` PASS for that SHA,
  `bash scripts/cd/gate_status.sh publish <sha>`. The NEXT `--full` run that publishes for a
  later SHA also checks for exactly this: a dead, still-unresolved prior "waiting" entry
  surfaces as a `WARNING` in that run's own output (not only in the log).
- **Rollback block before the merge (Phase 11+)** — every promotion that changes Azure has a
  written rollback block, reviewed by the owner **before** the merge: the previous image
  digests and the exact commands, the trigger, what is kept and what is deleted, and the
  accepted short-window effects. CD never rolls back; a migration's downgrade is never the
  rollback path. 11a's is in the
  [ADR phase 11 — Rollback](adr/adr_phase11_stability.md#rollback).
- **Gate status, enforced again (Phase 11+, D-2026-09-27-7 b; DEC-098, 2026-12-10)** — a
  `--full` PASS on a clean tree publishes the GitHub commit status
  **`secrag/gate-full` = success for exactly that SHA**
  (`scripts/cd/gate_status.sh`, via `gh`) exactly as before. Historically, CD's
  `gate-status` job and the `deploy` job themselves refused a SHA whose newest
  `secrag/gate-full` status was missing, not `success`, or not posted by the repository owner
  (`vars.GATE_STATUS_CREATOR` overrides) — that automatic refusal went away with `cd.yml`
  (removed with the rest of the Azure-only CD code; the pipeline that still enforces it that
  way lives only on the read-only `azure` branch), and for a while this was a convention the
  orchestrator ran by hand with no automated check at all. Two independent checks now replace
  it: the `main-ci` ruleset requires the `secrag/gate-full` context before `main` accepts a
  push, and `.githooks/pre-push` itself never lets a push to `refs/heads/main` skip the
  `--full` gate without that exact-SHA status already verified. Under the pre-push hook the
  commit is not on GitHub yet, so a detached publisher posts the status once the push lands
  (log: `.git/secrag-gate/publish-status.log`). A dirty tree (at start or end), a HEAD that
  moved during the run, a missing `gh` or `SECRAG_GATE_PUBLISH=0` → no status (said in the
  gate output). By hand, after a `--full` PASS on a pushed SHA:
  `bash scripts/cd/gate_status.sh publish <sha>`. A status can still be posted without
  running the gate — that is a deliberate act, not an accident (accepted in D-7).
- **Timing-lane PASS before a push to `main`** — `erasure-scale`/`latency`
  (`--timing`, above) are checked separately from `--full`'s own gate status:
  `scripts/gate.sh --timing-check <sha>` must succeed for the SHA being pushed. An
  absent, `FAIL`, or `INCONCLUSIVE` last result, or a recorded `PASS` on a commit that is not
  an ancestor of the one being pushed, all FAIL — a red or missing timing lane blocks `main`
  regardless of what `--full`/CI say. `.githooks/pre-push` enforces this itself for every push
  to `refs/heads/main` (not only a convention run by hand before promoting): it refuses the
  push with the helper's own message when `--timing-check` fails, before the gate itself ever
  runs. On red, bisect the merge trains landed since the last green `--timing` run to find the
  regression. **`~/.cache/secrag/timing-lane.state` is also a self-attested, non-cryptographic
  local marker**, the same trust model as `.gate/k8s-pass` above — nothing stops a developer
  from hand-editing a false `PASS`/`sha` line into it. Unlike `.gate/k8s-pass`, which CI
  backstops with an independent job, this marker has **no CI backstop at all**: the `--timing`
  lane's own steps (`erasure-scale`/`latency`) are deliberately excluded from CI as
  load-sensitive. Accepted as the same residual risk, for the same solo-dev workflow.
- **Heavy-step cache never reused before a push to `main` or at a phase close** — a merge
  train opts into `--cache` (below), which can skip a heavy step whose own declared
  fingerprint has not changed. The promotion/phase-close check is always `scripts/gate.sh
  --full --no-cache`: every heavy step runs for real that time, so a promoted SHA is never
  vouched for only on a reused result. `.githooks/pre-push` passes `--no-cache` explicitly on
  every `--full` run it triggers for a push to `refs/heads/main`, rather than relying on the
  cache being off by default. If a step still fails there after being reused earlier
  in a train, its fingerprint missed a file that actually matters — fix the fingerprint
  (`scripts/gate_cache.py`) and record it as a process failure, not a one-off.
- **Phase 15+ (untrusted-data wrapping, T15.4.1)** — any new piece of text a prompt sends to
  an LLM that did not come from our own fixed system-prompt constants (a retrieved chunk, a
  conversation summary/last turn, the user's own message, a corpus-derived hint) is wrapped
  with `rag_app.guardrails.wrap_untrusted(label, text)` (or the equivalent delimited,
  escaped pattern it formalises — `assistant.router`/`assistant.memory` predate this helper
  and already follow the same shape) before it reaches a chat message, never concatenated
  into the system prompt or left bare in the user turn. Enforced by review (no automated
  check scans for a missing wrap — a generic AST check would need to tell "our own text" from
  "untrusted text" which this rule itself defines); every existing call site is covered by a
  test asserting the wrapped shape (`test_guardrails.py`, `test_build_messages_wraps_the_
  context_and_question_as_untrusted_data`, `test_assistant_router.py`, `test_assistant_
  memory.py`).

## Gate modes

| Mode | When | What |
|---|---|---|
| `--fast` (default) | pre-push on phase branches | every step marked `-` below; no stack needed |
| `--full` | the promotion candidate (the train tip), before a PR is ready | fast + stack steps in the gate project: up → roles → migrate → seed → steps → `down -v`. A missing tool or an unreachable stack **fails** (never skips). A PASS on a clean tree publishes `secrag/gate-full` for the SHA (see above). The pre-push to `main` itself re-runs this unless the exact-SHA `secrag/gate-full` status is already verified for the pushed SHA; `main-ci` also requires that status |
| `--only a,b` | closing a sub-phase, debugging, CI `cheap-checks` | just the named steps (the gate project is started only if one needs it). A missing tool **fails**, as in `--full` — a step that was asked for never passes without running |
| `--make-seed` | once per alembic head, and whenever the corpus (`data/chunks/chunks.jsonl`) or the embedding model build (Ollama digest) changes | builds the git-ignored seed in the gate project, under **its own alembic head's directory** `.gate/seeds/<alembic_head>/seed.dump` (documents + chunks, embedded with Ollama); `seed.meta` alongside it records corpus hash, `embed_model` digest and `alembic_head`, and `eval`/`latency`/`e2e` fail on any mismatch. `.gate/` is shared across every worktree of the repo (F31, 2026-11-25): one seed PER HEAD means a branch on migration head A never sees — or clobbers — another worktree's seed for head B; the DB-up/migrate step always resolves the seed by its OWN current head, never a hardcoded path. A pre-F31 tree's legacy top-level `.gate/seed.dump`/`seed.meta` is still used as a fallback as long as its recorded `alembic_head` matches; `--make-seed` never writes there again |
| `--k8s` (T16.1.8) | local-only, after `deploy/k8s/**`/probe/scaling changes, before pushing them | `k8s-chaos`, `k8s-autoscale`, `k8s-policies`, `k8s-restart-check`, `k8s-eval` against an **already-running** k3d cluster (`scripts/k8s/cluster-up.sh`) — this mode never brings one up or tears one down itself. A step whose real prerequisite does not exist yet in this codebase (KEDA/16-D, Kyverno/16-E, no scripted app-image build+push step yet) is an explicit **SKIP with a named reason**, never a fake PASS. A PASS writes `.gate/k8s-pass` (exact SHA) — see "pre-push `--k8s` scoping" below. **`.gate/k8s-pass` is a self-attested, non-cryptographic local marker** (DA-16-C-2), the same trust model as every other git-ignored `.gate/` state file in this repo — nothing stops a developer from hand-writing a false PASS for the SHA they are about to push. The exact-SHA match (`scripts/gate.sh`, `.githooks/pre-push`) only prevents *stale* reuse across commits, not forgery. Accepted as a residual risk for this solo-dev workflow, backstopped by CI's own `k8s-manifests-kind` job (a real kind cluster + Kyverno Audit, independent of this marker) and by 16-F's exact-SHA `--k8s` run at the promotion SHA |
| `--final` (T15.10.6, DEC-076) | before Phase 22's freeze only | same steps as `--full`, PLUS: the `dormant` step additionally requires **zero** `rag_app.features.REGISTRY` entries with `stage == "dormant"` — the "every feature has actually launched" promotion gate. Sets `GATE_FINAL=1` for `step_dormant`'s own `--final` check (`scripts/gate/dormant_check.sh --final`); every other step is unaffected. A dormant feature still on the branch fails this mode (never `--full`, which only warns on an overdue `launch_target`) |
| `--list` | — | step names, stack needs and budgets (plus the separate `--k8s` step table) |
| `--timing` | once the machine is idle, at least nightly, and always before a push to `main` | runs ONLY the "timing" step class (`erasure-scale`, `latency` — the two steps whose own pass/fail assertion is a wall-clock threshold, so a busy machine can false-FAIL a correct commit). Refuses to start (clear message, non-zero exit) if the 1-min load average is above `GATE_TIMING_MAX_LOAD` (default 4, configurable); aborts the rest of the run as `GATE: INCONCLUSIVE` (exit code 4 — never a PASS) if the load rises past that threshold between steps. Records the result (commit, `PASS`/`FAIL`/`INCONCLUSIVE`, timestamp) under `~/.cache/secrag/timing-lane.state` |
| `--full --no-timing` | merge trains | same as `--full` minus the timing step class — the train runs the timing lane separately instead of repeating a 1 h+ `--full` over a false, load-caused FAIL. Plain `--full` is unchanged and still runs every step, timing included |
| `--timing-status` / `--timing-check <commit-ish>` | — | prints the last recorded `--timing` result / fails (non-zero) unless that result is a `PASS` whose commit is an ancestor of (or equal to) the one given — absent state FAILs. The push-to-`main` gate requires this to pass for the commit being promoted |
| `... --cache` | merge trains | OFF by default. A named heavy step (`eval`, `zap-baseline`, `security-headers`, `restart-check`, `backup-drill`, `sandbox-image`, the live `--k8s` steps) whose own declared file fingerprint did not change since the last recorded PASS for this tree reuses that PASS ("`PASS (reused from <sha>)`") instead of running again; a `FAIL` is never reused. `--full`/`--final` with `--cache` also run only `ci-parity`, never the duplicate `pytest` step (same test suite, run twice otherwise) — a developer's own `--fast` is unaffected |
| `... --no-cache` | mandatory before `main`/a phase close | always wins over `--cache`, even passed together: every heavy step runs for real and `pytest` is never dropped |

Steps and time budgets (a step that exceeds its budget is killed and fails):

| Step | Stack | Budget | Step | Stack | Budget |
|---|---|---|---|---|---|
| `environment` | - | 10 s | `gitleaks` | - | 180 s |
| `secrets` | - | 10 s | `shellcheck` | - | 60 s |
| `git-modes` | - | 10 s | `schema-check` | - | 30 s |
| `pinned-deps` | - | 10 s | `adr-links` | - | 30 s |
| `venv` | - | 10 s | `frontend` | - | 600 s |
| `ruff-lint` | - | 60 s | `dependency-audit` | - | 240 s |
| `ruff-format` | - | 60 s | `db-tests` | gate DB | 300 s |
| `mypy` | - | 240 s | `eval` | gate DB + seed + Ollama | 1200 s |
| `pytest` | - | 300 s | `migrations-roundtrip` | gate DB | 180 s |
| `private-names` | - | 30 s | `backup-drill` | gate DB | 300 s |
| `threat-catalogue` | - | 30 s | `erasure-scale` | gate DB | 600 s |
| `registry` | - | 60 s | `security-suite` | gate DB | 180 s |
| `manifests` | - | 90 s | `restart-check` | own throwaway projects | 900 s |
| `parity` | - | 30 s | `latency` | gate DB + seed + Ollama | 900 s |
| `workflow-lint` | - | 60 s | `e2e` | gate DB + seed + Ollama | 600 s |
| | | | `security-headers` | gate DB | 300 s |
| | | | `zap-baseline` | gate DB | 600 s |
| | | | `email-e2e` | gate DB | 180 s |
| `docker-prod-static` | - | 20 s | `docker-prod` | own throwaway projects | 900 s |
| | | | `sandbox-image` | own throwaway image/container | 300 s |

`--k8s`-only steps (T16.1.8, separate table — never part of `--fast`/`--full`/`--only`'s own count):

| Step | Budget | Step | Budget |
|---|---|---|---|
| `k8s-chaos` | 300 s | `k8s-restart-check` | 10 s (SKIP today) |
| `k8s-autoscale` | 10 s (SKIP today) | `k8s-eval` | 10 s (SKIP today) |
| `k8s-policies` | 10 s (SKIP today) | | |

`manifests` (T16.1.7, fast tier + CI's `cheap-checks` job): `kustomize build` of both overlays
(`--load-restrictor LoadRestrictionsNone` — the roles Job's `configMapGenerator` reads
`db/roles.sql` from outside `deploy/k8s/**` by design, DEC-051) + `kubeconform -strict` against
the schemas vendored under `deploy/k8s/schemas/` (no network at run time; see that directory's
README.md) + `kube-linter lint --config deploy/k8s/.kube-linter.yaml` (every
finding fails except the two project-wide, dated exceptions that file documents — no image
under `deploy/k8s/**` sets a non-root user or a read-only root filesystem yet, T16.4.2/16-E
fixes both together) + the T16.1.2 "aks overlay carries no dev-only flag" assertion.
Delegates to `scripts/k8s/smoke-16-1.sh` so a developer's shell and the gate see the
identical result. CI's own `k8s-manifests-kind` job (not part of `cheap-checks`, not one of
the 5 required status checks) goes further on a free GitHub-hosted runner: a real `kind`
cluster, Kyverno installed (pinned chart), this repo's own image-signature `ClusterPolicy`
(`deploy/k8s/policies/verify-image-signatures.yaml`, Audit mode, P16-D1/TF33) applied for
real, and the local overlay rendered with the backend/frontend images substituted for a
tiny always-pullable stub (`registry.k8s.io/pause`, probes/Secret references stripped for
that substitution only) — proving the manifest SHAPE survives a real API server (a schema-
valid, lint-clean manifest can still be rejected by real admission: wrong selector, a
cross-reference to a Secret/ConfigMap key that does not exist) without needing CNPG/Sealed
Secrets/Envoy Gateway or the real, torch-heavy application images (those stay `--k8s`'s own
job, locally). The job's last step proves Kyverno is actually evaluating admission by
creating a throwaway pod whose image matches the policy's own pattern: Audit mode admits it
(never blocks) but both the admission response (`Warning:` naming the policy) and a real
`PolicyReport` (`FAIL` count ≥ 1) must show it was evaluated — self-reported finding from
building this: Kyverno 3.10.0/v1.20 removed admission of the legacy `kyverno.io/v1
ClusterPolicy` type entirely (pinned to 3.9.2 instead; the CEL-based
`policies.kyverno.io/ImageValidatingPolicy` replacement is real future work for 16-E, out of
this row's scope), and `validationFailureAction: Audit` itself requires `mutateDigest:
false` on the `verifyImages` rule or Kyverno's own policy-validating webhook rejects the
policy before it is ever active.

`parity` (T15.10.2, X12 dual/three-target parity rule, DEC-073; fast tier): the gate's own X12
check, `scripts/gate/parity.sh`, in three parts — (1) every `FeatureEntry` setting
`azure_only`/`local_only`/`k8s_only` (`backend/src/rag_app/features.py`) has a matching row in
`docs/DEPLOYMENT_TARGETS.md`'s "Justified exceptions" table (`rag_app.features.
check_target_exceptions_documented`; FAILS on an unlisted flag — this part's own Done-when);
(2) every setting named in that doc's "Settings matrix" table is a real setting (found in
`.env.example`, `docker-compose.yml` or the k8s `ConfigMap`s) and no row is left `TBD`; (3) a
lightweight render smoke for `docker-compose.yml` (`docker compose config`, throwaway secrets —
same pattern as `scripts/restart_check.sh`) and the local k8s overlay (`kustomize build`,
same `--load-restrictor` flag as `manifests` above) — cheaper than `manifests`' own
kubeconform/kube-linter pass, not a replacement for it.

`workflow-lint` (T15.12.2, fast tier + CI's `cheap-checks` job): `actionlint` (syntax/
semantics + its own `shellcheck` integration on every `run:` step, config at
`.github/actionlint.yaml`) and `zizmor` (GitHub Actions-specific security audit — unpinned
action references, excessive `permissions:`, credential persistence past checkout,
template/expression injection) over every file in `.github/workflows/`. `actionlint` is
installed by `scripts/prereqs/install.sh actionlint` (pinned, checksum-verified, same
pattern as `shellcheck`/`jq`/`gh`); `zizmor` is pinned in `backend/requirements-dev.txt` (a
PyPI wheel, no separate binary) and runs from the gate's own venv. Both must be clean, or a
remaining `zizmor` finding carries an inline `# zizmor: ignore[rule] <reason>` comment —
never a silent, repo-wide suppression in `zizmor.yml`. `cd.yml`/`demo-guard.yml` (Azure-only)
were removed from `next` by AZ-freeze-fix (DEC-098) before this step existed; they are
hardened separately on the read-only `azure` branch, which this step never reads.

`--k8s` steps (T16.1.8): `k8s-chaos` is the one implemented check today — applies the local
overlay via `scripts/k8s/deploy-local.sh` with short per-stage timeouts (`APPLY_FOUNDATION`,
which includes Valkey, happens before CNPG/roles/migrate, so it is already applied by the
time `deploy-local.sh` fail-closes on the still-placeholder jobs/backend/frontend images —
expected, any OTHER exit code before `APPLY_FOUNDATION` is a real failure), then kills the
Valkey pod and proves Kubernetes recreates it and the Service's Endpoints come back, without
relying on KEDA/Kyverno/real app images. `k8s-autoscale` (KEDA `ScaledObject`s, TF37) and
`k8s-policies` (Kyverno `ClusterPolicy`s, P16-D1) are an explicit, named SKIP until blocks
16-D/16-E install their respective controller; `k8s-restart-check`/`k8s-eval` are an
explicit, named SKIP today because no scripted backend/frontend/jobs image build+push step
exists yet (self-reported boundary, 16-B-fix) — there is no real backend to exercise them
against in-cluster. None of these ever manage the k3d cluster's own lifecycle (bring-up/
tear-down stays the operator's explicit, separate step, for RAM reasons when a concurrent
block's `--full` needs the same Docker Desktop budget).

**CNPG replica self-heal.** A repeated failover drill can leave one CNPG replica unable to
resync with `pg_rewind` (seen live: its postgres container keeps restarting and its logs show
pg_rewind's own "could not find common ancestor" failure) — left alone, that failure recurs
across every later `--k8s` run, not just the drill that caused it, since `pg_rewind` can never
repair it on its own. Both `deploy-local.sh`'s `CNPG_HEALTHY` wait and `k8s-chaos`'s pre-drill
wait detect that specific signature (restart count **and** the log message — never just "a
restart happened") on a non-primary pod and re-clone it (delete its pod + PVC, forcing CNPG to
rebuild it from the primary) **once**; anything else — no diverged replica found, the signature
matching the current primary instead, or the re-clone itself failing — fails closed exactly as
before. The primary is identified only from the Cluster's own `status.currentPrimary` and is
never a heal candidate, even if it happens to be the pod with the most restarts.

**Pre-push `--k8s` scoping (T16.1.8; `^scripts/k8s/`/`^backend/tests/test_k8s_` added
DEBT-083, block `gate-nodemods`).** `.githooks/pre-push` additionally requires a
*recorded* `scripts/gate.sh --k8s` PASS (`.gate/k8s-pass`, exact pushed SHA, same evidence
shape as the `--full`/`secrag/gate-full` promotion evidence) whenever the pushed **diff**
touches `deploy/k8s/**`, `scripts/k8s/**` (the cluster lifecycle/deploy scripts themselves —
`k8s-roles-fix` DA finding 4: a push changing only `scripts/k8s/deploy-local.sh` was not
flagged at all before this), a `backend/tests/test_k8s_*.py` file (the suite that exercises
those scripts/manifests), a probe implementation (`backend/src/rag_app/api/app.py`,
`frontend/app/api/health/**`) or a scaling path (`backend/src/rag_app/rate_limit.py`) — never
by branch name, so a push on an unrelated branch that happens to touch none of these paths is
never blocked by this (the exact lesson from an earlier cross-branch scoping mistake with
gitleaks). This never runs k3d inside the pre-push worktree itself (RAM/lock reasons above);
it only checks the marker exists and names the exact SHA, failing the push with the command
to run otherwise. This is a presence/SHA check only, not a cryptographic one (DA-16-C-2,
see the `--k8s` row above) — it catches a forgotten run, not a deliberately forged marker.

**`frontend`/`dependency-audit`/`e2e`/`security-headers`/`zap-baseline` node_modules
freshness (F77, 2026-12-04; block `gate-nodemods`).** Every gate step that reads
`frontend/node_modules` first calls a shared `frontend_lock_fresh()` check: it compares each
non-optional package's pinned version in `frontend/package-lock.json` against npm's OWN
installed-tree snapshot, `frontend/node_modules/.package-lock.json` (written by npm itself on
every successful `npm ci`/`npm install` — no extra bookkeeping file of this project's own is
needed). This was chosen over (a) hashing `package-lock.json` into a stamp file written by a
previous `npm ci` — works, but duplicates state npm already keeps faithfully, and goes stale
the same way; (b) `npm ci --dry-run`/`npm outdated` — correct but re-resolves against the
registry, too slow for a step that must fail in well under a second, and not offline-safe; (c)
comparing directory mtimes (`node_modules` newer than `package-lock.json`) — cheap but
unreliable (a `git checkout`/merge can touch `package-lock.json`'s mtime without changing its
content, or leave `node_modules` newer than a lock file it does not actually match). A
**missing** `frontend/node_modules` stays the pre-existing `missing_tool` behaviour (SKIP in
`--fast`, FAIL in `--full`/`--only` — a legitimate "not installed yet" state). A **version
mismatch** is always a hard FAIL, in every mode including `--fast`: node_modules existing but
wrong is worse than it not existing at all — a whole worktree's `e2e` run flaked on the wrong
Next.js version (15.5.29 installed vs 16.5.0 pinned) for a day before this was found by hand
(F77). The failure message names the first mismatching package with both versions and the fix
command (`cd frontend && npm ci`). `scripts/dev/worktree.sh refresh <block>` re-runs `npm ci`
in an existing worktree's `frontend/` **only if** this same check reports it stale — idempotent
(a second call with nothing changed is a no-op) — for the case `worktree.sh add` does not
cover: a later merge into an already-created worktree's branch that changes
`package-lock.json`, with nobody re-running `npm ci` by hand.

`latency` (T11.3.5/T11.4.4/T11.6b.1, `rag_app.eval.latency`): runs the golden set (14
questions) `N`=3 times through its own inlined per-call-site shape (`reranking.retrieve` +
`generation.answer_from_chunks`), records p50/p95 per stage with machine/model details (CPU,
GPU, RAM, model names/revisions, reranker device, `reranker_mode`, `top_k`/`rerank_top_n`,
git commit), **always 2-thread pinned** (`OMP_NUM_THREADS`/`MKL_NUM_THREADS=2` exported by
`gate.sh`'s `step_latency`, `torch.set_num_threads(2)` defensive inside `main()` — matches
Azure's 2-vCPU container and the number the absolute rerank floor is judged on, DA-11bE-2).
A routine run (this step, no flag) writes the git-ignored `eval/latency_results.json` **and
is now a real pass/fail check**: it compares its own p95 per stage against the git-tracked,
ADOPTED baseline `eval/latency_adopted_baseline.json` (+50% relative tolerance + a flat 25 ms
margin, documented in `latency.py`'s module docstring) and fails if `rerank_inference` p95
exceeds the absolute **1.5 s** floor regardless of tolerance, or if the live reranker config
no longer matches what the adopted baseline was measured with. `--update-baseline` writes the
FROZEN, never-regenerated "before" file (`eval/latency_baseline.json`) instead;
`--update-adopted-baseline` writes the adopted one — three separate, explicit-flag-only
targets, so ordinary timing jitter never dirties the tree on a routine `--full` (found
running block B's own closing gate: the step's unconditional overwrite of the tracked file
blocked `secrag/gate-full` from publishing; re-confirmed never dirtying the tree after
T11.6b.1 added the comparison). Reranker on CPU for the Azure-relevant numbers (today's
pinned torch is CPU-only anyway — see ADR 11 decision 8). Measured on the development
machine (2026-10-02, 11.3 block B): 42 answers in 412-429 s across three runs; the adopted
baseline itself (2026-10-05, block G): `rerank_inference` p50/p95 1072.9/1117.5 ms, 25.5%
under the floor. **Methodology (T11.4.1 block C → T11.4.4 block E):** this module built a
FRESH `CrossEncoderReranker()` per golden-set item ON PURPOSE for the committed "before"
baseline (kept available as `--reranker-mode fresh`, never run by this step by default); the
`fresh`-per-item shape does NOT exercise the single-shared-reranker fix that `/chat`,
`/chat/stream`, the `eval` gate step and `agentic.py` use by default
(`reranking.get_shared_reranker()`) — confirmed: re-running this module in `fresh` mode after
T11.4.1 shows `rerank_load` unchanged (p50 ~1086 ms), by design. **T11.4.4 (block E)** adds
`reranker_mode` (default **`shared`**, what this gate step now measures): the real warmed
singleton, so `rerank_inference` is the genuine production steady-state cost — this is the
"after" number the rerank floor is checked against. `warm-single` (a throwaway warmed
instance, never the production singleton) is the "before, warm" reference; `--warm-vs-cold`
and `--concurrency N` are two further one-off modes (`LATENCY_EXTRA_ARGS` passes flags to this
step for ad-hoc runs against the isolated gate project) — see ADR 11 decision 8 for the full
measurement table and the rerank floor result.

`e2e` (T12.1.10, Playwright, `--full` only, not in CI — the 5 required job names stay pinned,
DEBT-029): the real BFF + backend wired end to end, in a browser. The step itself starts a
native backend (`uvicorn`, gate DB + Ollama once `security-headers`/`zap-baseline` are also
requested — see below) and the built frontend (`next build` then `next start` directly, not
the Docker `standalone` output — this step runs the app itself, never the image), pointed at
that backend via `BACKEND_URL`, then runs `frontend/e2e/auth.spec.ts`,
`frontend/e2e/admin.spec.ts` and `frontend/e2e/mfa.spec.ts` headless against it:
register → one streamed chat turn (a REAL security question through classify → retrieve →
rerank → generate → groundedness, DEBT-035 — not the chitchat fast path) → logout → login
again (`auth.spec.ts`); an ordinary user, even after tampering with `localStorage`/the DOM,
still gets the denied placeholder on `/admin` (T12.3.6 case 5/6, `admin.spec.ts`); starting
MFA enrolment on `/account/security` renders a real QR code built from the backend's own
`otpauth://` provisioning URI (T12.3.5, DEC-024, `mfa.spec.ts`). Chromium is a one-time local
install (`npx playwright install chromium`, cached under
`~/.cache/ms-playwright`; if the WSL system libraries are missing, that install needs `sudo`
once, run by the user in their own terminal — never by an agent). Playwright
(`@playwright/test`) is a frontend `devDependency` only — never baked into the runner image
(`output: standalone` never copies `node_modules`).

`security-headers` (T12.2.1/T12.2.2/T12.2.3/T12.2.5, Playwright, `--full` only): the SAME
native backend+frontend pair `e2e` starts (`scripts/gate.sh`'s `e2e_start_backend`/
`e2e_start_frontend`, shared by all three Playwright/ZAP steps — they never run
concurrently), walked by `frontend/e2e/security-headers.spec.ts`: every page, logged out and
in, must serve HSTS (no `preload`, E7), `X-Content-Type-Options: nosniff`,
`Referrer-Policy`, `Permissions-Policy` and a nonce CSP (`script-src 'self' 'nonce-…'
'strict-dynamic'`, nonce-only `style-src`/`style-src-elem`, `style-src-attr 'unsafe-inline'`,
`base-uri 'none'`, `frame-ancestors 'none'`) as the ENFORCED header (a report-only fallback
fails the walk), with a fresh nonce per response; a BFF-proxied API error must carry the
backend's strict API policy, each header once; the spec also listens for the browser's own `securitypolicyviolation`-triggered console message
across the whole walk and fails on any. This step needs only the gate DB (register/login),
not Ollama/the seed — no chat message is ever sent. `CSP_MODE` (`frontend/lib/csp.ts`) must
be `"enforce"` for this step's green run to actually prove T12.2.3's Done-when ("zero
violations WITH CSP enforcing") — the same spec also passes against `"report-only"` (useful
while fixing violations one by one), so a green run alone does not by itself prove which mode
was active; check `CSP_MODE`'s own value when citing this step as that proof.

`zap-baseline` (T12.2.6, E8, `--full` only): OWASP ZAP's official image, pinned by digest
(`scripts/gate.sh`'s `ZAP_IMAGE`, resolved read-only via `docker buildx imagetools inspect`,
never a mutable tag), runs a passive baseline scan (`zap-baseline.py`) against the same
native frontend `e2e`/`security-headers` start. The container reaches the host's own
loopback port via `host.docker.internal` (`ZAP_TARGET_HOST`, confirmed working on this
Docker Desktop/WSL2 setup; `--network host` is NOT a drop-in substitute there — confirmed it
cannot reach a host loopback port at all) — both the target host and any extra `docker run`
flags a different Docker setup might need (`ZAP_DOCKER_EXTRA_ARGS`) are env-var
configurable, never hard-coded to one machine. `zap-baseline.py`'s own exit code (its
`-c`/per-rule-threshold mechanism) is not used for pass/fail: `rag_app.devtools.zap_report`
instead judges the scan's own `-J report.json` directly against the real `risk` field of
every alert — **any High-risk alert fails** the step unless its ZAP plugin id is listed, with
a reason, in the committed `scripts/zap/zap-rules.tsv` (Medium/Low/Informational alerts are
always printed but never fail it). `rag_app.devtools.zap_report`'s own pure JSON/TSV logic is
unit-tested by the ordinary `pytest` step (`backend/tests/test_zap_report.py`) — no docker/
ZAP needed for that part.

`email-e2e` (T12.4.9, `--full` only): register → the gate's own Mailpit HTTP API → extract
the real verification token from the real email → `POST /auth/verify`; the same shape for
password reset (`forgot-password` → Mailpit → `reset`). A NATIVE backend only (reuses
`e2e`'s `e2e_start_backend`) — no frontend/Playwright, both flows are exercised at the
HTTP/JSON level (`rag_app.devtools.email_e2e_check`), like `restart-check`. Cheaper than
`e2e` (tagged `gate DB`, not `gate DB + seed + Ollama` — neither flow calls the LLM).
Authenticates with the session cookie only (threaded by hand: httpx's own cookie jar
enforces `Secure` against the real connection scheme, with no browser-only "localhost is a
secure context" exception, so it would silently drop the cookie over this native backend's
plain `http://`).

`migrations-roundtrip` (T11.0.13, T11.2.9): a fresh database on the gate server →
`db/roles.sql` → `alembic upgrade head` →
`pg_dump` as `secrag_backup` (only the default privileges can make the new tables readable)
→ `roles.sql` again with the catalog compared (roles, grants, default privileges, every
table/sequence ACL: identical) → `secrag_purger` / `secrag_backup` log in with the gate
passwords → `downgrade -1` → `upgrade head`. The local role passwords live in the
git-ignored `.gate/roles.env` (0600, generated once). CI runs the same round trip on its
Postgres service (after `roles.sql`), and a DB test proves that a broken downgrade makes
`alembic downgrade -1` fail (`test_startup_db.py`).

`security-suite` (T12.1.0, `backend/tests/security/`): every test under this directory
(marked `db` and `security`); excluded from `db-tests` (and CI's "Pytest (DB tests …)" step)
by the second marker, so it is collected exactly once across the whole gate/CI run. 12a:
session creation/rejection (unknown, idle-expired, absolute-expired, revoked) and rotation
(T12.1.2); cookie + legacy Bearer auth, logout, erasure revoking every session (T12.1.3).
Grows in 12a-C/12.2 (CSRF, the route walker) and 12b (roles, MFA).

`backup-drill` (T11.2.10, `scripts/db/backup_drill.sh`): throwaway `secrag_drill_*`
databases on the gate server and throwaway `age` keys (never the real backup key) —
`backup.sh --file` as `secrag_backup` → erase a test user through the API's request path and
run the purger as `secrag_purger` (rows gone, tombstone `done`, export written) →
`restore.sh` into an empty database with the **offline copy** of the key (the working copy is
shredded first) → the erased user stays erased and the other is intact; a dump older than the
retention (X9, 14 days, by the time in its name) is removed, a younger one and unrelated
files are kept; controls: without the tombstone export the user comes back, a wrong key and a
non-empty target restore nothing.

`erasure-scale` (T11.2b.7, `rag_app.devtools.erasure_scale`): a throwaway `secrag_scale_*`
database on the gate server; **ten** synthetic users (`--big-users`, raised from the earlier
3) with **100,000 messages** each; the real API in a child process (pool 5 + 10 overflow); 8
workers of sessions (login, then listings and a read; a few stub chat calls — no GPU) while
each synthetic user sends `DELETE /account` → **the median, over the big users, of each
request's erasure work outside the WAL flush of its own COMMIT, < 200 ms** (the primary
pass/fail measure; `_erasure_timing`), **plus a secondary tail rule, alongside the median
(never replacing it): at most 1 sample's erasure work outside the flush may exceed 1.5x the
limit (300 ms)** — the median alone only reflects a regression hitting a majority of the
sampled users; at the old `--big-users 3` default, a regression affecting a minority of
erasures (e.g. a missing index on ~30% of requests) passed the median in roughly 4 of 5 runs,
a gap the larger sample and this second rule close together (a p90/p95-style rule collapses to
~max at N=3, re-introducing the max-based false-FAIL the median fix below was built to avoid —
the two changes are coupled); also 202 with the 14-day constant, token refused and key/email
gone right after; **pool never exhausted** (peak below capacity, no checkout timeout); **no
failed load request, no lock error**; the purger as `secrag_purger` (real login) is SIGKILLed
mid-way (tombstone `running`), an overlapping run is skipped, the next run leaves every
tombstone **`done`** with 0 rows; the longest purger transaction < 2 s. Two independent,
documented sources of noise are excluded from the measure, each confirmed against a real
`gate.sh --only erasure-scale` run: a laptop Docker-volume flush can stall any COMMIT by
~0.3-0.9 s regardless of erasure work (excluded by subtracting `commit_ms`; any COMMIT over
`FLUSH_STALL_MS`, 150 ms, is flagged as a host-disk outlier and printed, never failed on),
and one sample's own baseline cost can sit close to the limit purely from the test's own
concurrent load (8 workers, each an argon2 login competing with the co-located Postgres for
CPU) with no flush stall at all — excluded by using the batch's median, not its max, as the
check (the max is still printed, informational). The earlier single check (max of the full
round trip, flush included) was flaky (~2/7 runs) from either source; unit tests
(`backend/tests/test_erasure_scale.py`, no database) cover a real erasure slowdown (still
fails), a slow-flush-only sample set (passes, reported), a no-flush-stall noisy sample
(passes under the median; the real numbers from the run that caught this case are in the
test), a deterministic ~30%-of-requests slowdown (caught by the tail rule even though the
median alone still passes it), a uniform slowdown (fails both rules), the tail rule's own
N=1-vs-N=2 boundary, and the edge cases (one outlier, every sample slow, empty set, a single
sample, the no-COMMIT-observed sentinel, a flush-stall sample excluded from the tail rule
too). Part of the "timing" step class (below): runs under plain `--full`/`--only` as before,
but a merge train's `--full --no-timing` skips it in favour of the separately scheduled
`--timing` lane, and `--timing-check` (required before a push to `main`) requires it there.

`restart-check` (T11.2.8, `scripts/restart_check.sh`; not in `--fast`): the **real**
`docker-compose.yml` plus `scripts/restart_check.compose.yml`, which swaps the external dev
volume for a throwaway one and publishes only the API on `127.0.0.1:18000` (no DB port) and
this project's own Mailpit HTTP API on `127.0.0.1:18025` (T12.4.10), as projects
`secrag-gate-rc` → `secrag-gate-rc2`: the backend image alone must not migrate → `up` (roles
→ `migrate` one-shot exits 0 → backend) → a dedicated account, verified via the REAL Mailpit
flow (register → poll Mailpit's HTTP API → `POST /auth/verify` with the real token, never a
direct `UPDATE users SET email_verified`) → login (session cookie, never the legacy Bearer
JWT) → one encrypted message → `down` (no `-v`) → `up` as the other project → login +
decrypted read → `up` with a new random `DATA_MASTER_KEY` must be **refused** (fingerprint
mismatch) → the original key starts again → the account is erased. Cookies are threaded by
hand, not via curl's own jar (see `rag_app.devtools.email_e2e_check`'s module docstring for
why: a jar enforces the session cookie's `Secure` flag against the actual, plain-`http://`
connection scheme). It refuses the development projects/volumes, an existing throwaway
volume and a busy API/Mailpit port, and removes everything it created. It can run while the
development stack is up.

`docker-prod-static` (fast tier + CI's `cheap-checks` job, pure YAML parsing, no Docker
needed): `scripts/docker/tests/test_restart_policy.py` asserts every long-running service in
`compose.prod.yml` carries a crash/reboot restart policy and both one-shot jobs
(`db-roles`/`migrate`) stay `restart: "no"`. `docker-prod` (own throwaway projects, `--full`/
`--only` only, local-only — not in CI): `scripts/docker/tests/test_blue_green.sh` proves the
blue/green switch's drain and rollback behaviour against a deterministic fixture, then
`scripts/docker/verify_prod_boot.sh` builds the real images and boots `compose.prod.yml`
behind TLS, checking the backend/frontend containers run non-root. Both scripts own their
throwaway compose project/ports/secrets and tear themselves down (EXIT trap) even on failure.

`sandbox-image` (`deploy/k8s/sandbox/image/smoke_test.sh`; not in `--fast`): builds the
code-fix sandbox image and smoke-runs it with the real Deployment shape
(`--network none`, non-root uid/gid, the two tmpfs mounts, read from
`deploy/k8s/sandbox/deployment.yaml` itself) against 4 fixtures (SQLi, XSS, clean, malformed),
the same script CI's own `sandbox-image` job (path-filtered to `deploy/k8s/sandbox/image/**`
and `backend/src/rag_app/codefix/sandbox_service.py`) runs.

Gate-project setup (up + roles + migrate + seed restore) has its own 300 s budget; building a
cached venv (below) has 900 s. Measured on the development machine (2026-10-01, end of
11a): `--fast` ≈ 1 min in the main tree (≈ 2 min from the pre-push worktree), `--full`
≈ 6 min (eval ≈ 2.5 min, restart-check ≈ 1 min, db-tests ≈ 40 s, erasure-scale ≈ 17 s,
backup-drill ≈ 10 s) — well inside the 30-minute target. Re-measured 2026-10-02 (11b block B,
after the `latency` step was added): `--full` ≈ 14 min (860 s: eval ≈ 4 min, `latency`
≈ 7 min, the rest unchanged) — still well inside the 30-minute target. Re-measured 2026-12-28
after raising `erasure-scale`'s `--big-users` from 3 to 10 (`scripts/gate.sh --only
erasure-scale`, shared machine, 1-min load average 0.8-3.8 across the runs): the step itself
≈ 49-54 s (previously ≈ 17 s at `--big-users 3`), still comfortably inside its own 600 s step
budget.

**Venv matching the pins** (DA-B-4). The gate resolves the backend venv before any step: the
main tree's `backend/.venv` when the checked tree's requirements hash equals the main tree's
and the installed versions equal the pins; otherwise (a pushed commit that changes the pins)
a venv cached per requirements hash under `$(git rev-parse --git-common-dir)/secrag-gate/venvs/`
(built once with `uv`: `pip install --require-hashes` from the hash-locked
`backend/requirements-dev.lock.txt`, DEBT-008 — torch + runtime + dev tooling in one call;
the two most recent are kept). In the main tree a drifted venv is
never rebuilt behind the developer's back: the gate fails (every mode, also `--only <step>`
without the `venv` step — DA-B2-2) with the install command.
`GATE_VENV=<dir>` overrides the choice (CI); the `venv` step still checks it.

**Isolation.** `compose.gate.yml` is self-contained: project `secrag-gate`, volume
`secrag_gate_pgdata`, database published on `127.0.0.1:${GATE_DB_PORT:-15432}` only (not
55432: Windows reserves blocks of its dynamic port range for Hyper-V). Before every `up`
the gate checks the resolved configuration (`rag_app.devtools.gate_compose`): project name,
`secrag_gate_*` volumes only, no bind mounts, loopback-only ports, none of the development
ports (5432, 8000, 3000, 11434). Every native step gets the gate's `DATABASE_URL` and
`OLLAMA_HOST` exported (in `--fast` the URL points at the stopped gate port, so nothing can
reach the development database). `OLLAMA_HOST` = `GATE_OLLAMA_HOST`, else `OLLAMA_HOST`,
else the main tree's `.env`, else `http://127.0.0.1:11434` (native `ollama serve`). Start
the native server with `OLLAMA_NUM_PARALLEL=1 ollama serve`: the dialogue `eval` step's
determinism (DEC-064, seed 42) only holds when Ollama is not also serving concurrent
requests from another process. The gate warns (never fails) at start-up, for every mode, if
it finds the native server running without it (DEC-066 change 6, F24-into-14). **DEC-089 A
(2026-12-04, block exam-quarantine):** the `eval` and `latency` steps additionally run their
own check (`require_ollama_num_parallel`) that **HARD FAILS** the step (not just a warning)
on the same mismatch — restart Ollama only via `tools/ops/resume.sh` (never a bare
`ollama serve`), which exports `OLLAMA_NUM_PARALLEL=1` for you.
**Containerised Ollama (exam-quarantine-fix, DA finding 3):** when `OLLAMA_HOST`/
`GATE_OLLAMA_HOST` points at a local docker container instead of a native process (the compose
`ollama` service in `docker-compose.yml`, or any other container publishing the same port),
`require_ollama_num_parallel` no longer assumes "no native pid = remote, fine". It inspects
the container's own env via `docker inspect`; if the container
is correctly configured it passes exactly like the native path, if it is not (or the setting
cannot be determined at all — no container found, docker unreachable) it **fails closed** with
a clear message naming the container (or the lack of one) — never a silent pass. The native
path's own behaviour (a real `ollama serve` pid found) is unchanged.
Teardown is `docker compose -p secrag-gate down -v` — it only removes that project.

**Test DB harness** (`backend/tests/db_harness.py`, marker `db`). `TEST_DATABASE_URL` is a
maintenance connection on a local test server; the harness refuses port 5432, database
`rag` and any non-loopback host before connecting, creates `secrag_test_<random>` with a
marker comment, refuses any database without that marker, applies `db/roles.sql` when
present, migrates it (`alembic upgrade head`) and drops it at the end. Without
`TEST_DATABASE_URL` the `db` tests are skipped — unless `SECRAG_REQUIRE_DB_TESTS=1`
(`--full`, CI), where that is an error. While the harness database exists, the app's own
`DATABASE_URL` points at it (whatever the shell or `backend/.env` say), the app's cached
session factories are reset around each `db` test, and a `db` test aborts the run (rc 4) if
app code (`get_settings()`, `make_engine()`, the API) would resolve anything but a
`secrag_test_*` database on a loopback, non-5432 port. `alembic.ini` keeps `sqlalchemy.url`
empty (tested), so Alembic always follows `DATABASE_URL`.

**Dependency audit.** `pip-audit` in requirement-file mode (`-r`, `--no-deps --disable-pip`)
over the hash-locked `backend/requirements-dev.lock.txt` (dev venv) AND
`backend/requirements-jobs.txt` (the slim jobs image's own pins, DEBT-009) — not the ambient
venv (DEBT-037: a long-lived venv's orphan transitive packages can no longer produce a
false-positive finding for something never actually shipped) — plus `npm audit --omit=dev`
over the frontend. Every advisory must match an entry of `audit-exceptions.toml` (advisory,
package, ecosystem, reason, `severity`, `added` date, `expires` date); an expired entry fails
even if the advisory is gone, and a duplicated entry is invalid. ASVS V15.1.1/V15.2.1
(`docs/security/DEPENDENCY_POLICY.md`, DEC-156): an entry also fails if `expires - added`
exceeds its severity's maximum lifetime (critical 7 d / high 30 d / medium 90 d / low 180 d).
Each reason states how (or whether) the vulnerable
code is reachable in SecRAG; `INTERIM` entries expire with the block that fixes them,
`PERMANENT` ones (no fixed version) carry a re-review date. A package pip-audit cannot find
on PyPI because of a local version label (`torch 2.14.0+cpu` from the PyTorch CPU index) is
audited by its base version through the OSV API; any other unauditable package fails. CI
runs the same step in the `cheap-checks` job.

**Links.** `adr-links` checks every relative link and heading anchor in tracked Markdown;
with `RUNBOOK_PATH=<private runbook>` it also checks the runbook (unset → explicit SKIP).

**Private names (DEBT-026).** `private-names` scans every tracked Markdown file, plus every
tracked source/text file (`*.py`, `*.sh`, `*.ts`/`*.tsx`, `*.yaml`/`*.yml`, `*.toml`, `*.json`/
`*.jsonl`, `*.txt`, `*.mjs`, `*.sql`, `*.tmpl`, `*.css`, `*.ini`/`*.in`, `*.mako`, `*.pl`, every
`Dockerfile`, everything under `.github/` and the root `.gitignore`/`.gitleaksignore`), for the
bare names of the private, git-excluded planning files (the internal cost/task-planning
notes, status log, task list, runbook, etc.) and for a path shaped like the private
per-phase archive (a folder named `status`, holding files named `phase-<id>.md`); a hit
fails. Rewording keeps the reasoning in public docs; it never carries the private file's
name. The checker's own module and its regression-test files are exempt (they must name the
patterns to define/exercise them).

**Pre-push hook.** `.githooks/pre-push` reads the pushed refs from stdin: only deletions →
exit 0; any ref to `refs/heads/main` → `--full`, otherwise `--fast`. It runs the gate from a
temporary worktree at each pushed SHA (`.gate/` seed and `data/` come from the main tree,
`.env` files are linked from it, the backend venv matches the pushed pins — see above — and
the frontend gets `npm ci`). `SECRAG_PREPUSH_DRY_RUN=1` (tests only) prints the plan and
exits **10**, so a forgotten export blocks the push instead of skipping the gate. After
editing files from Windows through `\\wsl.localhost`, check `git diff --summary` for mode
changes before committing (`git-modes` and `check.sh` catch a hook that lost its exec bit).

**Global gate lock, FIFO queue (DEC-169, block gate-fifo-lock).** Every `scripts/gate.sh`
mode (including the pre-push run) and every `scripts/dev/with-lock.sh <cmd>` share one
lock, `$HOME/.cache/secrag/gate.lock` (`GATE_LOCK_FILE`). A bare `flock -w` wakes every
waiter at release and lets an arbitrary one win, so a short `--fast` could wait for hours
behind chained `--full` runs. Both scripts therefore queue in arrival order: each run takes a
numbered ticket in `gate.lock.q/` (`<number>.<pid>.<process start time>`) and only the
oldest live ticket may take the real `flock`. A ticket whose process is gone (crash,
`kill -9`, Ctrl-C), is a zombie not yet reaped by its parent, or whose pid was reused (start
time differs) is deleted by the next waiter that sees it, and a crashed holder releases the `flock` itself, so the queue never
deadlocks. `GATE_LOCK_TIMEOUT` (default 3600 s) keeps its name and default but now counts
from the **last queue progress** (the holder line changed, i.e. the lock changed hands), not
from arrival: a run still moving forward in a long queue never times out; every run stuck
behind one holder fails after the same time as before, with the same `FAIL: timed out after …`
line (a waiter ahead giving up or dying is not progress, so it does not restart anyone's
clock). `GATE_LOCK_TIMEOUT` must be a positive integer — anything else fails at once — and a
filesystem where `flock` does not work fails at once with a `cannot lock the gate lock queue
counter` line instead of a misleading timeout.
The wait message still names the holder (`block=… branch=… pid=… mode=…`) and adds how many
runs are ahead. The queue code is byte-identical in both scripts
(`backend/tests/test_gate_lock_fifo.py` checks it). Limits: a run from a checkout older than
this change uses the bare `flock` — still mutually exclusive, but it can overtake the queue
until it picks this change up; a waiter that is alive but frozen (e.g. `SIGSTOP`) at the head
blocks the queue until the others time out.

## How to run

```bash
# inside WSL2, from the repo root
bash scripts/prereqs/install.sh       # one-time: user-level toolchain (Node/npm, pg16 client, age, …)
bash scripts/prereqs/check.sh         # prerequisites: every item OK / KO / PENDING
git config core.hooksPath .githooks   # one-time: enable the pre-push gate for this clone
bash scripts/gate.sh                  # --fast: all stack-free norms; non-zero exit = blocked
bash scripts/gate.sh --make-seed      # once: seed for the gate project (needs Docker + Ollama)
bash scripts/gate.sh --full           # everything, in the isolated gate project
```

Judgment norms (#9, #10) are confirmed by the author/agent before marking a phase done.
