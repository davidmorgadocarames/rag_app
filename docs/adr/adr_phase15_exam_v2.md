# ADR phase 15 — Exam v2: environment manifest, deterministic checks, per-item artefacts (block exam-v2-gate)

- **Status:** Done for T15.17.2/T15.17.3/T15.17.4 — exam-environment manifest + `exam-env`
  gate step, P3 rule-based checks, per-item exam artefacts. Builds on `exam-quarantine`
  (T15.17.1, quarantine mechanism). **T15.17.7 (block exam-v2-facts, added 2026-12-05) closes
  the one boundary this ADR self-reported below** — `required_facts` is now wired into the
  real `eval/golden_set.jsonl`/`eval/golden_set_v2.jsonl` for the items whose correct answer
  names a stable, unambiguous code, and DA-exam-v2-gate-1 (stale artefact files) is fixed; see
  the new "exam-v2-facts decision" section near the end. **T15.19.3 (block abstain-contract,
  added 2026-12-15) adds a FOURTH deterministic P3 check** — the abstention reason code — see
  the new "abstain-contract decision" section near the end; `docs/ABSTENTION_CONTRACT.md` has
  the full contract. `exam-v2-quality` (T15.17.5/T15.17.6 — groundedness-label guard,
  thermometer) is a later block.
- **Branch:** `blk/exam-v2-gate` (worktree-policy-v2, from `next`); `blk/exam-v2-facts` for
  T15.17.7.
- **Related:** `status/proposals/2026-12-04_examen-e-iac-revision-en-cascada.md` (the
  cascading review this whole exam-v2 sub-phase implements, DEC-090); `docs/adr/` phase 14's
  `adr_phase14_assistant.md` (DEC-064's seed-42/temperature-0 determinism story this block
  extends); `status/blocks/exam-quarantine.md` (the quarantine mechanism this block's
  deterministic checks are deliberately excluded from); `status/blocks/F79-investigate.md`
  (the judge-flip investigation that led to DEC-090 D1's first real quarantine entry — the
  motivating case for "never trust the judge alone" this block's P3 checks generalise).

## Context

Three independent findings converged on the same sub-phase (DEC-090, 2026-12-04):

1. A changed Ollama model build (re-pull, re-quantisation, an upgrade) silently changes every
   exam answer with zero code change — the exam's own determinism story (DEC-064: fixed seed
   + `temperature=0.0`) is only as good as "the model behind the seed is the one you think it
   is." Nothing verified that before this block.
2. DEBT-066: an LLM judge (`judge_correctness`) once scored a bare `"[1]"` citation-only
   answer CORRECT. `answer-empty-citations` (F70) already fixed this at the GENERATION layer
   (a bounded retry, then abstain) — but the exam gate itself still only had the judge's own
   verdict to go on; nothing in the gate re-checked the raw answer text independently.
3. A failed exam item's only diagnostic trail was an aggregate metric number
   (`correctness=0.900`) — F79-investigate had to read `eval/results.json` by hand and
   cross-reference gate logs to even name which item regressed, let alone why.

## Decision

**One environment manifest, `eval/exam_env.toml`, FIXED vs REGISTERED fields (red-team R2).**
A single TOML file names the one model build (`rag_app.config.Settings.llm_model` — the
system has exactly one model across answer/judge/router), the Ollama engine + parallelism,
and the sampling temperature, each either FIXED (verified, a mismatch fails the gate) or
REGISTERED (recorded for a human, never enforced). The red-team review of the draft plan
explicitly rejected pinning anything like a GPU driver/CUDA version as FIXED — a routine
Windows Update would then block the whole exam for an unrelated reason. `rag_app.eval.
exam_env.load_exam_env` validates the file's own internal consistency (no network needed);
`check_exam_env` does the one live check that matters, the model digest, reusing
`rag_app.devtools.ollama_digest.model_digest` (the SAME mechanism the gate-seed staleness
check already uses for the embedding model, DA-B-9 — the answer-side model gets the
equivalent treatment now). The new gate step `exam-env` runs right before `eval`/`latency`
in `--full`'s step order, so a mismatch is visible before a single question is asked.

**P3 deterministic checks live in the GATE, independent of the generation pipeline's own
safety net.** `rag_app.eval.deterministic.check_item` re-checks citation-only-or-empty
(reusing `generation.is_citation_only_or_empty`, a new public wrapper over the SAME private
function F70's retry/abstain loop already uses), citation validity (a cited `[n]` must be
within the retrieved context's own range — no judge ever checks THIS), and required-facts/
codes (infrastructure only today, see "Self-reported boundaries"). The key design choice:
this is a SECOND, independent check, not a replacement for generation.py's own guard — if a
future regression broke the generation-level retry/abstain logic, the gate would still catch
a citation-only answer on its own. These checks never call an LLM, so `NEVER_QUARANTINABLE_
METRICS` names them explicitly (belt-and-suspenders: `load_quarantine`'s allow-list design
already rejects any name outside `QUARANTINABLE_METRICS` on its own).

**Per-item artefacts are plain JSON files, overwritten every run, not a database or a new
dependency.** `rag_app.eval.gate` now writes one file per v1 item / v2 turn under
`eval/artefacts/` (git-ignored, same "per-worktree, no accumulation" convention as
`eval/results.json`) containing the question, ground truth, the raw answer, every score/
verdict already computed, the P3 check result, and an `env_hash` (a short fingerprint of the
exam-environment manifest). Filenames are sanitised (`_artefact_filename`) so a v2 turn id
containing `#` can never produce a path outside the artefacts directory. `env_hash` is
best-effort ("unknown" on a missing/malformed manifest) so `--only eval` keeps working
exactly as before this block, without requiring `exam-env` to have run first.

## Self-reported boundaries (not hidden)

- **Per-process random canary token breaks cross-run byte determinism (DEBT-081(c)).**
  `generation.build_messages` embeds `Settings.canary_token` — a fresh random 32-hex value
  generated once per process (`config.py`, `get_settings()` is uncached) — into the ANSWER
  system prompt via `guardrails.canary_system_suffix`, never into the judge prompts. This
  means "fixed seed + `temperature=0.0` ⇒ byte-identical answer" (DEC-064) only holds WITHIN
  one process: two separate `gate.sh` invocations send a genuinely different system prompt to
  the answer call even when every FIXED field in `eval/exam_env.toml` is identical between
  them, independent of any GPU-kernel floating-point non-determinism. This is **documented,
  not fixed** — the canary MUST stay random for leak detection to mean anything; pinning it
  would weaken a real security control to chase a determinism guarantee this block never
  promised across processes in the first place. First identified by `F79-investigate`.
- **`required_facts`/codes checking was infrastructure-ready, not yet wired to real data —
  CLOSED by T15.17.7 (block exam-v2-facts, 2026-12-05).** `check_item`'s `required_facts`
  parameter defaulted to `()`, a genuine no-op on `eval/golden_set.jsonl`/
  `eval/golden_set_v2.jsonl`. **First attempt, found wrong by a real run (kept here as a
  worked example of the verification step, not a hypothetical):** the obvious candidate —
  the OWASP rank code itself (`A01`/`A03`/`A05`) on the 3 v1 items + 9 v2 turns that ask
  "where does X rank" — was tried first, but a real `--only eval` run's own per-item
  artefacts showed the live model NEVER emits the bare code; it always paraphrases the rank
  in words ("ranks third", "#5", "first"). That is exactly the "wording legitimately varies"
  case this task says to skip, so all 12 were reverted before being committed as final. T15.17.7
  ships with 3 facts actually confirmed present, verbatim, in two independent real runs:
  `sqli-prepared`/`typo-preparde-statements` → `"prepared statements"` (the question itself
  is specifically about prepared statements, so a coherent non-abstained answer reliably names
  them) and `oscmd-defend` → `"built-in library functions"` (the top bullet of its own source
  document). Every other item (free-form defence descriptions, and the OWASP-rank items,
  where correct wording legitimately varies) is deliberately left unset.
  `check_required_facts` was also changed to match on a normalised form (case-fold + strip
  diacritics + collapse whitespace) on BOTH sides, not a raw case-sensitive substring — a real
  answer renders a fact's case slightly differently run to run (e.g. `"Prepared Statements"`
  vs `"prepared statements"`) and that must never fail a correct answer; a genuinely missing
  fact still fails. **Still self-reported as a boundary**: only 3 facts survived empirical
  verification out of the corpus's ~14 answerable v1 items — most correct answers in this
  corpus are genuinely free-form (no single verbatim term is safe to require), so
  `missing-required-fact` catches a real citation-only/empty-body regression but covers only
  a minority of items against a specific wording regression; nothing here derives a fact from
  the corpus automatically, and a future corpus edit needs the same manual verify-before-add
  step.
- **`exam-env`'s model-digest check covers the ONE shared `llm_model` only.** The embedding
  model (`Settings.embed_model`) keeps its own, pre-existing staleness check (the gate-seed
  mechanism, DA-B-9) — this block does not duplicate or replace that; the two checks are
  deliberately independent (different failure mode: a stale embedding digest means the SEED
  no longer matches live vectors, a stale `llm_model` digest means the ANSWERS themselves
  would differ).
- **Container-Ollama `OLLAMA_NUM_PARALLEL` detection (DEBT-081(b)), two edge cases actually
  exercised this time (DA-exam-quarantine-fix finding 6 reasoned about these without a real
  docker available):** a value with incidental trailing whitespace is NOT a bypass — bash's
  `read` strips trailing IFS whitespace, confirmed experimentally, so `"1 "` still compares
  equal to `"1"` and PASSES (the DA's original prediction that it would fail closed does not
  hold for THIS specific shape; it is still safe, just for a different reason: the real value
  IS 1, whitespace and all). A duplicate `OLLAMA_NUM_PARALLEL=` line in `docker inspect`'s env
  listing is resolved by `tail -1`, matching Docker's own last-wins semantics for
  `.Config.Env` — proven directly via a new `GATE_CONTAINER_ENV_FOR_TEST` test-only override
  that feeds raw env-line text through the real `sed`/`tail` pipeline (see
  `backend/tests/test_gate_script.py`).

## exam-v2-facts decision (T15.17.7, block `exam-v2-facts`, 2026-12-05)

Two follow-ups from the DA review of `exam-v2-gate` (`status/blocks/exam-v2-gate.md`), both
closed in the same block:

1. **`required_facts` filled, conservatively — and corrected by a real run.** The first
   candidate tried was the OWASP rank code itself (`A01`/`A03`/`A05`) on the 3 v1 items + 9 v2
   turns that ask "where does X rank". A real `--only eval` run's own per-item artefacts
   showed this was WRONG: the live model always paraphrases the rank ("ranks third", "#5",
   "first") and never emits the bare code — exactly the "wording legitimately varies" case
   this task says to skip. All 12 were reverted before being committed as final. The 3 facts
   that shipped were each confirmed present, verbatim, in the real artefacts first:
   `sqli-prepared`/`typo-preparde-statements` → `"prepared statements"` (the question itself
   is specifically about prepared statements) and `oscmd-defend` → `"built-in library
   functions"` (the top bullet of its own source document) — the item's own fixture names
   the fact, never a hard-coded OWASP-specific pattern in `rag_app.eval.deterministic`, so the
   check stays corpus-agnostic. Every free-form defence-description item (e.g. `sqli-prevent`,
   `bac-prevent`) and every OWASP-rank item was left unset: its correct wording legitimately
   varies between paraphrases, so pinning any substring there would turn a correct,
   differently-worded answer into a gate FAIL. Verified against two real `--only eval` runs'
   own per-item artefacts before being committed as final (see this block's report for the run
   logs/timings) — not merely reasoned about.
2. **`check_required_facts` matching is normalised (DA review follow-up, not in the original
   `exam-v2-gate` findings but surfaced while verifying point 1 against real runs).**
   Case-fold + NFKD-strip-diacritics + collapse-whitespace on BOTH the fact and the answer
   text, so the SAME fact matches regardless of how it happens to be rendered (`"a01"` vs
   `"A01"`, an accented neighbour in a Spanish sentence, incidental double spacing) — but a
   genuinely absent fact still fails, by construction (two different strings never normalise
   to the same value just because one of them is missing).
3. **DA-exam-v2-gate-1 (stale `eval/artefacts/` files) fixed.** `gate.main()` now computes the
   exact set of filenames THIS run is about to write (from `items`/`dialogues`, never from the
   results) and deletes any other file already in the directory before writing — an id
   removed/renamed from the golden set is gone from `eval/artefacts/` on the very next run,
   rather than accumulating forever. Guarded against path mistakes: never recurses into a
   subdirectory, never removes anything that is not a plain file, and is a silent no-op when
   the directory does not exist yet (the very first run).

`eval/quarantine.json` (DEBT-080, the `sqli-prepared`/`correctness` judge-flip entry) is
untouched by this block — a judged-metric quarantine entry is an orchestrator-only concern,
unrelated to these deterministic, never-quarantinable checks.

## abstain-contract decision (T15.19.3, block `abstain-contract`, 2026-12-15, DEC-092/118)

A FOURTH P3 check, `rag_app.eval.deterministic.check_abstention_reason`: an item/turn whose
fixture names an `expected_abstention_reason` (one of `rag_app.abstention.ABSTENTION_REASONS`
— `no_chunks`/`below_threshold`/`contradictory_evidence`/`unsupported_claim`/`loop_limit`)
must get that EXACT code from the pipeline, and an abstention with no code at all is always a
failure, never accepted just because the answer happens to be abstained
(`rag_app.abstention.check_abstention_contract`'s own invariant). See
`docs/ABSTENTION_CONTRACT.md` for the full contract, the reason-to-producer mapping, and the
dormant `loop_limit` boundary.

**Which items/turns carry an expectation, and why (same "verify before committing as final"
discipline the `exam-v2-facts` decision above already used for `required_facts`):**

- `no_chunks` is exercised by a NEW v1 item, `neg-no-chunks` — an otherwise-answerable
  question filtered to a `version` string matching no document in the corpus, so
  `retrieve()`/`hybrid_search` return `[]` by a plain SQL filter miss, with ZERO dependence on
  what the model says. This is the one code that needs no live-run verification at all: it is
  forced at the retrieval layer, before any LLM call.
- `below_threshold` reuses the five pre-existing out-of-corpus items this gate already scored
  as `correct_abstention` hits before this block (`neg-cisco`/`neg-capital`/`neg-nginx`/
  `neg-iam` in v1, `abstain-en-cisco`/`abstain-en-aws-iam`/`abstain-en-k8s`/`abstain-es-nginx`/
  `abstain-es-malware` in v2) rather than new fixtures: chunks ARE retrieved for an
  out-of-corpus question (the corpus always returns its top-k regardless of relevance) and
  `generation._SYSTEM_PROMPT` explicitly instructs the model to reply with the literal
  `INSUFFICIENT_CONTEXT` sentinel when the context does not answer — the ONLY instruction given
  for a "no answer" case, so this is the real producer these items already exercise, not a
  guess. **Verification status:** confirmed by code inspection (the sentinel instruction is the
  only "cannot answer" path offered to the model) and by `backend/tests/test_abstention_
  contract.py`'s own unit test for the identical code path with a scripted model reply; the
  block's own `--full` run (this block's report names the SHA/timing) is the live-model
  confirmation — if any of these nine items had actually produced a different reason, the new
  `abstention-reason[...]` gate failure would have named exactly which one and what it got
  instead, which is a strictly more informative failure than "silently wrong" would have been.
- `unsupported_claim`/`contradictory_evidence` stay at the CONTRACT level only
  (`backend/tests/test_abstention_contract.py`, both the plain and stream path) rather than a
  golden-set item: a real local model's exact wording for "cite nothing" / "cite something that
  contradicts" is not reliably reproducible turn to turn the way "retrieve nothing" or "say the
  fixed sentinel" are — a scripted fake chat client is the more reliable, equally rigorous
  substitute here, the same reasoning the `exam-v2-facts` decision above used to REJECT a fact
  that turned out not to be stable in practice.
- `loop_limit` has no real producer anywhere in this repo yet (T17.1.2/T20.2.1 land later) —
  stated plainly in `docs/ABSTENTION_CONTRACT.md` rather than left as a silent gap; exercised
  only by one contract-level test constructing the `Answer` directly.
