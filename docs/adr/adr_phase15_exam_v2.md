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
  the full contract. **Fix round 3 (DEC-144, 2026-12-15)** replaces the `unsupported_claim`/
  `contradictory_evidence` contract-level substitution the "abstain-contract decision" section
  originally proposed with two REAL golden-set items, via a PREPARED, fault-injected model
  reply — see the "abstain-contract fix round 3 (DEC-144)" section near the end.
  `exam-v2-quality` (T15.17.5/T15.17.6 — groundedness-label guard, thermometer) is a later
  block. **An offline output-language measurement** (comparing question vs. answer language
  over committed eval artefacts) is added below in "Output-language measurement (offline, no
  runtime check yet)" — no existing boundary here changes.
- **Branch:** `blk/exam-v2-gate` (worktree-policy-v2, from `next`); `blk/exam-v2-facts` for
  T15.17.7.
- **Related:** the exam/IaC cascading review (the
  decision this whole exam-v2 sub-phase implements, DEC-090); `docs/adr/` phase 14's
  `adr_phase14_assistant.md` (DEC-064's seed-42/temperature-0 determinism story this block
  extends); the exam-quarantine block review (the quarantine mechanism this block's
  deterministic checks are deliberately excluded from); the F79-investigate block review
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

Two follow-ups from the DA review of `exam-v2-gate` (its block review), both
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
- `unsupported_claim`/`contradictory_evidence` originally stayed at the CONTRACT level only
  (`backend/tests/test_abstention_contract.py`, both the plain and stream path) rather than a
  golden-set item, reasoning that a real local model's exact wording for "cite nothing" / "cite
  something that contradicts" is not reliably reproducible turn to turn the way "retrieve
  nothing" or "say the fixed sentinel" are. **The user did not accept this as satisfying the
  row's literal Done-when (DEC-144, 2026-12-15) — see the next section.**
- `loop_limit` has no real producer anywhere in this repo yet (T17.1.2/T20.2.1 land later) —
  stated plainly in `docs/ABSTENTION_CONTRACT.md` rather than left as a silent gap; exercised
  only by one contract-level test constructing the `Answer` directly. Its real exam item
  arrives together with its producer (T17.1.2/T20.2.1), not before.

## abstain-contract fix round 3 (DEC-144, 2026-12-15)

DEC-144 (DA review finding 2, the abstain-contract DA review "DA review (14e4ba2)")
decided: the contract-level substitution above does not satisfy the row's own Done-when ("each
reason has >= 1 EXAM item that passes only with the right code") literally. Fix: real
`eval/golden_set.jsonl` items for `unsupported_claim`/`contradictory_evidence` too, using a
PREPARED (fault-injected, deterministic) model reply for THOSE TWO ITEMS ONLY — retrieval, the
real abstention/guard logic, the reason-code attachment and the exam scoring all still run
unmodified.

**The injection seam:** `GoldenItem.prepared_reply` (`rag_app.eval.dataset.PreparedReply`,
`{"answer": str, "groundedness": str | None}`) is an OPTIONAL field on a golden-set row, loaded
by the existing `load_golden_set` (v1 only — the v2 `Turn`/`load_dialogues` path is untouched,
narrower scope than the rest of this contract on purpose, DEC-144). `rag_app.eval.runner.
_PreparedReplyChat` wraps the REAL shared chat client for exactly ONE item's call to
`answer_from_chunks`, inside `evaluate()`'s own per-item loop: it intercepts the ONE
`chat(..., call_type="answer")` call (and, only if the item also prepared one, the ONE
`chat(..., call_type="groundedness")` call) and returns the item's own canned text instead of
calling the model — every other call type, and the same call type again after it has already
fired once, falls straight through to the real delegate. `evaluate()`'s shared `chat` object
(reused across every item in the run) is never itself mutated; only a disposable one-shot
wrapper is built, per item, when that item declares a `prepared_reply`.

**Why it cannot leak to production:** `_PreparedReplyChat`/`PreparedReply` live in
`rag_app.eval` (a gate/dev-only module tree); `backend/tests/test_abstention_contract.py::
test_prepared_reply_chat_cannot_be_reached_from_production` greps every OTHER production `.py`
file in the package (everything outside `eval/`/`devtools/`, the two gate-only trees) and
asserts none references the seam at all — not merely "unused", genuinely absent from the
import graph. `test_make_chat_client_never_returns_the_prepared_reply_wrapper` additionally
proves the ONE factory a live request actually calls (`rag_app.llm.make_chat_client`) only ever
reads `Settings.llm_provider` and only ever returns a real `OllamaChat`/`AzureOpenAIChat`
instance, under either provider setting — there is no header, env var or request field that
selects the wrapper, because nothing in the production call graph ever asks for one.

**Why the two new items fail with a wrong/no code, not just pass with the right one
(DEC-144's own requirement):** `backend/tests/test_abstention_contract.py::
test_prepared_reply_items_fail_the_exam_when_the_mapping_is_broken` monkeypatches
`generation.answer_from_chunks` (never stashes/reverts a file, F80) to wrap the REAL function
and then overwrite its returned `abstention_reason` with a wrong code, then with no code at
all — both runs are fed back through the real `rag_app.eval.gate._abstention_reason_failures`,
which flags a `mismatch`/`no valid reason code` failure in each case. Combined with the two
positive tests (`test_evaluate_attaches_unsupported_claim_from_a_prepared_reply`/
`..._contradictory_evidence_from_a_prepared_reply`, which assert the REAL, unmodified
`generation.py` code attaches the matching code from the prepared reply and the real delegate
chat client is never reached, `chat.calls == 0`) this proves the items genuinely discriminate,
not that they vacuously pass whatever comes back.

**The items themselves** (`eval/golden_set.jsonl`): both reuse the already-answerable
`"How do I prevent SQL injection?"` question (real retrieval, real non-empty chunks, same
corpus the passing `sqli-prevent` item already uses) with `answerable: false` and a
`prepared_reply`:

- `neg-unsupported-claim` — a prepared answer with no `[n]` citation marker at all ("I believe
  this is handled somewhere, though I am not certain exactly how.") — `answer_from_chunks`'s
  own "no citations" branch abstains with `unsupported_claim`, independent of chunk content.
- `neg-contradictory-evidence` — a prepared answer that DOES cite `[1]` (so the "no citations"
  branch is skipped) plus a prepared `groundedness: "NOT_GROUNDED"` verdict — forces the
  independent groundedness judge's "not grounded" branch, which abstains with
  `contradictory_evidence`.

`schema_check.py`'s `check_golden` validates the new optional `prepared_reply` key (an object
with only `answer`/optional `groundedness`, `groundedness` one of `GROUNDED`/`NOT_GROUNDED`,
and only legal when `expected_abstention_reason` is one of these two codes) — the same
"OPTIONAL key, value-validated" pattern `required_facts`/`expected_abstention_reason` already
use. `eval/golden_set.jsonl` is now 17 items (14 original + `neg-no-chunks` + these two);
`backend/tests/test_eval_dialogue.py`'s two hard-coded counts are updated to match (same
pattern as the previous `14 -> 15` fix in `c646ec2`).

## Groundedness/sufficiency judge validation decision

The two deterministic checks (citation-only, citation-validity) and the `required_facts`
check are pure Python — they never need validating against a human label. The pipeline's own
groundedness/sufficiency verifier (`generation.check_groundedness`) is the opposite case: an
LLM call, and the whole abstention contract (`unsupported_claim`/`contradictory_evidence`/
`below_threshold`) depends on it being right. This block adds the same discipline
`validate_judge.py` already applies to the correctness judge, but for THIS verifier:
`eval/groundedness_labels.jsonl` (40 hand-written items, EN+ES, covering clearly-grounded,
subtly-ungrounded — one unsupported claim added to an otherwise faithful answer — directly
contradicting, and the rank/code deterministic short-circuit) plus
`backend/src/rag_app/eval/validate_groundedness.py`, which runs `check_groundedness` on each
and reports accuracy, a binary Cohen's kappa for the `grounded` axis, and provenance (model
name/digest from `eval/exam_env.toml`, a sha256 of `_GROUNDEDNESS_SYSTEM`, a sha256 of the
labels file) so a report can never be read against a different judge/prompt than the one that
produced it.

**Why `sufficiency` gets its own, separate, multi-class kappa.** The `grounded` axis is
binary (`cohen_kappa`, `rag_app.eval.metrics`, already validated and out of this block's
touches); `sufficiency` is 3-class (`sufficient`/`partial`/`insufficient`), so a NEW function
(`multiclass_kappa`, in `validate_groundedness.py` itself) generalises the same
chance-corrected-agreement maths over N classes instead of 2. 10 of the 40 labelled items
carry a `label_sufficiency` specifically to measure this axis, including the "on-topic but
does not answer the actual procedure" class a prior corpus promotion review surfaced for a
pair of configuration-style questions (restricting access by IP, rotating cloud credentials):
the judge sees a real, cited, faithful statement and must still recognise that it never
addresses the procedure the question actually asked for.

**Self-grading bias is a real, reported limitation, not just a design note.** The same model
(`eval/exam_env.toml`) both answers questions and judges groundedness/sufficiency in normal
operation — a model is not a fully independent judge of its own failure modes, and this
limitation is NOT closed by this block; the labelled set measures how well it does, it does
not remove the self-grading structure itself. The one real local run committed in
`eval/groundedness_validation.json` (40 items, Ollama up) found `grounded_kappa` well above
the 0.6 threshold, but `sufficiency_kappa` BELOW it: the per-class confusion matrix shows the
judge repeatedly calling a true-`insufficient` item `sufficient` — the exact self-grading-
friendly failure the on-topic-but-no-procedure class predicts (a plausible-sounding, genuinely
cited answer is harder for the SAME model to recognise as not actually answering the question
than an answer that is factually wrong). This is kept as honest, uncomfortable evidence that a
mechanism to catch and retry an insufficient answer after the fact is still missing from the
pipeline: the rule for this class of tooling is never to tune a judge's own prompt to make ITS
OWN kappa number clear a threshold — the labelled set must work for any judge, not just the one
deployed today. The guard's own exit code reflects this fairly: it fails when either kappa is
below 0.6, with no special case for `sufficiency_kappa` being the newer, noisier one.

**No Spanish-specific judge examples were added here.** A prior, dedicated measurement found
the judge's language was at fault in 0 of 3 sampled cases — this block's own EN/ES mix (16 of
40 items in Spanish, spread across every bucket including the sufficiency-dedicated items) is
a routine corpus-mix precaution, not a language-specific fix.

**Negation-blind required facts — closed.** `check_required_facts`
(`rag_app.eval.deterministic`) matched a required fact as a plain, normalised substring: "use
parameterized queries" is still a literal, contiguous substring of an answer that actually
says "do not use parameterized queries" — the check reported the fact as present when the
answer in fact negates it. Fixed by rejecting a match with a negation marker (EN
`not`/`no`/`never`/`cannot`/`without`/an `n't` contraction, ES
`sin`/`nunca`/`jamas`/`tampoco`/`ni`) anywhere in the SAME clause up to a few words before it,
UNLESS at least one other occurrence of the same fact in the answer is not negated. A first
version of this fix anchored the negation marker to the exact character position right before
the match, so one intervening filler or modal word ("do **not actually** use X", "no **debe**
usar X", "it is **not recommended to** use X") already defeated detection — that narrower real
boundary was corrected by scanning a bounded same-clause WORD window instead (clause
boundaries are `.`/`;`/`:`/`,` and the conjunctions `but`/`pero`/`sino`), so it survives 1-2
filler/modal words. Widening the window to WORDS instead of characters then over-fired on set
phrases built on a negation marker that are not themselves negating the fact that follows —
"Without further ado, use X.", "Never forget to use X." — caught by a DA re-check; fixed by
treating a comma as a clause boundary too, plus a fixed list of idioms that are not a real
negation even when the comma is missing (`without further ado/doubt/question/fail`,
`sin duda`/`sin falta`, `never forget`, `no olvides`/`nunca olvides`). Double negation ("not
uncommon to use X", "no es raro usar X") and the "not only X but also Y" / "no solo X sino
tambien Y" correlative are matched as fixed exceptions the same way. **The boundary that
remains, for the record:** the window is bounded to the CURRENT clause only (a negation several
clauses earlier in a long answer is correctly ignored by design), and the marker/exception
lists are fixed phrases, not open-ended NLP — a negation, or a negation-marker idiom that is
not a real negation, expressed through wording none of those lists cover is out of scope for a
plain-Python check and would need the judge instead; see
`backend/tests/test_eval_deterministic.py` for the exact covered/uncovered cases.

**User review of a sample.** 10 of the 40 items (at least 3 sufficiency, 2 Spanish, 2
ungrounded) were picked for the user's own review, written to a short private sheet outside
this repository; the user's verdicts are not invented here and the sample's own agreement
check stays pending until they are recorded.

**Exam thermometer.** Repeated same-exam runs measuring per-item flip rate is private
tooling, kept outside the public repository alongside the project's other maintenance
scripts — never blocking, and reading its engine from `eval/exam_env.toml` rather than
hard-coding Ollama (the same rule every other piece of this exam environment already follows:
a future alternative inference engine must work with the same thermometer unchanged).

## Shadow exam now blocks promotion and verifies its own cache (2026-12-23)

The eval-gates review found the corpus shadow exam (`rag_app.eval.shadow`, `corpus-change`
skill step 3) structurally unable to block a promotion: `main()` always returned 0 regardless
of its own diff, and the cache it reads for the active side's results was trusted with no
check at all that it came from the current corpus version or golden-set content.

**Blocking exit code.** `shadow.main` now exits 1 when the diff contains any `pass_to_fail`
item, unless every one of those ids is listed in `--accept <id> ...` together with
`--accept-ref <ref>` — both the accepted ids and the decision reference are written into
`shadow_report.json` so the acceptance is on the record next to the ids it covers, never a
bare "trust me" in a terminal. `scripts/promote_corpus_version.sh`'s own invocation of this
module never passes `--accept`: its existing generic "any non-zero exit from the shadow
step refuses to activate" check (already there before this block, for a crash) now also
catches a real `pass_to_fail` finding, with no script change needed. `--accept` is for the
STANDALONE shadow-exam run the skill's step 3/4 triage already calls for; a relabel accepted
there is recorded in the golden set itself (with its own DEC row, skill step 4) before the
next promotion attempt, never passed through to the promotion script as a live override.

**Cache provenance.** `rag_app.eval.gate` now writes `corpus_version` (resolved from the
SAME session `evaluate()`/`evaluate_dialogues()` just searched), both golden-set file
sha256 hashes (`golden_set_sha256`, a new public helper) and the run's own `verdict`
(`PASS`/`FAIL`/`update-baseline`) into `results.json`/`golden_set_v2_results.json`.
`run_shadow_exam` only reads the cache when all four match the CURRENT active version and
golden sets and the verdict is exactly `PASS`; any mismatch (a stale hash, a different
active version, a FAIL or `--update-baseline` run) re-runs the active side instead of
comparing against data that was never verified, or was verified against something else.

**Missing-counterpart classification.** An id present only on the candidate side (missing
from the active cache) is `new_item`; an id present only on the active cache (dropped from
the candidate's own golden-set resolution) is `removed_item` and is now listed in the
report — both used to be silently folded into `unchanged`, which hid exactly the two cases
a shrinking or stale golden set would produce.

### Self-reported boundaries

- **The corpus-version lookup for cache provenance is best-effort.** `gate.py`'s
  `_active_corpus_version_or_none` swallows any exception from the DB lookup (several
  pre-existing gate tests pass a minimal session double with no real `execute`) and writes
  `corpus_version: null` instead of crashing the gate over ancillary bookkeeping metadata.
  The failure direction is safe either way: a `null` version can never equal a real active
  version, so `run_shadow_exam` simply never trusts that cache and re-runs the active side.
- **`--accept`/`--accept-ref` never reaches `promote_corpus_version.sh`.** By design (see
  above) — but it means there is currently no scripted path from "the operator has reviewed
  and accepted N `pass_to_fail` ids" to "the promotion proceeds" other than editing the
  golden set itself before re-running the script. That is the existing `corpus-change` skill
  discipline (triage happens before the one promotion, never at promotion time), not a new
  gap this block introduces.

## Candidate model exams can never clobber the active model's own cache (2026-12-24)

A post-merge review found that `rag_app.models_catalog.exam_gate.run_model_exam` (a per-model
exam runner, dormant today — it has no caller outside its own module and tests) overrides
`LLM_MODEL` to point the golden-set v2 exam at a CANDIDATE catalogue entry and then calls
`gate.main([])` unmodified. Before this fix, that call wrote the candidate's own answers into
the exact same `eval/results.json`/`eval/golden_set_v2_results.json` that the cache-provenance
check described above (2026-12-23) trusts as "the ACTIVE model's last real gate run" — the
provenance match was on `corpus_version` + both golden-set hashes + `verdict == "PASS"` alone,
with no model identity at all, so a candidate run with the same corpus version and golden set
could silently replace the active model's cached evidence with a different model's answers.

**Two independent fixes, applied together (defence in depth, not either/or).**

1. **Explicit, traversal-proof path isolation — never a mutable global.** `gate.main()` now
   accepts optional `results_path`/`v2_results_path` keyword arguments (defaulting to the
   existing `RESULTS_PATH`/`V2_RESULTS_PATH` module attributes, read at call time, so every
   existing caller/test is unaffected). `run_model_exam` computes a candidate-only directory
   (`eval/candidates/<sanitised slug>-<12 hex chars of the RAW model id's own sha256>/`, see
   `exam_gate._candidate_results_dir`) and passes it to `gate.main()` as these EXPLICIT
   arguments — it never mutates `gate.RESULTS_PATH`/`gate.V2_RESULTS_PATH` at all. Two
   candidate exams, or a candidate and a real active gate run, can therefore run
   **concurrently in the same process** and never race over shared mutable state, not just
   "never clobber the same file" (an earlier version of this fix redirected the module globals
   for the call's duration, which protected against two SEQUENTIAL calls but not two
   overlapping ones in the same process — a devil's-advocate review caught this and it was
   fixed before merge). The directory name's hash suffix is derived from the RAW id, never
   just the sanitised slug, so two ids that sanitise to the same (or an empty) slug still get
   two different directories; the slug alphabet excludes `.` and `/` entirely, so it can never
   spell `.` or `..` or add a path component (the earlier version's sanitiser allowed `.`,
   so a model id of exactly `".."` passed through unchanged and resolved to `eval/candidates/..`
   == `eval/` — the active results directory; also caught before merge). As a final,
   independent safety net, `_candidate_results_dir` asserts the resolved directory is inside
   the resolved `eval/candidates` root before returning it, failing closed rather than trusting
   the construction above alone.
2. **Model identity in the cache key.** `gate._write_results_provenance` now also writes
   `active_model` (`Settings.llm_model` / `LLM_MODEL` at the time of the run, read fresh —
   `get_settings()` is uncached). `rag_app.eval.shadow._cache_is_fresh` now also requires this
   field to match the CURRENT active model before trusting a cached run; a missing field (a
   cache written before this fix) or a mismatched one (a different model, or the same model at
   a different engine tag/quantisation — treated as a different identity) both fail closed,
   same direction as every other provenance mismatch already described above.

**Corrupted cache files never crash the shadow exam.** `_load_cached_v1`/`_load_cached_v2` now
catch a malformed or non-object JSON cache file and treat it exactly like a missing one (re-run
the active side) instead of propagating the parse error.

### Self-reported boundaries

- **`run_model_exam` is dormant today.** No route, cron or script calls it yet (confirmed by
  the post-merge review that found this gap). Both fixes above apply regardless, since the
  provenance/path-isolation discipline has to exist before the first caller is wired up, not
  be retrofitted once it ships live.
- **The model identity is the literal `LLM_MODEL` string (engine tag), not a separate
  "digest" field.** The catalogue has no independent digest/hash per entry today; the engine
  tag already encodes the build/quantisation distinction this fix needs (two different tags
  of "the same" logical model compare as different identities), but a future catalogue change
  that reuses one tag for two different underlying artefacts would not be caught by this check
  alone.

## Output-language measurement (offline, no runtime check yet)

A security review had flagged that nothing in the pipeline verifies a grounded reply actually
comes back in the language the question was asked in — the router/prompt picks the language
upstream, but there was no independent check. Before building any runtime check, an offline
script (`rag_app.eval.language_measure`) measures how often question language and answer
language actually disagree over the eval artefacts already committed to the repo, so a
runtime control (if one is built) is sized against a real number instead of a guess.

**What it found.** No committed artefact holds a real model-generated final answer: the two
places a live exam run writes one (`golden_set_v2_results.json`, the per-item `artefacts/`
directory) are both gitignored, never committed. The only committed question/answer-shaped
pairs are `eval/judge_labels.jsonl` (hand-written judge-calibration candidates, English only)
and `eval/golden_set_v2.jsonl`'s per-turn `ground_truth`/`prepared_reply` (hand-written golden
REFERENCE answers, EN+ES, deliberately written to match the question's own language). Measuring
both gives, unsurprisingly, a measured mismatch rate of 0.000 over 66 scored pairs (2 more
undetermined, short text with no reliable signal) — because these are reference/calibration
text, not live system output, this number says nothing about real model behaviour; it only
confirms the measurement mechanism itself works (it correctly reports `match` on the real
Spanish question/answer pairs that exist, and correctly refuses to guess on short or
code/id-heavy text).

**Detection method.** A dependency-free stopword-ratio heuristic (no language-detection library
is a dependency anywhere in the backend) over text with fenced/inline code, URLs, `[n]`
citation markers and CVE/CWE/CAPEC/OWASP-category ids stripped first; fewer than 4 remaining
tokens, or a tie between the English- and Spanish-stopword counts, reports `"undetermined"`
rather than guessing — exactly the failure mode a review had flagged as the critical risk of
a cheap heuristic on this corpus's own CVE/OWASP/citation-heavy text.

**Recommendation for the runtime check's scope.** Because no committed data shows the real
post-model rate, the next step should reuse this exact script against a real exam run's
`golden_set_v2_results.json`/`artefacts/` output (both already carry `answer_text`/`reply_text`
plus the turn's `language`; no new run mechanism is needed, just pointing the same loader at
that schema) before deciding whether a runtime guard is justified at all. If a non-trivial
real mismatch rate is found, size the runtime check to the SAME exclusions this offline script
already applies (code/ids/citations/urls/short-answer ignored) so it does not fire on the
corpus's own legitimate OWASP/CVE-heavy content — the exact false-positive risk a prior review
raised against building that check blind.

### Self-reported boundaries

- **Zero real-world signal today.** The measured 0.000 rate is over reference/calibration text
  written to already match, not live model output — it must not be read as "the real system
  has no language-mismatch problem." It only validates the measurement tooling itself.
- **English-only judge-calibration data.** `judge_labels.jsonl` has no Spanish rows, so its
  contribution to the measured rate carries no cross-language signal at all.
- **Stopword-ratio heuristic, not a real detector.** Short, highly technical, or heavily
  code/id/citation-laden text is intentionally reported as undetermined rather than guessed;
  a production-grade detector (if ever needed beyond this offline measurement) would need a
  larger evaluated stopword/n-gram set or a dedicated library, not assumed here.

## Per-item retrieval trace + a one-off determinism check

Context item 3 above ("a failed exam item's only diagnostic trail was an aggregate metric
number") is closed here for the chunk-level detail an aggregate score has always discarded:
which chunks were retrieved, in what order, with what score, which of them the answer actually
cited, and whether the correctness verdict came from a real LLM judge call at all.

**What the trace stores.** `rag_app.eval.trace.build_retrieval_trace` is a pure function
(no LLM call, no DB access) called from `eval.runner.evaluate`/`evaluate_dialogues` right after
an item/turn's answer and judge verdict are already computed — attaching it can never change a
score, because nothing in `eval.metrics.compute_metrics`/`compute_dialogue_metrics` reads it.
Per item/turn, as a plain JSON-serialisable dict on `ItemResult.trace`/`DialogueTurnResult.trace`
(threaded into the existing per-item artefact row `eval/gate.py`'s `_write_v1_artefacts`/
`_write_v2_artefacts` already write — never a second artefact file):

- `retrieved`: `[{chunk_uid, heading (truncated to 200 chars), score, rank}]`, in the EXACT
  order `reranking.retrieve()` returned (the post-rerank order, not the pre-rerank fusion
  order — that is what actually reached the model/user, and what an "explain a failure" trace
  needs to reconstruct).
- `cited_chunk_uids`: the chunk ids the answer's own `Citation` list names.
- `cited_not_retrieved`: any cited id NOT in `retrieved` — a real, known failure class
  (citing outside the retrieved range) surfaced explicitly instead of silently dropped.
- `correct` / `abstention_no_claims`: the same plain booleans already on `ItemResult`/
  `DialogueTurnResult`.
- `verdict_source`: `"llm_judge"` (the correctness judge was actually called — only possible
  for an answerable, non-abstained item), `"deterministic_abstained"` (the item abstained, so
  `eval.runner` set `correct=False` directly — no judge call happened at all, covering every
  abstention cause including a deterministic groundedness short-circuit upstream — never
  silently attributed to the LLM judge), or `"not_applicable"` (an unanswerable item/turn —
  `correct` is always `None`).

No secret/PII risk: every input is the exam's own synthetic golden-set corpus, never a real
account. The trace never stores a chunk's own body text, only its id/truncated heading/score —
bounded size regardless of how long the underlying corpus text is.

**Self-reported boundary.** `verdict_source` distinguishes "an LLM judge call happened" from
"it did not" for the correctness verdict precisely (derived from `answerable`/`abstained`,
already known to the runner with no new instrumentation) — it does NOT separately distinguish,
for a non-abstained `grounded=False` answer, whether `generation.check_groundedness`'s own
deterministic rank-claim short-circuit or its LLM groundedness judge decided that groundedness
verdict: both map to the same `abstention_reason="contradictory_evidence"` one layer up and
neither is currently surfaced past `generation.answer_from_chunks`'s boundary. Resolving that
finer distinction would mean exposing additional internal state from `generation.py`, outside
this change's own scope (`eval/gate.py`/`eval/trace.py`/`eval/runner.py`/`eval/metrics.py`
only) — left for later if a real failure ever needs it.

### Determinism check

Every call this pipeline makes already pins `temperature=0.0` (the answer call in
`generation.answer_from_chunks`, the groundedness check inside it, the correctness/no-claims
judges in `eval.judge`) — the fixed-seed/temperature-0 determinism story phase 14's own ADR
already tells (see "Related" above). This asks whether reality actually lives up to that
promise: `rag_app.eval.determinism_check` (a standalone script, same convention as
`validate_groundedness.py`/`validate_judge.py` — **not** wired into `scripts/gate.sh`'s
per-run steps, proportional rigour, a one-off measurement) runs each golden-set item's
retrieve + answer 3x and compares (a) the post-rerank chunk-id ranking and (b) the exact answer
text. A scripted `prepared_reply` item is skipped (nothing real to repeat); one run's own
exception is reported as that item's `"error"` status without aborting the check for every
other item. A purely cosmetic citation-bracket-order difference (same cited-chunk SET,
different `[n]` order) is reported as `"differs"` on the raw, exact-text signal (the honest raw
signal this check is meant to give) with a SEPARATE `citation_set_stable` flag alongside it,
rather than either hiding it or overstating it as full instability.

**Real result** (one run against the committed `eval/golden_set.jsonl`, 17 items, local Ollama
qwen2.5:7b-instruct-q4_K_M + bge-m3, full report committed at `eval/determinism_check.json`):
10 stable, 5 differ, 2 skipped (scripted), 0 errored. For every one of the 5 differing items
(`sqli-prevent`, `sqli-prepared`, `sqli-least-priv`, `injection-what`, `bac-prevent`) the
post-rerank ranking AND the cited-chunk set were identical across all three runs —
`ranking_stable=true`, `citation_set_stable=true` — only the exact answer text's wording
differed (`text_stable=false`). So the real instability found here is in the model's own
generated phrasing, at the local Ollama serving stack, not in retrieval/reranking and not in
which sources the answer actually used.

**The gating rule, applied:** repeated runs become part of the regular exams ONLY if this
check's `differs` list is non-empty. This run's `differs` list is non-empty (5 items) — repeated
runs should join the exams for those items; deciding exactly how (every item vs. only the
affected ones, and whether the wording-only nature of the difference changes the right answer)
is a follow-up decision, not made here. A nightly thermometer already run elsewhere (a
DIFFERENT mechanism — run-to-run flip-rate stability over many nights, not a one-off
temperature-0 sanity check) keeps reporting flip-rate only; if a future, larger determinism run
ever finds differences in retrieval ranking or the cited-chunk set itself (not just wording), it
would need to become a per-item *averaged* metric instead.

### Repeated-run averaging + a measurable wording-only criterion

Follow-up to the finding above: repeated runs now actually join the exams for exactly the
5 items the real run found unstable, and "wording-only" is checked instead of assumed.

**Repeat-and-majority-vote (`rag_app.eval.runner.evaluate`).** `rag_app.eval.determinism_check.
load_unstable_item_ids` reads the committed report's own `differs` list (a missing/unreadable
report returns an empty set — fail-safe, never a crash). For an item in that set, `evaluate`
reuses the SAME retrieved chunks (retrieval itself was already found stable for every one of
these items — only the answer/judge step repeats) to call answer+judge `REPEAT_RUNS` (3) times
total and resolves the final `correct` verdict by `majority_vote`: more True than False wins; an
exact tie is resolved to `False` — conservative, since the gate should never call an item
"correct" when the repeats themselves could not agree. Every other item still runs once, exactly
as before (bounded cost — repeats never touch an item outside the flagged set).

**A measurable criterion for "wording-only" vs "substantive" (`rag_app.eval.
determinism_check.check_item_determinism`).** The previous run's report only ever compared raw
answer text byte-for-byte and never looked at whether a differing text still meant the same
thing — "wording-only" was the senior's plausible reading of one local run's output, not
something the committed data proved. This block adds `judge_verdict_stable`: the SAME
already-validated `judge_correctness` call (`eval/judge.py`, "ignore wording ... judge only
factual agreement") is run against each of the `RUNS` answer texts; if every run's judge verdict
agrees despite the differing text, that is independent, measurable support for "wording-only"
(`judge_verdict_stable=True`); if the judge itself disagrees across runs, "wording-only" is
disproved (`False`) — the difference changed the factual outcome an independent judge assigns,
not just its phrasing. `None` means no judge verdict was available to check (e.g. every run
abstained). The report's own `wording_only_items`/`substantive_items`/`unverified_items` lists
sort the `differs` items by this criterion. Up to 2 distinct answer texts are also persisted per
item (`sample_answers`) so the actual wording difference can be inspected directly, not only
trusted via a boolean.

**Self-reported boundary.** The committed `eval/determinism_check.json` artefact itself still
reflects the PREVIOUS real run's schema (no `judge_verdict_stable`/`sample_answers` — that data
was never captured by the old run, and a judge verdict is a new LLM call this block could not
make without a live Ollama/DB stack). The new fields and the `wording_only_items` aggregate will
only be populated the next time `determinism_check.py` is actually re-run against the live
stack; until then, `rag_app.eval.runner.evaluate`'s repeat-and-majority-vote logic still works
correctly off the existing `differs` list alone (it does not need the new fields), but the
"wording-only vs substantive" question for the 5 already-flagged items remains unanswered by
the committed data, only answerable by code, until that re-run happens.
