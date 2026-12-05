# ADR phase 15 — Exam v2: environment manifest, deterministic checks, per-item artefacts (block exam-v2-gate)

- **Status:** Done for T15.17.2/T15.17.3/T15.17.4 — exam-environment manifest + `exam-env`
  gate step, P3 rule-based checks, per-item exam artefacts. Builds on `exam-quarantine`
  (T15.17.1, quarantine mechanism). `exam-v2-quality` (T15.17.5/T15.17.6 — groundedness-label
  guard, thermometer) is a later block.
- **Branch:** `blk/exam-v2-gate` (worktree-policy-v2, from `next`).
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
- **`required_facts`/codes checking is infrastructure-ready, not yet wired to real data.**
  `check_item`'s `required_facts` parameter defaults to `()` — a genuine no-op on
  `eval/golden_set.jsonl`/`eval/golden_set_v2.jsonl` today. Those two data files sit outside
  this block's declared `touches` (`eval/exam_env.toml` only, not the golden-set fixtures
  themselves); wiring real per-item required facts (e.g. an exact OWASP code like
  `"A01:2021"`) into the actual dataset is deliberately left to a follow-up block, through
  the living-graph process, rather than expanded here under time pressure.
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
