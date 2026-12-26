# ADR phase 16b — Model catalogue performance rows + per-model exam runner

- **Status:** Done (schema + runner, metadata-level only; no wiring into a scheduled/CI
  job yet — see "Self-reported boundaries" below).
- **Related:** `docs/adr/adr_phase15_model_catalog.md` (the catalogue file and the
  availability rule this block extends); `backend/src/rag_app/eval/gate.py` (the exam this
  block's runner reuses, never duplicates); `backend/src/rag_app/switches/store.py` (the
  `models:retire:<id>` switch, already a real caller via `available_models`).

## Context

The catalogue needed two things it did not have: min-specs/expected-performance figures per
model, and a way to run the existing exam against a model OTHER than whatever is globally
configured (there was no per-model exam runner before this block). Both numbers and models
are new: a Llama candidate (equivalent size to the existing default) has not been benchmarked
or chosen yet.

## Decision

**Performance is a new, optional list per catalogue entry, one row per (engine,
quantisation).** Each row carries `min_vram_gb`/`min_ram_gb`/`context_tokens`/`ttft_ms`/
`tokens_per_second` plus an `evidence` block tagged `"measured"` (needs `gpu`, `engine`,
`quant`, `date`, `report`) or `"approximate"` (needs `source`) — the same two-tag discipline,
and the same real-gate caller (`validate_catalogue_performance_claims`, called from
`eval.gate.main()` alongside the existing `validate_catalogue_eval_claims`), as the catalogue
already uses for `eval_passed`. **Every row shipped in this block is `approximate`**: no
dedicated multi-user GPU measurement run has produced a `measured` figure yet (that
measurement is a separate, later piece of work); a Llama placeholder (`llama-equivalent`,
`enabled: false`, `eval_passed: false`) ships alongside the existing default model so the
catalogue has a row to extend once a specific build is benchmarked and chosen, without
disturbing anything that reads the existing default entry.

**The per-model exam runner reuses the existing exam, never a second judge or scorer.**
`rag_app.eval.gate.main()` already runs the full golden-set v2 exam against whatever model
`Settings.llm_model` (the `LLM_MODEL` environment variable) names. `rag_app.models_catalog.
exam_gate.run_model_exam` scopes that SAME call to one catalogue entry's own
`engine_model_name` by overriding `LLM_MODEL` for the duration of the call and restoring it
afterwards (even on an exception) — no floor numbers, no judge logic, no golden-set handling
is duplicated.

**A failed exam retires the model; the switch, never the catalogue file.** `catalogue.yaml`
stays a reviewed, human-changed-only artefact (same discipline `adr_phase15_model_catalog.md`
already established) — an automatic process cannot write to it at runtime. On a failed exam,
`apply_exam_outcome` engages the existing `models:retire:<id>` switch (`admin_user_id=None`,
a clearly-worded `reason`) and records a security alert (`rag_app.alerts.events.
record_security_event`) so the existing alert-mail path picks it up. **A passed exam never
touches the switch.** This is deliberate, not an oversight: the product rule is that
only a person re-enables a retired model, so a human's deliberate retire and this automatic
one must be indistinguishable to anyone reading the switch panel — an automatic "pass" can
never silently undo either.

## Self-reported boundaries (not yet true, by design)

- **No scheduled or CI job calls `run_model_exam`/`apply_exam_outcome` yet.** This block
  builds and tests the runner itself (env override, pass/fail mapping, retire-on-fail,
  never-re-enable-on-pass); deciding *when* to run a per-model exam (on every push? a nightly
  job? only when a benchmark block measures a new candidate?) is a separate piece of work.
  Until that caller exists, a model is only ever retired by a person using the switch panel,
  exactly as before this block.
- **No `measured` performance row exists yet.** Every figure shipped here is `approximate`;
  the validator accepts a `measured` row (same shape, different evidence keys) the moment a
  real multi-user GPU measurement run produces one, with no schema change needed.
- **The Llama candidate is a placeholder.** `engine_model_name: "llama3.1:8b-instruct-q4_K_M"`
  is a plausible same-size tag, not a confirmed choice — it, the id, and every number under it
  may still change once a specific build is actually benchmarked.
- **`admin_switches.py`'s `NOT_YET_ENFORCED_PREFIXES` still lists `"models:"`.** Unchanged by
  this block, same reasoning the earlier ADR already recorded: nothing in the live generation
  pipeline reads a conversation's chosen model yet, so a retire (manual or automatic) changes
  nothing a real user experiences until that wiring lands.
