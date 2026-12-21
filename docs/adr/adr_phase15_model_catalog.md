# ADR phase 15 — Model catalogue backend (block 15-model-be, T15.16.1)

- **Status:** Done (backend + API only, dormant). One reviewed, git-tracked catalogue file
  (`backend/src/rag_app/models_catalog/catalogue.yaml`), the availability rule
  (`rag_app.models_catalog.catalog`), one dormant HTTP surface (`GET /models`,
  `GET`/`PATCH /conversations/{id}/model`), one migration (`conversations.model_id`,
  `0024_conversation_model`), and the `models:retire:<id>` switch's first real caller.
- **Branch:** `blk/15-model-be` (from `next` @ `e988744`).
- **Related:** `docs/adr/adr_phase15_switches.md` (the `models:` emergency-switch category
  this block makes a real caller of); `docs/adr/adr_phase15_dormant_mechanism.md` (`stage`,
  `rag_app.api.registry`); `rag_app.eval.gate` (the exam the catalogue's `eval_passed`
  claims are backed by).

## Context

DEC-123 (user, 2026-12-13 17:41: "Azure frozen = final, only hermetic close") dropped the
plan's original "Azure = existing deployments" branch for this block — there is no new
Azure deployment, and per 16b-vllm's own plan note the running engine (Ollama today, vLLM
later) is never shown to a caller. T15.16.1's own done-when is narrow: *an un-evaluated
model is never offered, and retire hides it.* T15.16.2 (the frontend picker + admin "Models"
panel) is a separate, later block; this one stops at "the choice is stored and validated
backend-side", shipped fully dormant (X13) so nothing changes for a live user yet.

## Decision

**A YAML file is the catalogue, not a table.** `enabled`/`eval_passed` change only by a
reviewed commit — the same discipline `rag_app.stage`'s own `stage` field already uses, and
the same reason the DB has no FK from `conversations.model_id` into it (there is nothing in
Postgres to reference). Validity is enforced at the application layer instead:
`rag_app.models_catalog.catalog.get_available_model` is the one function every write path
goes through; an unknown/disabled/un-evaluated/retired id all 404 the same way (no existence
leak), never a 500 or a silent null-id write.

**`eval_passed: true` needs evidence, checked by the real gate, not a bare flag.**
`validate_catalogue_eval_claims` fails any entry that claims `eval_passed: true` without a
non-empty `exam_date` + `report`; `eval.gate.main()` runs this check (cheap, no stack needed,
same early-exit shape as the existing quarantine-file check) so a reviewed-but-undocumented
claim fails `--full`/CI, not merely a unit test. The one shipped entry (`qwen2.5-7b`, the
project's existing default model) cites this block's own `gate.sh --full` run as its
evidence — the exam that already runs against the configured default model on every `--full`
is the "eval gate" T15.16.1's wording refers to; a *failed* exam auto-switching a model off
is 16b-catalogue's job (DEC-092 C7), not this one.

**Retire reuses the existing switch for real.** `rag_app.switches.store.models_retire_id`/
`is_model_retired` already existed (15-switches-be) but had no real caller —
`admin_switches.py`'s own `NOT_YET_ENFORCED_PREFIXES` comment named this block as the
expected trigger for removing `"models:"` from that tuple. `available_models` is now that
real caller. **Self-reported boundary:** this block did not edit `admin_switches.py` (not in
its declared `touches`; the living-graph rule means a file outside `touches` needs the
orchestrator to widen it first) — so `GET /admin/switches` still annotates a `models:`
switch as `enforced: false` even though retiring a model is, as of this block, actually
enforced. Cosmetic only (no functional gap): flagged as a one-line follow-up in this block's
report, not fixed here.

**`model_id` is read/written via `text()`, never the ORM.** `rag_app.db.models.Conversation`
was owned by a concurrently-running block at the time this was written (the project's
parallel-worktree rule forbids editing another running block's declared files) — the same
precedent `rag_app.sessions.create_session` already established for `users.last_login_at`.
The column (migration `0024_conversation_model`, expand-only, nullable `text`) needs no new
`PURGE_STEPS` entry: it lives on the `conversations` row itself, erased with it exactly like
`title_encrypted`/`summary_encrypted`.

**`llm.make_chat_client` grows one optional keyword, `model_override`.** Backward
compatible (`None` keeps every existing call site's exact behaviour — confirmed: every other
caller in the repo calls it with no arguments); the provider itself still comes from
`LLM_PROVIDER`, only the model/deployment name can be overridden. `rag_app.models_catalog.
catalog.build_chat_client` is the only caller today, and nothing in this block invokes it
from a live request — it exists so a future generation-pipeline wiring block has a ready,
tested function rather than needing to add provider-dispatch logic of its own.

## Self-reported boundaries (not yet true, by design — DEC-123/X13)

- **Nothing reads `conversations.model_id` to pick a chat client.** `/chat/stream`
  (`rag_app.api.conversations`) and `generation.answer_question_stream` are completely
  unchanged; a conversation's stored choice has no effect on the real pipeline yet. Wiring
  this in is a later block's job.
- **The whole HTTP surface is `stage="dormant"`** — invisible in the normal (prod) shape;
  only reachable with `create_app(preview_all=True)` (tests/review). T15.16.2 (frontend
  picker) is expected to be the block that reaches `launch_target` for this feature.
- **No admin-facing catalogue management endpoint.** Enabling/disabling/declaring
  `eval_passed` is a reviewed-commit edit to `catalogue.yaml`, not an admin UI action in this
  block — matches `rag_app.stage`'s own "changed only by a reviewed commit" discipline, and
  keeps this block to "backend + API only" per DEC-123. 15-model-fe may add its own backend
  surface if the admin "Models" panel needs more than `GET /models` exposes.
- **`admin_switches.py`'s `NOT_YET_ENFORCED_PREFIXES`** still lists `"models:"`, so
  `GET /admin/switches` under-reports enforcement for that one category (see "Decision"
  above) — a one-line, zero-risk fix outside this block's `touches`.

## Living-graph additions (not in the original `PARALLEL_PLAN.md` `touches`)

- `backend/src/rag_app/api/features/models.py` — the mandatory one-line discovery shim
  every non-core feature router needs (`reqpanel.py`/`stream_v2.py`/`switches.py` are its
  siblings); without it `api/models.py`'s router is never imported, so `register_router`
  never runs and the feature is unreachable even in preview-all.
- `docs/adr/adr_phase15_model_catalog.md` (this file) — every other phase-15 feature block's
  `touches` names its own ADR file explicitly; this block's omission looks like an oversight
  in the plan, not a deliberate decision.

Both are flagged for the orchestrator to add to the graph (F59); neither widens this block's
actual scope — see this block's report for the full living-graph note.
