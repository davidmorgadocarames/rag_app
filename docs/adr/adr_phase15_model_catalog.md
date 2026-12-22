# ADR phase 15 — Model catalogue backend (block 15-model-be, T15.16.1)

- **Status:** Done (backend + API only, dormant). One reviewed, git-tracked catalogue file
  (`backend/src/rag_app/models_catalog/catalogue.yaml`), the availability rule
  (`rag_app.models_catalog.catalog`), one dormant HTTP surface (`GET /models`,
  `GET`/`PATCH /conversations/{id}/model`), one migration (`conversations.model_id`,
  `*_conversation_model`, numbered at merge time), and the `models:retire:<id>` switch's first real caller.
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
claim fails `--full`/CI, not merely a unit test. Parsing fails closed: `enabled`/
`eval_passed` must be real YAML booleans (a quoted `"false"` is refused, never coerced to
`True`) and every evidence value must be a non-empty string (`null`/`"None"` refused) —
anything else is a `CatalogueError`, which fails the gate. The one shipped entry
(`qwen2.5-7b`, the project's existing default model) cites durable evidence only: the
`secrag/gate-full` commit status of the `--full` run on the commit that ships it (log under
`~/secrag-gate-logs/gate-<UTC stamp>-<pid>.log`) and the model pin in `eval/exam_env.toml`
(name + digest, checked by the `exam-env` step) — never the git-ignored results file every
run overwrites. A unit test keeps the shipped claim consistent with that pin. The exam that
already runs against the pinned default model on every `--full` is the "eval gate"
T15.16.1's wording refers to; there is no per-model exam runner yet, so `eval_passed` is a
human-attested flag backed by that run; a *failed* exam auto-switching a model off is
16b-catalogue's job (DEC-092 C7), not this one.

**`engine_model_name` is engine-specific.** Today it holds an Ollama tag
(`qwen2.5:7b-instruct-q4_K_M`). DEC-124 makes the offered catalogue vLLM-only, and T16.8.4
keys catalogue rows per (model, quantisation, engine), so the field's value — and probably
its shape (one row per engine) — changes in 16b-catalogue/16b-vllm. Harmless while dormant:
nothing calls `build_chat_client` from a live request yet.

**Retire reuses the existing switch for real.** `rag_app.switches.store.models_retire_id`/
`is_model_retired` already existed (15-switches-be) but had no real caller —
`admin_switches.py`'s own `NOT_YET_ENFORCED_PREFIXES` comment named this block as the
expected trigger for removing `"models:"` from that tuple. `available_models` is now the
switch's first real caller. **`"models:"` deliberately stays in `NOT_YET_ENFORCED_PREFIXES`**,
and `GET /admin/switches` keeps reporting a `models:` switch as `enforced: false` — that is
correct, not cosmetic: in the prod shape the catalogue routes are dormant and generation
never reads `model_id`, so retiring a model changes nothing a real user experiences. The
prefix is removed by the block that wires `model_id` into generation and un-dorms these
routes, never by a tiny-fix block.

**`model_id` is read/written via `text()`, never the ORM.** `rag_app.db.models.Conversation`
was owned by a concurrently-running block at the time this was written (the project's
parallel-worktree rule forbids editing another running block's declared files) — the same
precedent `rag_app.sessions.create_session` already established for `users.last_login_at`.
The column (migration `*_conversation_model`, expand-only, nullable `text`) needs no new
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
- **A retire is not yet enforced for users** — hence `"models:"` stays in
  `admin_switches.py`'s `NOT_YET_ENFORCED_PREFIXES` (see "Decision" above) until the
  generation-wiring block lands.
- **The dormant routes are outside `tests/security/test_ownership_suite.py`** (that suite
  walks the prod-shape app, where they are not mounted); the cross-user 404 is proven by this
  block's own `db` test instead, until the routes un-dorm and the suite picks them up.
- **PyYAML is only a transitive production dependency** (via `uvicorn[standard]`); the
  catalogue and the eval gate import it directly. Declaring it directly needs a requirements
  file outside this block's files — left as a follow-up.

## Living-graph additions (not in this block's original declared `touches`)

- `backend/src/rag_app/api/features/models.py` — the mandatory one-line discovery shim
  every non-core feature router needs (`reqpanel.py`/`stream_v2.py`/`switches.py` are its
  siblings); without it `api/models.py`'s router is never imported, so `register_router`
  never runs and the feature is unreachable even in preview-all.
- `docs/adr/adr_phase15_model_catalog.md` (this file) — every other phase-15 feature block's
  `touches` names its own ADR file explicitly; this block's omission looks like an oversight
  in the plan, not a deliberate decision.

Both are flagged for the orchestrator to add to the graph (F59); neither widens this block's
actual scope — see this block's report for the full living-graph note.
