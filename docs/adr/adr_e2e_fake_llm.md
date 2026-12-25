# ADR: the gate's browser tests use a fake chat provider; one spec keeps the real model

- Status: accepted (DEC-170, 2026-12-22)
- Block: `e2e-fake-llm` (pulls T16.3.3 "Fake LLM provider" forward from block 16-D)

## Context

The gate's `e2e` step drives real browsers through the real BFF and backend. Five of its
specs waited on the real local model (up to 60 s for "Sources"), and the step shares one
machine with ~78 headless Chromium processes and other agents' gates. Under load (load
average 14-130 on 28 cores) those waits timed out, while the same specs passed when the
machine was idle (status/failures.md F94, F95, F103, F117). Each false failure cost hours of
re-runs.

## Decision

1. **`LLM_PROVIDER=fake`** selects `rag_app.llm_fake.FakeChat`, a deterministic
   `ChatClient` (`backend/src/rag_app/llm_fake.py`). It sits behind `make_chat_client`, the
   same seam as the real providers, and implements the provider-agnostic `ChatClient`
   protocol -- never an Ollama or vLLM wire format -- so it survives the Ollama -> vLLM
   switch unchanged. Replies are keyed on `call_type`:
   - `answer`: one sentence citing every numbered context block in the prompt
     (`[1] [2] ...`), or `INSUFFICIENT_CONTEXT` when the prompt carries none (the abstention
     path);
   - `groundedness`: `GROUNDED` / `SUFFICIENT`;
   - `rewrite`: the query unchanged;
   - every `chat_json` call (router, conversation memory): the caller's own safe
     `fallback`, validated against the schema through the same parse/validate path the real
     providers use (the router's fallback is the conservative `security` intent, so a
     security question still reaches retrieval and generation);
   - anything else: a fixed short sentence.
   Every answer carries the marker `(fake LLM provider)`. Streaming yields word by word
   with a fixed 10 ms pause, and fills the `Usage` accumulator with deterministic counts.
2. **Only the chat tier is faked.** Embeddings and therefore retrieval and rerank stay
   real; the gate still needs the native Ollama for `/api/embed`.
3. **Fail closed in production.** `ENV=prod` with `LLM_PROVIDER=fake` is refused twice:
   `validate_api_settings` stops the API from starting (the Azure and container
   deployments run `ENV=prod`, and `ENV` defaults to `prod` when unset), and
   `make_chat_client` itself refuses to build the fake, so a Job or CLI that never runs the
   API start-up checks cannot reach it either.
4. **The gate's e2e backend runs on the fake** (`scripts/gate.sh` `e2e_start_backend`,
   `LLM_PROVIDER=${E2E_LLM_PROVIDER:-fake}`). The `security-headers`, `zap-baseline` and
   `email-e2e` steps share that helper and also get the fake; none of them asserts model
   output.
5. **One spec keeps the real model.** `frontend/e2e/real-llm.spec.ts` (tag `@real-llm`)
   runs in its own Playwright project `real-llm` (one worker). `step_e2e` runs it in a
   second pass after the main one, restarting only the backend with
   `E2E_LLM_PROVIDER=ollama` (same port, same keys, same frontend). It asserts a streamed
   answer with sources and the absence of the fake's marker.
6. **The admin dashboard's "LLM provider" health probe recognises the fake as a third,
   explicit state** (`rag_app.features.probe_llm_provider_configured`): `ok`, "configured:
   fake (test-only, ENV=dev)" -- never the generic "down: unknown LLM_PROVIDER" a browser
   walk would otherwise hit on every e2e run, surfacing as a false Critical alert on the
   dashboard. Reporting it `ok` never hides a real-provider outage in a non-fake
   environment: the same two fail-closed checks above mean `LLM_PROVIDER=fake` can only ever
   be live in the same dev/e2e process that chose it on purpose.

## What the browser tests no longer prove

- That the real model's wording, citation habits, abstentions or language choice render
  correctly in every UI flow. Only one flow (login -> one security question -> sources)
  sees a real model.
- Router and memory behaviour in a browser: the fake always takes the router's
  conservative `security` fallback and never updates the conversation summary, so a
  follow-up or clarification flow driven by the model is not exercised by e2e.
- Real model latency in the UI (the wake-up banner specs still exercise slow responses,
  but through `page.route()` holds, as before).

## Where real-model behaviour is still covered

- `eval` (golden set, groundedness, citations, abstention), `adversarial-eval`, the
  dialogue eval and the exam v2 steps call the real model directly.
- `latency` measures real p95 times.
- The `@real-llm` spec keeps one end-to-end browser proof on the real model.

## Self-reported boundaries

- A model change that breaks only rendering (not the eval scores) is seen later -- in the
  `@real-llm` spec or by a person -- not in each affected spec.
- The fake can drift from the real contract (e.g. a new `call_type` or a new answer format
  rule). Unknown call types get the generic sentence; a new required format would show up
  as an e2e failure on the fake, and the eval steps still check the real model.
- The `@real-llm` pass restarts the backend; a bug that only appears when the fake and the
  real provider share one process cannot exist by construction, since one process only ever
  holds one provider.
- `FakeChat` replies in English only; a Spanish-language UI flow on the fake sees an
  English answer.
- Planned follow-up (16b-bench, T16.8.5): a timing profile on top of the fake for load
  tests.
