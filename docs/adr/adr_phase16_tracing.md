# ADR phase 16 — Per-request pipeline tracing (anonymous metadata only)

- **Status:** block 16-T (T16.5.4, T16.5.5, T16.7.9) code-complete on `next`, not yet released.
  Tracing ships **off** (`TRACING_ENABLED=false`) on every target.
- **Related:** [ADR phase 11](adr_phase11_stability.md) (`rag_app.timing`'s per-stage latency
  hooks and the Prometheus histograms this reuses), [ADR phase 06](adr_phase06_gdpr_erasure.md)
  (why external stores must not hold personal data), `deploy/langfuse/README.md`.

## Context

Per-stage latency already exists as one JSON log line and Prometheus histograms per answer
(`rag_app.timing`, `rag_app.metrics`), but there was no way to look at ONE request end to end:
which stages ran, in which order, which step was slow, which ones failed. Per-request tracing
had been promised to "16-F" in Phase 13 and never got a task. The upcoming chat loop and
conversation state, and Phase 17's agents, need the same view for loop iterations and graph
nodes.

Hard constraints: no user text, no personal data and no secrets may leave the process (an
external trace store cannot be reached by per-user crypto-shredding); the app and the gate must
never need a trace backend; the solution must not depend on the inference engine (Ollama now,
vLLM later) or the corpus domain.

## Decisions

1. **Spans come from the existing timing hooks.** `timing.recorder` opens the `request` root
   span, `timing.stage`/`record` one span per stage, `timing.step`/`record_step` one child span
   per step. The pipeline code (`generation.py`, `retrieval.py`, `reranking.py`) needed no
   tracing calls; whatever is timed is traced, with the same vocabulary. Like timing, spans
   only exist inside an active recorder.

2. **Generic span names per pipeline stage**, so later blocks add spans without renaming:
   `request` (root), `router` (`classify`), `retrieval` (`embed`, `hybrid_search`), `rerank`
   (`rerank_load`, `rerank_inference`), `generation` (`generate`, `responding`),
   `groundedness`; the precise timing stage is the `secrag.stage` attribute. Steps keep their
   own names (`build_prompt`, `llm_verdict`, `token_stream` ...). Reserved for the next blocks:
   `memory`, `loop_iteration` (chat loop), agent node / tool spans (17-C2, T17.1.7) — all through
   the same `tracing.span(name, attributes)` call and the same allow-list.

3. **Closed attribute allow-list, checked by key AND value shape** (`ALLOWED_ATTRIBUTES` in
   `rag_app/tracing.py`): `secrag.stage`, `secrag.step_stage`, `secrag.streaming`,
   `secrag.outcome`, `secrag.error_type` (exception class name only, never the message),
   `secrag.ttft_ms`, `secrag.intent`, `secrag.model`, `secrag.loop_iteration`,
   `secrag.chunk_ids`, `secrag.chunk_scores`, `gen_ai.usage.input_tokens`/`output_tokens`,
   the two overflow counters, and `secrag.exam_run_id`/`secrag.exam_env_hash` (DEC-090 D4).
   Strings must be short code identifiers / labels without whitespace, numbers finite, lists of
   ints/floats of at most 64 items. Anything else is dropped and counted
   (`secrag.dropped_attributes`), never exported. Span names must be snake_case identifiers.
   The resource carries only `service.name=secrag-backend`.

4. **Anonymous by construction.** No user id, e-mail, IP, conversation or session id — the row
   text listed "request/conversation ids", but a conversation id links traces to a user and is
   left out (DEC-071: "no user-linked ids"). Trace and span ids are random per request
   (`secrets.token_hex`). Consequences: the traces hold no personal data, so there is no X3
   purge step, no entry in the data export and nothing for erasure to reach (documented
   exemption); the privacy page (`frontend/app/privacy/page.tsx`) names the telemetry.

5. **Off by default, never required, never fails a request.** Disabled, `tracing.span` is one
   `None` check: no exporter, no thread, no network. Enabled, a finished trace goes into a
   bounded queue (256 traces; full = dropped and counted) and a daemon thread POSTs batches;
   any export error is logged by exception class only. Remaining traces are flushed at
   interpreter exit (`atexit`, bounded by `TRACING_TIMEOUT_SECONDS`). A trace is capped at 512
   spans (the root is always kept and carries `secrag.dropped_spans`).

6. **Fail-closed configuration** (`rag_app/settings/tracing.py`): enabled without
   `TRACING_ENDPOINT`, `TRACING_PUBLIC_KEY` or `TRACING_SECRET_KEY`, with credentials in the
   URL, a non-http(s) scheme, or plain `http` to a non-local host (the Basic-auth keys would
   travel in clear) is refused, naming settings only. Plain `http` is accepted for loopback,
   single-label container names and `host.docker.internal`/`host.k3d.internal`. Not a
   `dev_only_flag`: with no personal data and the operator's own collector, a production
   operator may turn it on.

7. **Langfuse, self-hosted, on demand** (DEC-071 → DEC-077 → DEC-123: the Langfuse Cloud
   variant for Azure is dropped with Azure frozen). `deploy/langfuse/compose.yml` is a trimmed
   copy of the official v4.101.0 file: every secret required from a generated `.env` (no default
   passwords), only `127.0.0.1:3100` published (3000 is the app frontend), images pinned by
   digest, Langfuse's own telemetry off, `restart: "no"`, headless first start that creates the
   project keys the backend uses. It runs outside k3d (ClickHouse alone wants ≥ 8 GiB per the
   upstream guide; the k3d budget is ~8 GB) and never together with k3d or `gate.sh --full`.
   Why Langfuse over LangSmith: open-source core (MIT outside `ee/`) that can be self-hosted at
   no cost, native OTLP ingestion, LangGraph-compatible for Phase 17; LangSmith is
   SaaS-first and its self-hosting is an enterprise licence.

8. **Plain OTLP/HTTP JSON over the already-pinned `httpx`, not the OpenTelemetry SDK.** The row
   text named the OTel SDK + OTLP exporter. The exporter needed here is ~60 lines (encode
   finished spans as an `ExportTraceServiceRequest`, POST to `<endpoint>/v1/traces` with Basic
   auth); the SDK + `opentelemetry-exporter-otlp-proto-http` would add five or more packages
   (proto, protobuf, googleapis-common-protos, requests …) to the hash-locked runtime
   requirements, i.e. new supply-chain surface for no extra function. The wire format is the
   standard one, so any OTLP/HTTP collector (OTel Collector, Tempo, Jaeger, Langfuse Cloud)
   replaces Langfuse by changing `TRACING_ENDPOINT` and the keys. If a later block needs OTel
   context propagation across processes, switching to the SDK only changes `rag_app/tracing.py`.

9. **The gate never exports.** T16.5.5's test (`backend/tests/test_tracing_pipeline.py`) runs
   one question through the real `answer_question`/`answer_question_stream` (retrieval and the
   LLM faked) into an `InMemoryExporter`: exact span tree (10 spans, stage names), a recursive
   scan of the whole OTLP body for the question/answer/chunk marker words, and two negative
   controls (a span that does carry text fails the scan; text offered through the public API
   is dropped). The manual check with Langfuse up is in `deploy/langfuse/README.md`.

## Known limitations

- **Attribute coverage:** spans carry stage/step names, timings, streaming, outcome, error
  class and the model name. Intent, token counts and chunk ids/scores are allow-listed but
  only appear once the pipeline sets them (`tracing.set_attributes` at the call sites in
  `generation.py`), which this block did not change.
- **Same-process context only:** spans follow `contextvars`, exactly like the timing hooks they
  share; work handed to another thread or process without copying the context is not
  attached to the trace (none exists in the answer path today).
- **Best-effort delivery:** a full queue, a down collector or a hard kill loses traces by
  design; the exit flush is bounded by the HTTP timeout.
- **The local Langfuse is heavy:** six containers (Postgres, ClickHouse, Redis, MinIO, web,
  worker). Measured RAM: not yet measured in this block (see the block record); upstream
  recommends 16 GiB / 4 cores for the full stack.
- **Plain-http allowance** trusts single-label hostnames as "local"; an operator who points
  `TRACING_ENDPOINT` at a remote host through such a name (e.g. a search-domain alias) sends
  the keys in clear — use https for anything that is not on the same machine.
- The JSON encoding was checked against the OTLP specification and Langfuse's documented OTLP
  endpoint; the live end-to-end check is the manual one above (not part of any gate).
