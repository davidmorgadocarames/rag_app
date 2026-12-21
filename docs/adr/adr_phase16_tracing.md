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
   bounded queue (256 traces; full = dropped, counted and logged) and a daemon thread POSTs
   batches of up to 8 traces, retrying 429/502/503/504 and network errors/timeouts up to 3
   attempts with 0.5 s → 1 s backoff or the collector's `Retry-After` (capped at 5 s); any
   other failure is logged by exception class + HTTP status only. Remaining traces are
   flushed at interpreter exit (`atexit`: normal exit and uvicorn's graceful SIGTERM/SIGINT
   shutdown; retries stop at shutdown) within ONE total deadline of 5 s
   (`_Pipeline.FLUSH_DEADLINE_S`, below Docker's 10 s stop grace): the flush runs in a daemon
   thread, so a hung POST is abandoned at the deadline and the traces still queued are counted
   as dropped. A forked worker drops the parent's pipeline AND unregisters the inherited exit
   flush (`os.register_at_fork`), so a child never re-exports the parent's copied queue. A trace is capped at 512 spans (the root is always kept and
   carries `secrag.dropped_spans`). Durations come from the monotonic clock, so a wall-clock
   step never yields a negative or inflated span.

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
   project keys the backend uses. It runs outside k3d and never together with k3d or
   `gate.sh --full` (upstream sizes the full stack at 16 GiB / 4 cores; measured footprint
   below).

   **Supported in 16a: a native backend only** (`uvicorn` on the host, endpoint
   `http://localhost:3100/api/public/otel`). The Docker Compose and k3d targets pass no
   `TRACING_*` setting to the backend, and Langfuse publishes only `127.0.0.1:3100`, which a
   container does not reach through `host.docker.internal`/`host.k3d.internal`; wiring those
   targets is a separate, not-yet-decided change. The validator's plain-http allowance for
   those host names only keeps the setting shape stable for that later change.
   Why Langfuse over LangSmith: open-source core (MIT outside `ee/`) that can be self-hosted at
   no cost, native OTLP ingestion, LangGraph-compatible for Phase 17; LangSmith is
   SaaS-first and its self-hosting is an enterprise licence.

8. **Plain OTLP/HTTP JSON over the already-pinned `httpx`, not the OpenTelemetry SDK.** The row
   text named the OTel SDK + OTLP exporter. The exporter needed here is ~150 lines (encode
   finished spans as an `ExportTraceServiceRequest`, POST to `<endpoint>/v1/traces` with Basic
   auth, spec retry/partial-success handling); every material SDK/OTLP edge case is covered and
   tested (matrix below). The SDK + `opentelemetry-exporter-otlp-proto-http` would add five or more packages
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
   is dropped). A third test runs the real `hybrid_search` and `CrossEncoderReranker.rerank`
   (only the embedder, the SQL helpers and the model faked) so the `embed`/`hybrid_search`/
   `rerank_inference` stages and their steps are proven to map to `retrieval`/`rerank` spans.
   The manual check with Langfuse up is in `deploy/langfuse/README.md`.

10. **Live Langfuse check (2026-12-21, fix round 1).** One real `answer_question` from the
    native backend code (local DB read-only, Ollama, cross-encoder; tracing env scoped to that
    process) exported 18 spans in one trace, `rejectedSpans` 0. Langfuse v4.101.0's
    `GET /api/public/v2/observations?traceId=…` returned all 18 with the expected tree (`request`
    root; `router`, `retrieval` ×2, `rerank` ×2, `generation` children; step spans under their
    stage), metadata holding only the `secrag.*` attributes (the `chunk_ids`/`chunk_scores`
    arrays included) plus resource/scope, and `input`/`output` empty on every observation.
    `retrieval` and `rerank` appear twice because each `timing.stage()` block is one span
    (`embed` vs `hybrid_search`; `rerank_load` vs `rerank_inference`). The v1
    `/api/public/traces` and `/observations` endpoints answer 404 on v4 — use v2.

    **Measured RAM** (`docker stats`, same session, k3d stopped): idle after start web 527 MiB,
    worker 353, ClickHouse 283, MinIO 64, Postgres 58, Redis 8 = **1292 MiB**; after the traced
    request web 535, worker 393, ClickHouse 433, MinIO 86, Postgres 67, Redis 17 = **1530 MiB
    (~1.5 GiB)**. Host view (`free -m`, used): 1927 MiB before `up` → 3062 idle; 5151 after the
    request → 3706 after `down -v`. Light single-user use only; ClickHouse grows with stored
    traces.

## Known limitations

- **Attribute coverage:** the root carries intent and chunk ids/scores on both answer paths;
  token counts only on the streaming path (the non-streaming `answer_question` does not
  track usage at all).
- **Same-process context only:** spans follow `contextvars`, exactly like the timing hooks they
  share; work handed to another thread or process without copying the context is not
  attached to the trace (none exists in the answer path today).
- **Best-effort delivery:** a full queue, a down collector or a hard kill loses traces by
  design; the whole exit flush is bounded by one 5 s deadline (what is still queued then is
  dropped and counted).
- **The local Langfuse is six containers** (Postgres, ClickHouse, Redis, MinIO, web, worker):
  measured ~1.3 GiB idle, ~1.5 GiB after one traced request (decision 10); upstream sizes the
  full stack at 16 GiB / 4 cores. Native backend only in 16a (decision 7).
- **Allow-list shapes `ident`/`label` admit one word of text** (no whitespace): the protection
  rests on attribute keys being set only by code, never from user input — adding a key or
  feeding a key from a new source is a reviewed change. For the DEC-152 chat-loop/context
  blocks: memory is loaded outside `timing.recorder` (`api.conversations._load_memory`), so a future
  memory span opened there would start its own root trace — open it inside the recorder (or
  pass the context) so it joins the request trace.
- **Plain-http allowance** trusts single-label hostnames as "local"; an operator who points
  `TRACING_ENDPOINT` at a remote host through such a name (e.g. a search-domain alias) sends
  the keys in clear — use https for anything that is not on the same machine.
- The JSON encoding was checked against the OTLP specification and accepted live by
  Langfuse v4.101.0 (decision 10); that live check is manual, not part of any gate.

## Exporter edge-case matrix (vs the OTel SDK / OTLP-HTTP spec)

Tests live in `backend/tests/test_tracing.py` (T), `test_tracing_exporter.py` (E) and
`test_tracing_pipeline.py` (P).

| Case | Status | Proof |
|---|---|---|
| Batching | covered | E `test_queued_traces_are_batched_up_to_the_batch_limit` |
| Bounded queue / backpressure / drop accounting | covered (counted + logged first and every 100th) | T `test_a_stuck_collector_drops_traces_instead_of_blocking` |
| Retries on 429/502/503/504 with backoff, bounded | covered | E `test_retryable_status_is_retried_with_backoff`, `test_retries_are_bounded_then_the_error_is_raised` |
| `Retry-After` (seconds and HTTP date), capped | covered | E `test_retry_after_seconds_is_honoured_and_capped`, `test_retry_after_http_date_is_understood` |
| Non-retryable 4xx/5xx not retried | covered | E `test_non_retryable_status_is_not_retried` |
| Timeouts / connection errors | covered (retried; one timeout bounds connect/read/write/pool) | E `test_timeouts_and_connection_errors_are_retried`, `test_the_configured_timeout_bounds_every_http_phase` |
| Partial success (`rejectedSpans`) | covered (counted, collector message not logged) | E `test_partial_success_is_counted_without_logging_the_collector_message`, `test_empty_or_non_json_success_bodies_are_fine` |
| Flush on exit, incl. graceful SIGTERM (uvicorn, and `--reload`'s worker restart) | covered | E `test_queued_traces_are_flushed_at_process_exit[normal,sigterm]`, `test_background_pipeline_registers_and_unregisters_its_exit_flush`, `test_after_shutdown_there_are_no_retry_waits` |
| Exit flush with a hanging collector (one total deadline) | covered | E `test_the_exit_flush_has_one_total_deadline_even_with_a_hanging_collector` |
| Wire acceptance by the real collector | checked live once (decision 10), manual | — |
| SIGKILL / OOM kill | gap by nature (same as the SDK): queued traces are lost | — |
| Fork safety (pre-fork workers) | covered (state reset + inherited exit flush unregistered) | E `test_a_forked_child_drops_the_parents_pipeline`, `test_a_forked_child_drops_the_parents_exit_flush` (real fork, background pipeline, child `sys.exit`) |
| Attribute count, length, value types, int64 range, NaN/inf | covered (closed allow-list) | T `test_filter_attributes_keeps_only_allow_listed_keys_of_the_right_shape`, `test_overlong_lists_and_strings_are_dropped` |
| Trace/span id format (hex 32/16, never all-zero) | covered | E `test_ids_are_lowercase_hex_of_the_otlp_length_and_never_all_zero` |
| Parent links: asyncio tasks, threads with copied context, streaming path | covered | E `test_spans_in_asyncio_tasks_attach_to_the_parent`, `test_threads_attach_when_the_context_is_copied`; P `test_streaming_question_records_the_stream_spans_without_user_text` |
| Threads without a copied context | same as the SDK: becomes its own root (documented) | E `test_threads_attach_when_the_context_is_copied` |
| Clock / duration precision | covered (ns, monotonic duration) | E `test_durations_use_the_monotonic_clock_not_wall_clock_steps` |
| gzip request compression | gap, not material (local collector, small bodies; Langfuse support unverified) | — |
| TLS verification, no redirects, auth header never logged/repr'd | covered | E `test_tls_is_verified_and_redirects_are_not_followed`, `test_repr_never_shows_the_auth_header`, `test_export_failures_log_class_and_status_but_never_the_key_or_url` |
| Resource attributes (`service.name`, `service.version`) | covered | T `test_otlp_json_body_shape` |
| Exporter/span failure never affects a request | covered | T `test_a_failing_exporter_never_fails_the_request`; E `test_a_span_start_failure_never_breaks_the_block` |
| Sampling | gap, not material (one trace per answer, low volume; off by default) | — |
| Cross-process context propagation (W3C `traceparent`) | gap, not needed today (single process). If a later block needs it, the minimal package set is `opentelemetry-sdk` + its hard dependency `opentelemetry-semantic-conventions` (the API is already pinned); keep this JSON exporter, so no protobuf/requests | — |
