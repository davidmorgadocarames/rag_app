# Local Langfuse (on demand) — pipeline tracing viewer

Optional. The app, the gate and the Kubernetes cluster never need it: tracing is off
(`TRACING_ENABLED=false`) unless you turn it on. Design and privacy rules:
[`docs/adr/adr_phase16_tracing.md`](../../docs/adr/adr_phase16_tracing.md).

**Resources:** six containers (Postgres, ClickHouse, Redis, MinIO, Langfuse web + worker);
upstream recommends 16 GiB RAM / 4 cores for the full stack. Do not run it while the k3d
cluster or a `gate.sh --full` is running.

## Start

```bash
bash deploy/langfuse/gen-env.sh                      # once: writes deploy/langfuse/.env (0600)
docker compose -f deploy/langfuse/compose.yml up -d  # project "secrag-langfuse"
```

The UI is at <http://localhost:3100>. The first start creates one organisation, one project
and one login; the e-mail and password are `LANGFUSE_INIT_USER_EMAIL` /
`LANGFUSE_INIT_USER_PASSWORD` in `deploy/langfuse/.env` (read them in your own terminal).

## Point the backend at it

Run this **in your own terminal** from the main checkout (it copies the keys without printing
them):

```bash
( . deploy/langfuse/.env
  printf 'TRACING_ENABLED=true\nTRACING_ENDPOINT=%s\nTRACING_PUBLIC_KEY=%s\nTRACING_SECRET_KEY=%s\n' \
    "http://localhost:3100/api/public/otel" \
    "$LANGFUSE_INIT_PROJECT_PUBLIC_KEY" "$LANGFUSE_INIT_PROJECT_SECRET_KEY" ) >> backend/.env
```

Restart the backend. **Native backend only in 16a:** the Docker Compose and k3d backends get
no `TRACING_*` settings, and this Langfuse listens only on `127.0.0.1:3100`, which a container
cannot reach.

**Footprint** (measured 2026-12-21): ~1.3 GiB idle, ~1.5 GiB after a traced request (ADR,
decision 10). Its REST API is v2 (`/api/public/v2/observations?traceId=…`); the v1
`/api/public/traces` endpoints answer 404.

## Manual check (T16.5.5)

1. Ask one question in the chat.
2. In Langfuse → Tracing, open the newest trace: one `request` root with `router`,
   `retrieval`, `rerank`, `generation` (and `groundedness` when the check runs) children and
   their step spans; `retrieval`/`rerank` can appear twice (one span per pipeline stage).
3. Open any span: only `secrag.*` / `gen_ai.usage.*` attributes, no input/output, no question
   or answer text, no user, e-mail, IP or conversation id.

## Stop

```bash
docker compose -f deploy/langfuse/compose.yml stop      # keep the traces
docker compose -f deploy/langfuse/compose.yml down -v   # delete them (only secrag-langfuse_* volumes)
```

Set `TRACING_ENABLED=false` again (or leave it: an unreachable collector only drops traces,
it never slows or fails a request).
