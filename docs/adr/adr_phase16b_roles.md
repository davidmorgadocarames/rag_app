# ADR: Role capability split in code (SECRAG_ROLE=api|worker|all)

## Status

Partially implemented. This records the design for the full feature and the current
boundary of what exists in code so far.

## Context

The backend has always run as one process doing everything (HTTP API, chat generation
pipeline, background jobs). To scale the generation workload independently of the HTTP
front door, and to let chat generation retry/survive a worker restart, generation work
needs to leave the request process and become a durable, claimable unit of work — reusing
the generic job queue (`jobs` table, `rag_app.jobs.queue`/`worker`) rather than inventing a
second queue mechanism.

## Decision

- One container image, one capability setting: `SECRAG_ROLE=api|worker|all` (`rag_app.settings.
  roles.get_role`), default `all`. No "am I on Azure/k8s" branch anywhere — every target
  (Azure, Docker, k3d) uses the same env var; Azure and small Docker installs simply always
  set (or leave unset, defaulting to) `all`.
- `api` mounts the HTTP app only; `worker` runs only `rag_app.jobs.worker.run_worker_loop`;
  `all` does both in the same process (today's unchanged behaviour when `SECRAG_ROLE` is unset).
- Chat generation becomes a `chat_generation` job kind on the existing generic job queue: the
  API enqueues a job instead of spawning an in-process thread (`rag_app.api.features.
  stream_v2`'s current `threading.Thread` call), and streams the answer from the
  `EventStore` exactly as it already does; the worker claims the job, runs the SAME
  `rag_app.streaming.runner.run_stream_chat_task` pipeline, and honours `cancel_requested`.
  Task payloads carry a format version (`v`, already present on the `jobs` table).
- Each role instance (one row per OS process, never reused across a restart) heartbeats
  `{role, version, model(s), declared hardware}` into a new `role_heartbeats` table
  (migration `0028_role_registry`, `rag_app.roles.registry`) on a periodic tick. Staleness
  is decided purely by the row's own `last_seen_at` (same "no external signal decides
  staleness" contract the `jobs` table's lease already uses) — a dead process's row simply
  ages out of `active_roles()`'s result, nothing prunes it as part of this feature.
- `record_heartbeat`'s `hardware` argument is validated against a fixed key allow-list
  (`cpu`/`cpu_count`/`ram_gib`/`ram_gb`/`gpu`/`gpu_vram_gb` — the existing
  `rag_app.eval.latency.machine_info()` hardware-fact shape), and each key's VALUE is
  checked too: `cpu`/`gpu` must be a short plain string that is not shaped like a
  hostname/IP address/filesystem path, the numeric keys must be a finite, non-boolean
  number within a fixed range. `models` entries are checked against their OWN, separate
  model-identifier shape (letters/digits plus `. _ - :`, at most one `/`, bounded length,
  no leading `.`/`/`, no `..`, no backslash, not IP-shaped) rather than the hardware
  heuristic — this project's own model ids use `:`/`-`/`.` tags
  (`"qwen2.5:7b-instruct-q4_K_M"`) and one Hugging-Face-style `org/model` id
  (`"BAAI/bge-reranker-base"`, the `reranker_model` default), both of which the hardware
  hostname/path heuristic would wrongly reject. All checks run before any SQL, so a
  rejected payload never reaches the table `secrag_backup` can read.
  `record_heartbeat`/`active_roles` never commit the caller's session — the caller (the
  future periodic-tick entrypoint) owns that boundary.
- No sharding, no P2P, no microservices split: this is a modular monolith running the same
  image under two different capability flags. A replica is for HA/throughput only, never for
  read routing (every replica can serve any request).

## Self-reported boundary (what is NOT done yet)

This ADR is written while the feature is still in progress, per the project's own rule that
a boundary gets documented as soon as it is known, not only once the whole design is
finished:

1. **`stream_v2`'s `threading.Thread` call has not yet been replaced** by an `enqueue` onto
   the job queue. The `chat_generation` job kind handler, its `register_kind` wiring into
   `rag_app.jobs.worker`, and the API-side switch from an in-process thread to an enqueue
   call are the remaining, larger piece of work ("a worker killed mid-answer leads to the
   lease expiring, then the task is retried or marked failed, never duplicated text").
   Until that lands, `SECRAG_ROLE=worker` has nothing of its own to claim yet — chat generation
   still runs exactly as before, in the API process's own thread, regardless of `SECRAG_ROLE`.
2. **Nothing calls `rag_app.roles.registry.record_heartbeat` yet.** The table and the
   upsert/read primitives exist and are tested against a real database, but no process
   entrypoint ticks it periodically. The still-dormant admin/observability features that
   will read `active_roles()` are separate, later pieces of work anyway.
3. **`SECRAG_ROLE` is not yet read by any entrypoint** (`rag_app.main`/the uvicorn/worker launch
   scripts) — `get_role()`/`runs_api()`/`runs_worker()` exist and are unit-tested, but no
   code calls them to actually gate which parts of the process start. Setting `SECRAG_ROLE=api` or
   `SECRAG_ROLE=worker` today has no effect.
4. **The deployment-manifest side (worker Deployment, compose role file, per-role memory
   measurement) is separate, later work that depends on this one.**
5. **No process entrypoint reads `SECRAG_ROLE`, starts the worker loop or calls
   `record_heartbeat` yet** (no `rag_app.api.app`/Dockerfile/CLI change in this round) —
   that wiring is tightly coupled to item 1 above (the same entrypoint round that switches
   `stream_v2` to an enqueue call is the natural place to add the startup/periodic
   heartbeat tick too) and is deferred with it.

## Consequences

- Chat generation's crash-recovery story improves once item 1 lands: a worker process can be
  killed mid-answer and the lease-expiry + retry-or-fail machinery the job queue already
  provides takes over, instead of the answer simply vanishing with the dead thread.
- The heartbeat table is intentionally cheap (one row per process, no periodic purge as part
  of this feature) — acceptable because the row count is bounded by the number of running
  processes, not by any user-facing volume.
