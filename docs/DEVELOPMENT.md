# Development workflow

For the first-time local setup (secrets, native Ollama, the full Docker stack, migrations,
the corpus) see the main [README](../README.md#getting-started). This page covers two
things that only matter once more than one checkout of the repository exists on the same
machine: running `scripts/gate.sh` concurrently, and running the dev stack from a linked
git worktree.

## One gate lock, shared by every worktree (T13.20.8, Concurrency C5)

`scripts/gate.sh` (every mode, including the `.githooks/pre-push` hook) and
`scripts/dev/with-lock.sh` (an agent's own ad-hoc Docker/e2e/dev-server run) all take the
SAME global lock at a **fixed** path, `$HOME/.cache/secrag/gate.lock` — never derived from
`XDG_RUNTIME_DIR` or anything else that could differ between an interactive shell, a VS Code
task or an agent's own invocation. Because the path is fixed and shared across every
worktree of the repo (`~/proyectos/wt/<block>`), a second `gate.sh`/`with-lock.sh` run queues
behind the first one and prints who holds it:

```
gate: waiting for the gate lock held by <label> branch=<branch> pid=<pid> mode=<mode> start=<ISO time> (timeout 3600s; set GATE_LOCK_TIMEOUT to change)
```

This is expected and safe — never kill another worktree's gate to "free" the lock; just
wait, or raise `GATE_LOCK_TIMEOUT` if you know the run ahead of you is long. Override
`GATE_LOCK_FILE` only for isolated testing (see `backend/tests/test_gate_script.py`), never
in normal use.

## The `--timing` lane (load-sensitive steps)

`erasure-scale` and `latency` assert against measured wall-clock time, so a busy machine
can make a correct commit FAIL for no code reason. They stay in `--full`/`--only` as before,
but they are also their own step class, run on their own with `scripts/gate.sh --timing`:

- refuses to start (clear message, non-zero exit) if the 1-min load average is already above
  `GATE_TIMING_MAX_LOAD` (default 4; raise it on a deliberately busier box);
- aborts the rest of the run as `GATE: INCONCLUSIVE` (exit code `4` — never `0`/PASS) if the
  load average rises past that threshold between steps;
- records the result (commit, `PASS`/`FAIL`/`INCONCLUSIVE`, timestamp) under
  `~/.cache/secrag/timing-lane.state`; `scripts/gate.sh --timing-status` prints it, and
  `scripts/gate.sh --timing-check <commit-ish>` fails unless the last recorded result is a
  `PASS` on a commit that is an ancestor of (or equal to) the one given.

Run it when the machine is otherwise idle (it takes the same shared gate lock as every other
mode, so it still queues behind a running `--full`). `scripts/gate.sh --full --no-timing`
skips the timing class entirely — a merge train uses this so a timing false-FAIL never
forces a full re-run; plain `scripts/gate.sh --full` is unchanged and still runs every step.
`erasure-scale`/`latency` run before the LLM-heavy steps (`eval`, `adversarial-eval`,
`restart-check`) in `--full`'s own step order, so the machine is still at its pre-`eval` load
when either one measures wall-clock time.

### The `--timing-trend` short check

The `--timing-check` above never expires with age by itself — instead, every push to
`refs/heads/main` also runs `scripts/gate.sh --timing-trend` live, right then: a SHORT
(~5 min) re-run of the same two steps with fewer repetitions (set via
`ERASURE_SCALE_EXTRA_ARGS`/`LATENCY_EXTRA_ARGS`, unless you already set one yourself).

- each step's elapsed seconds, SHA, timestamp and 1-min load are appended to
  `~/.cache/secrag/timing-trend.history`;
- a step is compared against the mean of its own **last 5 runs recorded `GOOD`** there;
  **more than 20% slower BLOCKS** the push (the message names the step, the measured number
  and the baseline it lost to) — exactly 20% slower is not a regression;
- a step with fewer than 5 good samples yet is **baseline-building**: it warns, never blocks;
- a blocked or functionally-failed run is still written to the history (marked not-`GOOD`),
  so it can never pull its own baseline up even if the push is later retried and lands;
- under load it waits and retries itself (same `GATE_TIMING_MAX_LOAD` guard, up to 3
  attempts) instead of a one-shot refusal, since this runs unattended from the pre-push hook;
  exhausting every attempt reports `GATE: INCONCLUSIVE` (exit 4) and the pre-push hook
  refuses the push exactly as it would on a real regression.

Run it by hand the same way (`scripts/gate.sh --timing-trend`) to see where a step stands
before pushing, rather than finding out from a blocked push.

## The heavy-step cache (`--cache`)

A handful of steps are expensive but only ever care about a small, declared set of files:
`eval` (the RAG exam — prompts, retrieval, the model, the corpus), `zap-baseline`/
`security-headers` (the frontend + the HTTP surface it reaches), `restart-check` (the backend
image end to end) and `backup-drill` (the encrypt/restore round-trip), plus the live `--k8s`
steps. `scripts/gate_cache.py` hashes each one's own fingerprint (plus `scripts/gate.sh`
itself, the dependency lockfiles and `backend/migrations/**`, which affect every step) against
the current tree; `scripts/gate.sh ... --cache` reuses the last recorded `PASS` for an
unchanged fingerprint instead of running the step again (printed as `PASS (reused from
<sha>)`), and also runs only `ci-parity` in `--full`/`--final` (never the duplicate `pytest`
step — the same test suite). This is **off by default**: a plain `--full`/`--only`/`--final`
run, including a developer's own `--fast`, never touches the cache at all. `--no-cache` always
wins over `--cache`, even given together — nothing is ever skipped, and `pytest` is never
dropped. The mandatory check before a push to `main` and at a phase close is always
`scripts/gate.sh --full --no-cache`.

## Per-worktree dev stack (T13.20.8)

The dev stack's database lives in ONE fixed, external Docker volume, `rag_ia_pgdata`
(T11.2.1) — this is deliberate: it is the **real** development data, and it is never
recreated or removed by compose (`down -v` included). Two worktrees pointed at that same
volume with two different migration chains would corrupt or confuse that data, so a linked
worktree must never use it.

`scripts/dev/worktree_env.sh` derives a separate identity for a linked worktree and prints
nothing (keeping every existing default) for the **main** checkout:

```bash
# From inside a linked worktree (~/proyectos/wt/<block>), before create_dev_volume.sh / up:
eval "$(scripts/dev/worktree_env.sh)"
scripts/dev/create_dev_volume.sh        # creates THIS worktree's own volume, once
docker compose up -d --build            # the usual five secrets still apply (see README)
```

It exports:

| Variable | What it changes | Main-checkout default |
|---|---|---|
| `COMPOSE_PROJECT_NAME` | Container/network name prefix | compose's own default (the checkout's directory name) |
| `DEV_PGDATA_VOLUME` | The `pgdata` service's external volume name | `rag_ia_pgdata` |
| `DEV_DB_PORT` | `db`'s published host port | `5432` |
| `DEV_BACKEND_PORT` | `backend`'s published host port (also used for `FRONTEND_ORIGIN`/`PUBLIC_APP_URL` below) | `8000` |
| `DEV_FRONTEND_PORT` | `frontend`'s published host port | `3000` |
| `DEV_MAILPIT_WEB_PORT` / `DEV_MAILPIT_SMTP_PORT` | Mailpit's two published host ports | `8025` / `1025` |
| `DEV_PROMETHEUS_PORT` | Prometheus' published host port | `9090` |

Both the volume name and the port block are derived deterministically from the worktree's
directory name, so re-running the script in the same worktree always gives the same values,
and two worktrees with different names (almost always) land on different port blocks. A
port collision between two worktrees is a visible, harmless "address already in use" on
`docker compose up` (pick a different `DEV_*_PORT` by hand, or bring the other stack down
first) — never silent data sharing; the volume name is exact, which is what actually
prevents the dangerous case.

The main checkout never needs any of this: `worktree_env.sh` detects it (`git rev-parse
--git-dir` equals `--git-common-dir`) and exits without printing anything, so its existing
`rag_ia_pgdata` volume and fixed ports keep working exactly as before.

**Scope note:** the native Ollama (`ollama serve`) is a single host-wide process, not part
of any compose project — every worktree's `backend` container reaches it the same way
(`host.docker.internal:11434`), so nothing about it needs to be per-worktree.
