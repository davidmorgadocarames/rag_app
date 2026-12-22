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

`COMPOSE_PROJECT_NAME` and `DEV_PGDATA_VOLUME` are always printed first and are derived
deterministically from the worktree's directory name alone, before anything else the script
does that could fail — because `eval "$(scripts/dev/worktree_env.sh)"` runs whatever the
script printed on stdout regardless of its exit code, a failure further down (see below) is
otherwise invisible to the caller, and the one thing that must never be silent is a worktree
falling back to the shared, real `rag_ia_pgdata` volume.

The port block is chosen on the worktree's FIRST run — starting from a hash of the same
directory name, the script probes (`ss -ltn`) forward until it finds a block where none of
the 6 ports has a listener AND no other worktree has already saved that same block (even one
whose own dev stack is currently down — see below) — and then PERSISTED in this worktree's
own git dir (`$(git rev-parse --git-dir)/secrag-dev-port-base`, untracked). Every later run
in the SAME worktree reuses the saved block without re-probing, so re-running the script in a
second shell of a worktree whose own dev stack is already up (holding exactly those 6 ports)
still gives the same values — the probe only runs once, not every time. A saved value that
is missing, not a plain number, outside the 25000–28990 range or not a multiple of 10 is
treated as stale: the script falls back to a fresh probe and overwrites the file. A port
collision with a block nobody has saved yet is still a visible, harmless "address already in
use" on `docker compose up` (bring the other stack down, or remove this worktree's
saved-block file to force a fresh probe) — never silent data sharing; the volume name is
exact, which is what actually prevents the dangerous case.

The probe also treats every OTHER worktree's own saved block as busy, even while that
worktree's stack is down and nothing is listening on it yet — otherwise two worktrees whose
names hash to the same starting block could both save it and permanently collide the moment
both stacks come up, since a saved block is never re-checked once persisted.

If every block in the probed range is already busy (or already saved by another worktree) on
a first run, the script warns on stderr and exits non-zero **without printing any
`DEV_*_PORT` line** — but it has already printed `COMPOSE_PROJECT_NAME` and
`DEV_PGDATA_VOLUME` by that point, so the worktree is still never left pointed at the shared
volume. A non-zero exit from this script is otherwise lost once wrapped in
`eval "$(...)"` — check the output of a plain `scripts/dev/worktree_env.sh` run if `docker
compose up` later fails with unexpected port defaults. If the port block was probed but the
save-file write itself fails (for example a read-only filesystem), the script only warns on
stderr and still prints that block's `DEV_*_PORT` lines for this run — it will simply be
probed again next time instead of reused.

The main checkout never needs any of this: `worktree_env.sh` detects it (`git rev-parse
--git-dir` equals `--git-common-dir`) and exits without printing anything, so its existing
`rag_ia_pgdata` volume and fixed ports keep working exactly as before.

**Scope note:** the native Ollama (`ollama serve`) is a single host-wide process, not part
of any compose project — every worktree's `backend` container reaches it the same way
(`host.docker.internal:11434`), so nothing about it needs to be per-worktree.
