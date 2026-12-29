"""jobs: generic async job queue (T17.2.1, block 17-D1)

Revision ID: 0027_jobs
Revises: 0026_chunk_hidden_text
Create Date: 2026-12-22

Written against `next`'s head at the time this block started (0023_doc_token_buckets);
renumbered during later update-merge rounds as other blocks landed migrations first
(most recently onto `0026_chunk_hidden_text`) -- the final merge into `next` may renumber
it once more at that time.

Expand-only (docs/DEFINITION_OF_DONE.md, "Expand/contract"): one brand-new table; the
previous image never reads or writes it.

**Why (T17.2.1, DEC-085).** One cross-process job queue, reused by every later producer
(16b-roles-be's `chat_generation` task; 17-tex-sandbox's compiler job; …) instead of each
inventing its own. A worker claims the OLDEST eligible `queued` row with `FOR UPDATE SKIP
LOCKED` (`rag_app.jobs.queue.claim_next`) -- two workers can never claim the same row, and a
worker busy on one job never blocks another from claiming a different one. `pg_notify('jobs_
queue', ...)` on enqueue lets an idle worker wake up immediately instead of only polling
(`rag_app.jobs.worker`'s `LISTEN jobs_queue`); a bounded poll is still the fallback (a missed
NOTIFY, e.g. because no worker was listening yet, is never fatal).

- `status`: `queued -> starting -> running -> done / failed / cancelled` (CHECK). `starting`
  exists so the row that just lost `queued` but has not yet begun running work is still
  visibly "a worker has it", distinct from `running` (the worker's own choice once it is
  about to execute the handler) -- this is what lets `cancel` on an UNCLAIMED job act for free
  (plain `queued -> cancelled` UPDATE, no lease involved) while a CLAIMED job's cancellation
  goes through `cancel_requested` instead, read by the running worker between steps (same
  granularity `stream_tasks.cancel_requested` already uses).
- `payload`: Fernet-encrypted with the OWNING user's per-user data key (`rag_app.crypto`,
  same scheme as `messages.content_encrypted`) -- a job's input (e.g. a chat question) is
  user content. `v` (16b-0, req F) is the payload envelope format version.
- `lease_owner`/`lease_expires_at`: same "staleness decided only by the row's own
  lease_expires_at" contract as `stream_tasks` (DA-15-stream-be-fix-1) -- a crashed worker's
  lease simply expires and a different worker's `claim_next`/`try_reclaim_expired` may claim
  the SAME row again, `attempts` already counts it so back-off/`max_attempts` still apply.
- `attempts`/`next_run_at`: exponential back-off before a failed job is eligible to be
  reclaimed (`rag_app.jobs.worker.BACKOFF_SECONDS`) -- `claim_next` only ever considers a
  `queued` row whose `next_run_at` is NULL or already past.
- `progress`/`revision`: `revision` increments on every status/progress change and is the
  literal SSE `id:` line (`rag_app.api.features.jobs`) -- a client reconnecting with
  `Last-Event-ID` gets the CURRENT state once if it is newer, never a stale one; this is a
  coarser contract than `stream_events`' full per-seq replay log on purpose (17-D3's T17.2.7
  adds a genuine resumable per-job event table for job OUTPUT later; this block's progress
  channel is a live status/percentage indicator, not a replay log).

**X3 purge step (erasure).** `user_id` is a real, direct FK to `users.id` -- caught by the X3
name-based scan. `rag_app.erasure.PURGE_STEPS` carries an explicit leaf-first DELETE step
(see that module's `jobs` entry, right after `doc_token_buckets`) -- defence in depth with
the `ON DELETE CASCADE` below, same "still explicit" shape as `doc_token_buckets`/`daily_
token_budget`'s own steps: a job is disposable operational state, never a security record.

Grants (X4 migration map):
- `secrag_app`: `db/roles.sql`'s `ALTER DEFAULT PRIVILEGES` already gives it full CRUD on
  every future table -- `DELETE` is explicitly REVOKED here (same narrowing shape as 0023's
  `doc_token_buckets`): the app/worker only ever insert/update a job row, never delete one --
  the X3 purge step below is the only deleter.
- `secrag_purger`: `SELECT, DELETE, UPDATE (user_id)` -- same triple as `doc_token_buckets`'s
  own 0023 grant (the `UPDATE (user_id)` is for the row lock the purge step's
  `FOR UPDATE SKIP LOCKED` needs).
- `secrag_backup`: already covered by its own `ALTER DEFAULT PRIVILEGES` (SELECT) -- no
  explicit grant needed, same as every table since 0005.

Downgrade: always safe -- a job row is reproducible operational state (worst case, an
in-flight job is lost on a restore and the caller resubmits it), never data that must
outlive the table; DROP TABLE unconditionally (same reasoning as 0023's `doc_token_buckets`).
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
from sqlalchemy import text

revision: str = "0027_jobs"
down_revision: str | None = "0026_chunk_hidden_text"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REQUIRED_ROLES = ("secrag_purger",)

JOBS_TABLE = """
    CREATE TABLE jobs (
        id uuid PRIMARY KEY,
        user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
        kind text NOT NULL,
        status text NOT NULL DEFAULT 'queued'
            CHECK (status IN ('queued', 'starting', 'running', 'done', 'failed', 'cancelled')),
        payload bytea NOT NULL,
        v smallint NOT NULL DEFAULT 1,
        cancel_requested boolean NOT NULL DEFAULT false,
        lease_owner text,
        lease_expires_at timestamptz,
        attempts integer NOT NULL DEFAULT 0,
        next_run_at timestamptz,
        progress smallint NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
        revision integer NOT NULL DEFAULT 0,
        error text,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
    )"""

JOBS_USER_INDEX = "CREATE INDEX ix_jobs_user_id ON jobs (user_id)"

# Partial index: only `queued` rows are ever scanned by `claim_next`'s `ORDER BY created_at
# ... FOR UPDATE SKIP LOCKED LIMIT 1` -- a done/failed/cancelled job never needs to be found
# this way again.
JOBS_CLAIM_INDEX = "CREATE INDEX ix_jobs_claimable ON jobs (created_at) WHERE status = 'queued'"

# Partial index for `claim_next`'s OTHER branch (DA-17-D1 medium, fix round 1): the
# stale-lease reclaim `OR (status IN ('starting', 'running') AND lease_expires_at < :now)`
# has no index of its own without this -- `ix_jobs_claimable` above only covers the
# `status = 'queued'` half of the WHERE clause. Harmless today (the table is empty/dormant),
# but worth adding now, before a real producer (16b-roles-be's `chat_generation`) makes this
# table busy, rather than as a later ALTER.
JOBS_LEASE_RECLAIM_INDEX = (
    "CREATE INDEX ix_jobs_lease_reclaim ON jobs (lease_expires_at)"
    " WHERE status IN ('starting', 'running')"
)


def _require_roles() -> None:
    bind = op.get_bind()
    present = set(
        bind.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:names)"),
            {"names": list(REQUIRED_ROLES)},
        ).scalars()
    )
    missing = [r for r in REQUIRED_ROLES if r not in present]
    if missing:
        raise RuntimeError(
            "0026 grants to database roles that do not exist: "
            + ", ".join(missing)
            + " — run db/roles.sql first (scripts/db/apply_roles.sh; compose db-roles)"
        )


def upgrade() -> None:
    _require_roles()
    op.execute(JOBS_TABLE)
    op.execute(JOBS_USER_INDEX)
    op.execute(JOBS_CLAIM_INDEX)
    op.execute(JOBS_LEASE_RECLAIM_INDEX)
    # Narrow secrag_app's default-privilege grant (see the module docstring): the app/worker
    # only ever insert/update a job row, never delete one -- the purger's X3 purge step is
    # the only deleter.
    op.execute("REVOKE DELETE ON jobs FROM secrag_app")
    op.execute("GRANT SELECT, DELETE, UPDATE (user_id) ON jobs TO secrag_purger")


def downgrade() -> None:
    op.execute("REVOKE ALL ON jobs FROM secrag_purger")
    op.execute("DROP TABLE IF EXISTS jobs")
