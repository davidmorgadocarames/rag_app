"""The batched, resumable erasure purger (T11.2b.4, D-ER) — run as ``secrag_purger``.

One run:

1. takes a session-level **advisory lock** (``pg_try_advisory_lock``) on its own connection:
   a second run while one is active only reports "skipped" (runs never overlap; a killed run
   releases the lock with its connection);
2. records a ``purger_runs`` row (start; at the end: finish, requests processed, errors, last
   error class — no personal data);
3. for every open tombstone (``pending``/``running``/``failed``, oldest first), claims it
   (``running``, attempts + 1) and follows ``rag_app.erasure.PURGE_STEPS`` leaf-first: each
   batch deletes up to ``batch_size`` rows in its OWN short transaction with ``SET LOCAL
   lock_timeout``/``statement_timeout`` and ``FOR UPDATE SKIP LOCKED``, and records the
   progress on the tombstone in that same transaction. A lock/statement timeout, or rows left
   that another transaction holds, backs off exponentially (never a tight loop) and retries;
   after ``MAX_RETRIES`` the tombstone is ``failed`` (error class only) and the next run
   retries it. A killed run leaves ``running`` + its progress: the next run resumes;
4. exports the tombstone list (``rag_app.tombstones`` format) on EVERY run — Blob
   ``tombstones/`` when ``TOMBSTONE_STORAGE_ACCOUNT`` is set (the Azure Job's managed
   identity), else a local folder (``--export-dir``, ``TOMBSTONE_EXPORT_DIR``, default
   ``.tombstones`` in the working directory; git-ignored) — then prunes exports older than
   ``TOMBSTONE_EXPORT_RETENTION_DAYS`` (30), always keeping the newest valid one (DA-F-8);
   a name it cannot judge is reported, nothing is deleted and the run exits 1 (DA-F2-1).

5. counts the tombstones still open (``pending``/``running``/``failed``) at the end — also
   when the run was skipped — and those open for more than ``PURGE_DEADLINE_HOURS`` (the
   202 promise): any **overdue** one is a WARNING and exit 1, so a purge Job that never runs
   on schedule, keeps failing or keeps being skipped fails visibly (DA-G1-1).

Also runs, in the SAME locked section as step 3: ``login_lockouts``/``signup_invites``
age-based retention sweeps, (DEC-128, block dsar-sweep) ``rag_app.privacy.export.
purge_expired_exports`` — a never-downloaded, expired "export my data" blob + its row —, and
(T15.11.2) ``rag_app.alerts.process_pending_alerts`` + ``purge_old_alerts`` — sends deduped
security-alert e-mails (daily-capped) and purges resolved ones. None of these are new Azure
Jobs; they all ride the SAME hourly schedule.

Output is counts only (never an id or an email). Exit 1 when a tombstone failed, the export
failed, an export name needs a look, or an erasure is overdue (the WARNING line says which);
with ``--until-done`` (``restore.sh``) also when ANY tombstone is still open after the run —
time limit, failure or a skipped run (DA-G1-8); 0 otherwise (also when another run held the
lock and nothing is overdue).

    python -m rag_app.erasure purge [--batch-size N] [--max-seconds S] [--pause-seconds P]
                                    [--export-dir DIR | --no-export] [--until-done]
    python -m rag_app.erasure purge-now <request-id> [...]   # one tombstone, now
    python -m rag_app.erasure loop [--interval S] [...]      # compose runner (hourly)
    python -m rag_app.erasure alerts-now                     # flush pending alerts now (T15.11.2)
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib
import logging
import os
import pkgutil
import sys
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Protocol

from sqlalchemy import Engine, text
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from rag_app.erasure import OPEN_STATUSES, PURGE_DEADLINE_HOURS, PURGE_STEPS
from rag_app.stage import Stage, is_mounted

logger = logging.getLogger("rag_app.purger")

_metrics: ModuleType | None
try:  # T13.0.6: the slim jobs image (requirements-jobs.txt) has no prometheus_client at
    # all -- this module IS the purger CLI the jobs image runs; see
    # rag_app.erasure's module-level import for the full reasoning.
    from rag_app import metrics as _metrics
except ImportError:  # pragma: no cover - exercised by the jobs image, not this venv
    _metrics = None

# Arbitrary, fixed: every purger (CLI, Job, compose loop) uses the same key.
ADVISORY_LOCK_KEY = 0x5EC_2A6_11B
BATCH_SIZE = 1000
BATCH_LOCK_TIMEOUT = "2s"
BATCH_STATEMENT_TIMEOUT = "5s"
MAX_RETRIES = 5
BACKOFF_BASE_SECONDS = 0.5
BACKOFF_CAP_SECONDS = 8.0
# The Azure Job's replica timeout is 1800 s: stop claiming work well before it.
DEFAULT_MAX_SECONDS = 1500
DEFAULT_LOOP_INTERVAL = 3600

_TRANSIENT_SQLSTATES = frozenset({"55P03", "57014", "40P01", "40001"})  # lock, cancel, deadlock


# --- per-feature job-step registry (T15.10.1, DEC-076) -----------------------------------
#
# A SEPARATE mechanism from the GDPR ``PURGE_STEPS`` above (never conflate the two): those
# steps cover every user-linked table unconditionally (X3) -- a dormant feature's own tables
# still need their PURGE_STEPS entry the moment they exist, erasure correctness does not
# wait for a feature to launch. This registry is for a feature's OWN scheduled background
# work (e.g. a future feature's periodic cleanup) that genuinely should not run at all while
# the feature is dormant/retired -- the "job dispatch" half of T15.10.1's "`stage` ... drives
# ... job dispatch". See ``rag_app.api.registry`` for the router/lifespan-task half; the two
# are independent because the Jobs image has no FastAPI (see this module's own docstring).

JOB_FEATURES_PACKAGE = "rag_app.job_features"


class JobStepRegistrationConflict(RuntimeError):
    """The same ``feature_id`` was registered twice with a different step/stage."""


@dataclass(frozen=True)
class JobStepRegistration:
    feature_id: str
    run: Callable[[], None]
    stage: Stage = "launched"
    security_control: bool = False


_JOB_STEP_REGISTRATIONS: list[JobStepRegistration] = []


def register_job_step(
    feature_id: str,
    run: Callable[[], None],
    *,
    stage: Stage = "launched",
    security_control: bool = False,
) -> None:
    """Idempotent for an identical re-registration (same ``feature_id``, same callable,
    stage, security_control) -- same contract and reasoning as
    ``rag_app.api.registry.register_router``."""
    for existing in _JOB_STEP_REGISTRATIONS:
        if existing.feature_id == feature_id:
            if (
                existing.run is run
                and existing.stage == stage
                and existing.security_control == security_control
            ):
                return
            raise JobStepRegistrationConflict(
                f"job step feature_id {feature_id!r} already registered with a different"
                " callable/stage/security_control"
            )
    _JOB_STEP_REGISTRATIONS.append(JobStepRegistration(feature_id, run, stage, security_control))


def active_job_steps(*, preview_all: bool = False) -> tuple[JobStepRegistration, ...]:
    """Every registered job step that should actually run right now -- same ``stage``/
    ``security_control`` filtering as ``rag_app.api.registry.mounted_routers``."""
    return tuple(
        reg
        for reg in _JOB_STEP_REGISTRATIONS
        if reg.security_control or is_mounted(reg.stage, preview_all=preview_all)
    )


def run_feature_job_steps(*, preview_all: bool = False) -> tuple[str, ...]:
    """Runs every :func:`active_job_steps` entry once; returns the ``feature_id``s actually
    run. A dormant or retired feature's step never runs -- this is the "no task" half of the
    dormant-code guarantee (the route-mounting half lives in ``rag_app.api.registry``)."""
    ran: list[str] = []
    for reg in active_job_steps(preview_all=preview_all):
        reg.run()
        ran.append(reg.feature_id)
    return tuple(ran)


def discover_job_feature_modules(package: str = JOB_FEATURES_PACKAGE) -> tuple[str, ...]:
    """Imports every module directly under ``package`` once -- each self-registers its own
    job step(s) (if any) via :func:`register_job_step` as a side effect. See
    ``rag_app.job_features``'s own docstring for why these modules must never import
    ``fastapi``. Returns the imported module names (tests only)."""
    pkg = importlib.import_module(package)
    imported: list[str] = []
    for module_info in pkgutil.iter_modules(pkg.__path__, prefix=f"{package}."):
        importlib.import_module(module_info.name)
        imported.append(module_info.name)
    return tuple(imported)


def all_job_step_registrations() -> tuple[JobStepRegistration, ...]:
    """Every job-step registration regardless of stage -- for tests/introspection only;
    never used to decide what to run (use :func:`active_job_steps` for that)."""
    return tuple(_JOB_STEP_REGISTRATIONS)


def reset_job_step_registry_for_tests() -> None:
    """Test-only: clears the registry. A test that calls this must re-run
    :func:`discover_job_feature_modules` (or re-import the relevant module) afterwards if it
    needs the real registrations back -- never leave the process-global registry empty for a
    later, unrelated test."""
    _JOB_STEP_REGISTRATIONS.clear()


@dataclass
class RunResult:
    skipped: bool = False
    processed: int = 0
    done: int = 0
    failed: int = 0
    stopped: int = 0
    rows: dict[str, int] = field(default_factory=dict)
    batches: int = 0
    max_transaction_seconds: float = 0.0
    backoffs: int = 0
    export: str | None = None
    pruned: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    errors: int = 0
    last_error: str | None = None
    # T12.4.2: login_lockouts rows older than the retention window and not currently locked
    # -- an age-based sweep, not a per-tombstone PURGE_STEPS entry (no user_id to batch by).
    lockouts_purged: int = 0
    # T15.9.4 (0013, block 15-G2): signup_invites rows CLOSED (redeemed/revoked/expired) for
    # more than rag_app.invites.INVITE_RETENTION_DAYS -- same age-based-sweep shape as
    # lockouts_purged above, not a per-tombstone PURGE_STEPS entry.
    invites_purged: int = 0
    # DEC-128 (block dsar-sweep): data_exports rows swept -- a never-downloaded export past
    # its link's expires_at, same age-based-sweep shape as lockouts_purged/invites_purged
    # above, not a per-tombstone PURGE_STEPS entry (see rag_app.privacy.export.
    # purge_expired_exports).
    exports_purged: int = 0
    # T15.11.2 (block 15-H-alerts): security alert e-mails actually SENT this run (dedup +
    # daily cap already applied -- see rag_app.alerts.service.process_pending_alerts), and
    # resolved security_alerts rows purged by the SAME age-based retention shape as
    # lockouts_purged/invites_purged above.
    alerts_sent: int = 0
    alerts_purged: int = 0
    # T15.19.2 (block inactive-accounts): one pass of rag_app.accounts.inactivity.
    # run_inactivity_cycle -- see that module's own docstring for the warn/deactivate/erase
    # (users) and warn/deactivate-never-erase (admins, never the last active one) policy.
    inactive_warned: int = 0
    inactive_deactivated: int = 0
    inactive_erased: int = 0
    inactive_admin_warned: int = 0
    inactive_admin_deactivated: int = 0
    inactive_last_admin_skipped: int = 0
    # After the run (DA-G1-1, DA-G1-8): tombstones still open, and those open for more than
    # PURGE_DEADLINE_HOURS; None when they could not be counted (that is an error).
    open_left: int | None = None
    overdue: int | None = None
    until_done: bool = False

    @property
    def unfinished(self) -> bool:
        """``--until-done``: the run did not leave every tombstone ``done``."""
        return self.until_done and (self.skipped or self.open_left != 0)

    @property
    def ok(self) -> bool:
        return (
            self.failed == 0
            and self.errors == 0
            and not self.problems
            and not self.overdue
            and not self.unfinished
        )

    def summary(self) -> str:
        still_open = (
            f"{self.open_left} still open, {self.overdue} overdue (> {PURGE_DEADLINE_HOURS} h)"
            if self.open_left is not None
            else "open tombstones not counted"
        )
        if self.skipped:
            return (
                "purger: another run holds the advisory lock — skipped (runs never overlap);"
                f" {still_open}"
            )
        rows = ", ".join(f"{k} {v}" for k, v in self.rows.items() if v) or "none"
        parts = [
            f"purger: {self.processed} request(s) processed: {self.done} done,"
            f" {self.failed} failed, {self.stopped} left running (time limit)",
            f"rows deleted: {rows}",
            f"{self.batches} batch transaction(s), longest {self.max_transaction_seconds:.3f} s,"
            f" {self.backoffs} back-off(s)",
            f"login lockouts purged (retention): {self.lockouts_purged}",
            f"signup invites purged (retention): {self.invites_purged}",
            f"data exports purged (expired, never downloaded): {self.exports_purged}",
            f"security alert e-mails sent: {self.alerts_sent}; alerts purged (retention):"
            f" {self.alerts_purged}",
            # DA (erasure-scale, DEBT-005): never the bare word "skipped" anywhere in this
            # line -- rag_app.devtools.erasure_scale's own purger-retry loop does a naive
            # `"skipped" not in stdout` check to detect "the advisory lock is still held by
            # the killed run", and this summary is ALWAYS printed (a normal, lock-acquired
            # run too) -- the literal word here previously made that check never fire,
            # running the full 20-iteration retry budget on every scale run.
            f"inactive accounts: {self.inactive_warned} warned, {self.inactive_deactivated}"
            f" deactivated, {self.inactive_erased} erased; admins:"
            f" {self.inactive_admin_warned} warned, {self.inactive_admin_deactivated}"
            f" deactivated, {self.inactive_last_admin_skipped} guarded (last active admin)",
            f"export: {self.export or 'none'}; pruned {len(self.pruned)} old export(s)",
            still_open,
        ]
        if self.last_error:
            parts.append(f"last error: {self.last_error}")
        return "; ".join(parts)


class ExportTarget(Protocol):
    def publish(self, engine: Engine) -> tuple[str, list[str], list[str]]:
        """Write one export; returns (where, pruned names, problems)."""
        ...


@dataclass
class LocalExport:
    directory: Path

    def publish(self, engine: Engine) -> tuple[str, list[str], list[str]]:
        from rag_app.tombstones import export_tombstones, prune_local_exports

        with Session(engine) as session:
            path = export_tombstones(session, self.directory)
        pruned, problems = prune_local_exports(self.directory)
        return str(path), pruned, problems


@dataclass
class BlobExport:
    client: object  # rag_app.backup_blob.ContainerClient

    def publish(self, engine: Engine) -> tuple[str, list[str], list[str]]:
        from rag_app.backup_blob import prune_tombstone_exports, upload_tombstone_export
        from rag_app.tombstones import export_tombstones

        with tempfile.TemporaryDirectory(prefix="secrag-tombstones-") as tmp:
            with Session(engine) as session:
                path = export_tombstones(session, Path(tmp))
            name = upload_tombstone_export(self.client, path)  # type: ignore[arg-type]
        pruned, problems = prune_tombstone_exports(self.client)  # type: ignore[arg-type]
        return f"blob {name}", pruned, problems


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    return getattr(orig, "sqlstate", None)


def _error_class(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    return type(orig).__name__ if orig is not None else type(exc).__name__


class Purger:
    def __init__(
        self,
        engine: Engine,
        *,
        batch_size: int = BATCH_SIZE,
        max_seconds: float = DEFAULT_MAX_SECONDS,
        export: ExportTarget | None = None,
        sleep: Callable[[float], None] = time.sleep,
        after_batch: Callable[[str, int], None] | None = None,
        pause_seconds: float = 0.0,
        until_done: bool = False,
    ) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        self.engine = engine
        self.until_done = until_done
        self.batch_size = batch_size
        self.max_seconds = max_seconds
        self.export = export
        self.sleep = sleep
        self.after_batch = after_batch
        # Optional pause after every batch that deleted rows: leaves headroom to the app on a
        # busy database (and lets the scale test kill a run mid-way deterministically).
        self.pause_seconds = pause_seconds
        self._deadline = 0.0

    # --- bookkeeping ------------------------------------------------------------------

    def _mark(self, request_id: uuid.UUID, status: str, error: str | None = None) -> None:
        completed = "now()" if status == "done" else "NULL"
        with self.engine.begin() as conn:
            conn.execute(
                text(
                    f"UPDATE deletion_requests SET status = :s, last_error = :e,"
                    f" updated_at = now(), completed_at = {completed} WHERE id = :id"
                ),
                {"s": status, "e": error, "id": request_id},
            )
        if status == "failed" and _metrics is not None:
            # T13.0.6 (D-ER): one event, wherever a tombstone is marked failed (MAX_RETRIES
            # exhausted, a non-transient SQLAlchemyError, or an account not marked deleted) --
            # see Purger._mark's only two call sites and _run_locked's except branch. A no-op
            # in the slim jobs image (no prometheus_client -- see the module import above).
            _metrics.ERASURE_FAILURES_TOTAL.inc()

    def _backoff(self, attempt: int, result: RunResult) -> None:
        result.backoffs += 1
        self.sleep(min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * 2 ** (attempt - 1)))

    # --- one tombstone ----------------------------------------------------------------

    def purge_one(self, request_id: uuid.UUID, result: RunResult) -> str:
        """done / failed / stopped (time limit; stays ``running``) / skip (not open)."""
        with self.engine.begin() as conn:
            row = conn.execute(
                text(
                    "UPDATE deletion_requests SET status = 'running', attempts = attempts + 1,"
                    " updated_at = now() WHERE id = :id AND status = ANY(:open)"
                    " RETURNING user_id"
                ),
                {"id": request_id, "open": list(OPEN_STATUSES)},
            ).first()
        if row is None:
            return "skip"
        user_id = row[0]
        result.processed += 1
        with self.engine.connect() as conn:
            live = conn.execute(
                text("SELECT deleted_at IS NULL FROM users WHERE id = :uid"), {"uid": user_id}
            ).scalar()
        if live:  # a tombstone for an account nobody marked deleted: never purge it
            self._mark(request_id, "failed", "account not marked deleted (deleted_at is NULL)")
            result.last_error = "account not marked deleted"
            return "failed"

        for step in PURGE_STEPS:
            attempt = 0
            while True:
                if time.monotonic() > self._deadline:
                    return "stopped"
                try:
                    t0 = time.monotonic()
                    with self.engine.begin() as conn:
                        conn.execute(text(f"SET LOCAL lock_timeout = '{BATCH_LOCK_TIMEOUT}'"))
                        conn.execute(
                            text(f"SET LOCAL statement_timeout = '{BATCH_STATEMENT_TIMEOUT}'")
                        )
                        deleted = conn.execute(
                            text(step.delete_batch), {"uid": user_id, "n": self.batch_size}
                        ).rowcount
                        if deleted:
                            conn.execute(
                                text(
                                    "UPDATE deletion_requests SET progress = jsonb_set(progress,"
                                    " ARRAY[CAST(:step AS text)], to_jsonb(COALESCE("
                                    "(progress->>CAST(:step AS text))::bigint, 0) + :n)),"
                                    " updated_at = now() WHERE id = :id"
                                ),
                                {"step": step.name, "n": deleted, "id": request_id},
                            )
                    result.batches += 1
                    result.max_transaction_seconds = max(
                        result.max_transaction_seconds, time.monotonic() - t0
                    )
                except OperationalError as exc:
                    if _sqlstate(exc) not in _TRANSIENT_SQLSTATES:
                        raise
                    attempt += 1
                    result.last_error = _error_class(exc)
                    if attempt > MAX_RETRIES:
                        self._mark(request_id, "failed", f"{step.name}: {_error_class(exc)}")
                        return "failed"
                    self._backoff(attempt, result)
                    continue
                result.rows[step.name] = result.rows.get(step.name, 0) + deleted
                if self.after_batch is not None:
                    self.after_batch(step.name, deleted)
                if deleted and self.pause_seconds > 0:
                    self.sleep(self.pause_seconds)
                if deleted:
                    attempt = 0
                    continue
                with self.engine.connect() as conn:
                    left = conn.execute(text(step.remaining), {"uid": user_id}).scalar()
                if not left:
                    break
                # rows left but every one was locked by another transaction (SKIP LOCKED)
                attempt += 1
                result.last_error = f"{step.name}: rows locked by another transaction"
                if attempt > MAX_RETRIES:
                    self._mark(request_id, "failed", result.last_error)
                    return "failed"
                self._backoff(attempt, result)
        self._mark(request_id, "done")
        # cache-A follow-up (T15.7.3, block 15-D): "admin purge" flushes the WHOLE answer
        # cache UNCONDITIONALLY -- this single call site covers both the admin-triggered
        # purge-now/retry path (api.admin.admin_erasure_purge_now/_retry ->
        # run_one_in_background) and the scheduled retention Job's own run, so there is one
        # place to get this right rather than two. Harmless (cheap, in-process, no I/O) even
        # while `rag-answer-cache` ships dormant (X13).
        #
        # M-1/M-3 (cache-A-fix, 2026-12-05 audit): `invalidate_all()` only clears THIS
        # process' (the purger container's/CronJob's) own cache, never the backend's --
        # `bump_cache_generation` (M-1) bumps the DB counter the backend polls on its next
        # lookup, migration `0017_answer_cache_generation`. Both wrapped in their own
        # `try/except` (M-3): the deletion request is already marked "done" above -- a
        # cache bug must never turn a completed, successful purge into a reported failure.
        from rag_app.cache import bump_cache_generation, get_answer_cache

        try:
            with self.engine.begin() as conn:
                bump_cache_generation(conn)
        except Exception:  # noqa: BLE001 - M-3 fail-open: the purge above must stand
            logger.warning(
                "could not bump the cross-process answer-cache generation counter (M-1);"
                " other backend processes may keep serving a stale cached answer until its"
                " TTL expires",
                exc_info=True,
            )
        try:
            get_answer_cache().invalidate_all()
        except Exception:  # noqa: BLE001 - M-3 fail-open: the purge above must stand
            logger.warning(
                "could not invalidate this process' own answer cache after purging (M-3,"
                " likely a misconfigured ANSWER_CACHE_MAX_ENTRIES/ANSWER_CACHE_TTL_SECONDS)",
                exc_info=True,
            )
        return "done"

    # --- one run ----------------------------------------------------------------------

    def run(self, only: uuid.UUID | None = None) -> RunResult:
        result = RunResult(until_done=self.until_done)
        self._deadline = time.monotonic() + self.max_seconds
        with self.engine.connect() as lock_conn:
            got = lock_conn.execute(
                text("SELECT pg_try_advisory_lock(:k)"), {"k": ADVISORY_LOCK_KEY}
            ).scalar()
            lock_conn.commit()
            if not got:
                result.skipped = True
            else:
                try:
                    self._run_locked(result, only)
                finally:
                    lock_conn.execute(
                        text("SELECT pg_advisory_unlock(:k)"), {"k": ADVISORY_LOCK_KEY}
                    )
                    lock_conn.commit()
        self._count_open(result)
        return result

    def _count_open(self, result: RunResult) -> None:
        """Open tombstones left, and those older than the 202 promise (DA-G1-1) — counted
        on every run, a skipped one too: a Job that never gets to work still fails loudly.

        T13.0.6 (D-ER): also publishes ``ERASURE_PENDING``/``ERASURE_OLDEST_AGE_SECONDS`` in
        THIS process from the SAME query (no second round trip) — see
        ``rag_app.erasure.refresh_erasure_gauges``'s docstring for the cross-process caveat
        (this process is not the one Prometheus scrapes on Azure)."""
        try:
            with self.engine.connect() as conn:
                overdue, open_left, oldest_age = conn.execute(
                    text(
                        "SELECT count(*) FILTER (WHERE requested_at"
                        "   < now() - make_interval(hours => :h)), count(*),"
                        " extract(epoch FROM now() - min(requested_at))"
                        " FROM deletion_requests WHERE status = ANY(:open)"
                    ),
                    {"h": PURGE_DEADLINE_HOURS, "open": list(OPEN_STATUSES)},
                ).one()
        except SQLAlchemyError as exc:
            result.errors += 1
            result.last_error = f"count open: {_error_class(exc)}"
            return
        result.overdue, result.open_left = int(overdue), int(open_left)
        if _metrics is not None:  # no-op in the slim jobs image (no prometheus_client)
            _metrics.ERASURE_PENDING.set(result.open_left)
            _metrics.ERASURE_OLDEST_AGE_SECONDS.set(
                float(oldest_age) if oldest_age is not None else 0.0
            )

    def _run_locked(self, result: RunResult, only: uuid.UUID | None) -> None:
        with self.engine.begin() as conn:
            run_id = conn.execute(
                text("INSERT INTO purger_runs DEFAULT VALUES RETURNING id")
            ).scalar_one()
        try:
            if only is not None:
                ids = [only]
            else:
                with self.engine.connect() as conn:
                    ids = list(
                        conn.execute(
                            text(
                                "SELECT id FROM deletion_requests WHERE status = ANY(:open)"
                                " ORDER BY requested_at, id"
                            ),
                            {"open": list(OPEN_STATUSES)},
                        ).scalars()
                    )
            for request_id in ids:
                if time.monotonic() > self._deadline:
                    break
                try:
                    outcome = self.purge_one(request_id, result)
                except SQLAlchemyError as exc:
                    result.errors += 1
                    result.last_error = _error_class(exc)
                    try:
                        self._mark(request_id, "failed", result.last_error)
                    except SQLAlchemyError:
                        pass
                    continue
                if outcome == "done":
                    result.done += 1
                elif outcome == "failed":
                    result.failed += 1
                elif outcome == "stopped":
                    result.stopped += 1
                    break
            try:
                from rag_app.lockout import purge_expired_lockouts

                result.lockouts_purged = purge_expired_lockouts(self.engine)
            except SQLAlchemyError as exc:
                result.errors += 1
                result.last_error = f"lockout retention purge: {_error_class(exc)}"
            try:
                from rag_app.invites import purge_expired_invites

                result.invites_purged = purge_expired_invites(self.engine)
            except SQLAlchemyError as exc:
                result.errors += 1
                result.last_error = f"invite retention purge: {_error_class(exc)}"
            try:
                from rag_app.privacy.export import purge_expired_exports

                result.exports_purged = purge_expired_exports(self.engine)
            except SQLAlchemyError as exc:
                result.errors += 1
                result.last_error = f"data export retention purge: {_error_class(exc)}"
            try:
                # T15.11.2 (block 15-H-alerts): same Job/compose loop, no new Azure Job --
                # dedup + daily cap already applied inside process_pending_alerts.
                from rag_app.alerts import process_pending_alerts, purge_old_alerts

                result.alerts_sent = process_pending_alerts(self.engine)
                result.alerts_purged = purge_old_alerts(self.engine)
            except Exception as exc:  # noqa: BLE001 - DA-15-H-alerts-2: the e-mail layer
                # (rag_app.emailer/smtplib) can raise non-SQLAlchemy errors (e.g. a
                # malformed header) -- a bug here must NEVER abort the rest of this run
                # (the export.publish block right below, and the purger_runs bookkeeping in
                # `finally`), same discipline as that block's own `except Exception`.
                result.errors += 1
                result.last_error = f"security alert processing: {_error_class(exc)}"
            try:
                # T15.19.2 (block inactive-accounts): same Job/compose loop, no new Azure
                # Job -- see rag_app.accounts.inactivity's own docstring for the policy.
                from rag_app.accounts.inactivity import run_inactivity_cycle

                inactivity_result = run_inactivity_cycle(self.engine)
                result.inactive_warned = inactivity_result.warned
                result.inactive_deactivated = inactivity_result.deactivated
                result.inactive_erased = inactivity_result.erased
                result.inactive_admin_warned = inactivity_result.admin_warned
                result.inactive_admin_deactivated = inactivity_result.admin_deactivated
                result.inactive_last_admin_skipped = inactivity_result.skipped_last_admin
            except Exception as exc:  # noqa: BLE001 - same discipline as the alerts block
                # above: a bug in the inactivity cycle must never abort the export/
                # bookkeeping that still follows.
                result.errors += 1
                result.last_error = f"inactive accounts processing: {_error_class(exc)}"
            if self.export is not None:
                try:
                    result.export, result.pruned, result.problems = self.export.publish(self.engine)
                except Exception as exc:  # noqa: BLE001 - SDK/OS errors: class name only
                    result.errors += 1
                    result.last_error = f"export: {type(exc).__name__}"
        finally:
            with self.engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE purger_runs SET finished_at = now(), requests_processed = :p,"
                        " errors = :e, last_error = :le WHERE id = :id"
                    ),
                    {
                        "p": result.processed,
                        "e": result.errors + result.failed,
                        "le": result.last_error,
                        "id": run_id,
                    },
                )


def run_one_in_background(request_id: uuid.UUID) -> None:
    """Admin "purge now" / "retry" (T13.1.5): meant to be scheduled as a FastAPI
    ``BackgroundTask`` -- runs AFTER the response is sent, with its OWN engine (the
    request's own DB session is closed by the time this runs). TF16: if the process is
    killed mid-way (e.g. a scale-to-zero on Azure), the batch-level checkpointing already in
    ``Purger.purge_one`` leaves the tombstone resumable exactly where it stopped -- the next
    hourly Job run finishes it (the admin panel says so). Never raises: a ``BackgroundTask``
    exception is only logged by Starlette and nothing here retries it, so a failure here is
    not worse than never having triggered it manually at all -- the hourly Job still owns
    eventual completion either way.

    **DEBT-048 (T15.3.8, least privilege).** This is the ONE code path in the whole API
    process that ever runs the purger's own batch-delete SQL -- it now ALWAYS does so
    through ``Settings.purger_database_url`` (a separate, ``secrag_purger``-scoped
    connection string), never through ``make_engine()``'s default (the API's own, wider
    ``database_url``). When the setting is unset this is a NO-OP (logs a warning, touches
    nothing) -- fails CLOSED, not open: the hourly Job still finishes the tombstone within
    the 24 h promise either way, so refusing to run inline here costs nothing but the "now"
    convenience."""
    from rag_app.config import get_settings
    from rag_app.db.session import make_engine

    purger_url = get_settings().purger_database_url
    if not purger_url:
        logger.warning(
            "admin-triggered purge of %s skipped: PURGER_DATABASE_URL is not set (DEBT-048"
            " -- this path never falls back to the API's own database_url); the hourly Job"
            " will still finish it",
            request_id,
        )
        return
    engine = make_engine(purger_url)
    try:
        Purger(engine).run(only=request_id)
    except Exception:  # noqa: BLE001 - best-effort manual trigger; the hourly Job retries
        logger.exception("admin-triggered purge of %s failed", request_id)
    finally:
        engine.dispose()


# --- CLI ------------------------------------------------------------------------------


# The Docker-mode `loop` command below had
# no signal at all besides its own log lines when a pass failed -- unlike Kubernetes, where
# the `purge` CronJob's kube-state-metrics gauges already drive `PurgeOverdue`
# (deploy/prometheus/alerts/backup.yml). This writes the SAME node-exporter textfile-collector
# metric scripts/backup/local/metrics.sh writes for push/drill (same file format, same atomic
# write-then-rename, same `backup_job` label -- never `job`/`instance`, see that script's own
# header for why), so ONE shared rule shape (backup.yml's `secrag-purge-docker` group) covers
# push, drill AND purge. BACKUP_METRICS_DIR unset (every target except the `purger` compose
# service) means "write nothing" -- best-effort, like metrics.sh: a write failure here never
# fails the purge run itself -- but it is never SILENT either (fix round: both a directory the
# purger cannot write into, and an existing metric file that is corrupt/not UTF-8, print a
# WARNING to stderr instead of just swallowing the error) and the write itself stays atomic
# (temp file + os.replace) even when the OLD file on disk cannot be parsed at all -- a
# malformed metric file is treated as "no prior values" (0/0), never a crash that would take
# the whole `rag_app.erasure loop` process down with it (restart: unless-stopped, so a crash
# here would turn into a crash loop, not just a missed metric).
def _write_purge_metric(outcome: str) -> None:
    directory = os.environ.get("BACKUP_METRICS_DIR")
    if not directory:
        return
    try:
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "secrag_backup_purge.prom")
        old_success = old_failure = "0"
        if os.path.isfile(path):
            try:
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        if line.startswith('secrag_backup_last_success_timestamp_seconds{backup_job="purge"}'):
                            old_success = line.rsplit(" ", 1)[1].strip() or "0"
                        elif line.startswith('secrag_backup_last_failure_timestamp_seconds{backup_job="purge"}'):
                            old_failure = line.rsplit(" ", 1)[1].strip() or "0"
            except (OSError, IndexError, UnicodeDecodeError) as exc:
                print(
                    f"purger: WARNING: could not parse the existing metric file {path}"
                    f" ({_error_class(exc)}: {exc}); treating its prior values as 0",
                    file=sys.stderr,
                )
                old_success = old_failure = "0"
        now = str(int(time.time()))
        success = now if outcome == "success" else old_success
        failure = now if outcome == "failure" else old_failure
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".secrag_backup_purge.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(
                    "# HELP secrag_backup_last_success_timestamp_seconds Unix time of the"
                    " last successful Docker-mode backup/drill/purge run.\n"
                    "# TYPE secrag_backup_last_success_timestamp_seconds gauge\n"
                    f'secrag_backup_last_success_timestamp_seconds{{backup_job="purge"}} {success}\n'
                    "# HELP secrag_backup_last_failure_timestamp_seconds Unix time of the"
                    " last failed Docker-mode backup/drill/purge run.\n"
                    "# TYPE secrag_backup_last_failure_timestamp_seconds gauge\n"
                    f'secrag_backup_last_failure_timestamp_seconds{{backup_job="purge"}} {failure}\n'
                )
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, path)
        except BaseException:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            raise
    except OSError as exc:
        print(
            f"purger: WARNING: cannot write the purge metric file in {directory}"
            f" ({_error_class(exc)}: {exc}); the {outcome} metric was NOT recorded -- check"
            " its ownership/permissions",
            file=sys.stderr,
        )


def export_target(args: argparse.Namespace) -> ExportTarget | None:
    if args.no_export:
        return None
    if os.environ.get("TOMBSTONE_STORAGE_ACCOUNT"):
        from rag_app.backup_blob import container_client

        return BlobExport(container_client("TOMBSTONE_STORAGE_ACCOUNT"))
    directory = args.export_dir or Path(os.environ.get("TOMBSTONE_EXPORT_DIR") or ".tombstones")
    return LocalExport(directory)


def _report(result: RunResult) -> int:
    print(result.summary())
    for problem in result.problems:
        print(
            f"purger: WARNING: tombstone export {problem} — kept, and NO export was pruned;"
            " check it and remove it by hand",
            file=sys.stderr,
        )
    if result.overdue:
        print(
            f"purger: WARNING: {result.overdue} erasure(s) overdue — open for more than"
            f" {PURGE_DEADLINE_HOURS} h (the 202 promise); check that the purge Job runs on its"
            " schedule, and why it fails or is skipped",
            file=sys.stderr,
        )
    if result.unfinished:
        left = "unknown" if result.open_left is None else result.open_left
        print(
            f"purger: FAIL — {left} erasure(s) still open after this run (time limit, failure"
            " or another run holding the lock); --until-done needs every tombstone done —"
            " run it again",
            file=sys.stderr,
        )
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m rag_app.erasure")
    sub = parser.add_subparsers(dest="cmd", required=True)
    commands = {
        "purge": sub.add_parser("purge", help="one purger run over every open tombstone"),
        "purge-now": sub.add_parser("purge-now", help="purge one tombstone now"),
        "loop": sub.add_parser("loop", help="run the purger every --interval seconds"),
    }
    # T15.11.2 (block 15-H-alerts): a manual, on-demand flush of pending security alerts
    # (dedup + daily cap still apply) -- the hourly "purge" command above already does this
    # every run; this is only for an operator who wants it sooner, outside argparse's shared
    # purge-only options below (no batch-size/export-dir/etc. apply to it).
    sub.add_parser(
        "alerts-now", help="process pending security alerts now, without a full purge run"
    )
    commands["purge-now"].add_argument("request_id", type=uuid.UUID)
    commands["loop"].add_argument("--interval", type=int, default=DEFAULT_LOOP_INTERVAL)
    for p in commands.values():
        p.add_argument("--batch-size", type=int, default=BATCH_SIZE)
        p.add_argument("--max-seconds", type=float, default=DEFAULT_MAX_SECONDS)
        p.add_argument("--pause-seconds", type=float, default=0.0)
        p.add_argument(
            "--until-done",
            action="store_true",
            help="exit 1 unless every tombstone is done after the run (restore.sh)",
        )
        where = p.add_mutually_exclusive_group()
        where.add_argument("--export-dir", type=Path)
        where.add_argument("--no-export", action="store_true")
    args = parser.parse_args(argv)

    from rag_app.db.session import make_engine

    if args.cmd == "alerts-now":
        from rag_app.alerts import process_pending_alerts, purge_old_alerts

        engine = make_engine()
        try:
            sent = process_pending_alerts(engine)
            purged = purge_old_alerts(engine)
            print(f"alerts-now: {sent} e-mail(s) sent, {purged} resolved alert(s) purged")
            return 0
        finally:
            engine.dispose()

    try:
        target = export_target(args)
    except Exception as exc:  # noqa: BLE001 - e.g. missing AZURE_CLIENT_ID: message only
        print(f"purger: FAIL — {exc}", file=sys.stderr)
        return 1
    engine = make_engine()
    try:
        purger = Purger(
            engine,
            batch_size=args.batch_size,
            max_seconds=args.max_seconds,
            export=target,
            pause_seconds=args.pause_seconds,
            until_done=args.until_done,
        )
        if args.cmd == "purge":
            return _report(purger.run())
        if args.cmd == "purge-now":
            return _report(purger.run(only=args.request_id))
        while True:  # loop: the local compose runner (T11.2b.6)
            started = dt.datetime.now(dt.UTC)
            try:
                rc = _report(purger.run())
                _write_purge_metric("success" if rc == 0 else "failure")
            except SQLAlchemyError as exc:
                print(
                    f"purger: run failed — {_error_class(exc)} (secrag_purger login? set"
                    f" SECRAG_PURGER_PASSWORD and re-run db-roles); next run in {args.interval} s"
                )
                _write_purge_metric("failure")
            sys.stdout.flush()
            elapsed = (dt.datetime.now(dt.UTC) - started).total_seconds()
            time.sleep(max(1.0, args.interval - elapsed))
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
