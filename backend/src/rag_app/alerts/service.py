"""Sending half of ``rag_app.alerts`` — see the package docstring.

Run once per hourly purge Job run (``rag_app.purger.Purger._run_locked``), ALREADY inside
that run's advisory lock (``rag_app.purger.ADVISORY_LOCK_KEY``) — there is never a second
purger process running concurrently, so (unlike ``rag_app.lockout``/``rag_app.usage_cap``)
nothing here needs to defend against a concurrent CALL to ``process_pending_alerts`` itself;
the atomic upserts below (X10) still guard against the ONE thing that IS concurrent: the
app's own request path calling ``rag_app.alerts.record_security_event`` while this runs.

**Dedup.** A ``dedup_key`` with ``pending_count > 0`` is due again only once
``ALERT_DEDUP_WINDOW_SECONDS`` have passed since its last send (or it was never sent) — every
occurrence recorded in between collapses into the SAME e-mail ("a lockout storm sends one
deduped mail").

**Daily cap (X10).** ``security_alert_daily`` is a global, per-UTC-day counter reserved with
the SAME "atomic upsert under a WHERE guard" shape as ``rag_app.usage_cap``/
``rag_app.signup_cap`` — never a SELECT-then-UPDATE. Once the cap is reserved out for the
day, this run stops (the remaining candidates are retried on the NEXT run; their own dedup
window is unaffected since ``sent_at`` was never set).
"""

from __future__ import annotations

import datetime as dt
import logging

from sqlalchemy import Engine, text

from rag_app import emailer
from rag_app.config import get_settings

logger = logging.getLogger("rag_app.alerts.service")

# Retention for a RESOLVED row (sent, and quiet since — no pending occurrence): this is
# operational noise, not an audit record (see the 0014 migration's own docstring).
ALERT_RETENTION_DAYS = 30

_SELECT_PENDING_SQL = """
    SELECT dedup_key, kind, detail, occurrence_count
      FROM security_alerts
     WHERE pending_count > 0
       AND (sent_at IS NULL OR sent_at < now() - make_interval(secs => :dedup_window))
     ORDER BY last_seen_at
"""

_RESERVE_CAP_SQL = """
    INSERT INTO security_alert_daily AS d (day, sent) VALUES (:day, 1)
    ON CONFLICT (day) DO UPDATE SET sent = d.sent + 1 WHERE d.sent < :cap
    RETURNING d.sent
"""

_MARK_SENT_SQL = (
    "UPDATE security_alerts SET sent_at = now(), pending_count = 0 WHERE dedup_key = :key"
)

_PURGE_OLD_SQL = """
    WITH victim AS (
        SELECT dedup_key FROM security_alerts
         WHERE last_seen_at < now() - make_interval(days => :days)
           AND pending_count = 0
         LIMIT :n FOR UPDATE SKIP LOCKED)
    DELETE FROM security_alerts WHERE dedup_key IN (SELECT dedup_key FROM victim)
"""


def _subject(kind: str) -> str:
    return f"SecRAG security alert: {kind}"


def _body(kind: str, detail: str | None, occurrence_count: int) -> str:
    lines = [
        f"Security alert: {kind}",
        f"Occurrences recorded since the last alert: {occurrence_count}",
    ]
    if detail:
        lines.append(detail)
    return "\n".join(lines)


def process_pending_alerts(engine: Engine, *, today: dt.date | None = None) -> int:
    """Run from the hourly purge Job. Returns the number of e-mails actually SENT this run
    (never counts a dedup- or cap-suppressed occurrence).

    No-op (returns 0, touches neither table) when ``ALERT_RECIPIENT`` is unset — same
    "empty = no-op, nothing sent, nothing logged with PII" contract ``SMTP_HOST`` already
    uses (``rag_app.emailer``).

    ``today`` defaults to the real UTC date; tests pass an explicit, unique value so the
    GLOBAL ``security_alert_daily`` cap counter (shared across the whole session-scoped test
    database, see ``conftest.py``'s ``db_url``) never leaks between tests that both happen
    to run on the same real day.
    """
    settings = get_settings()
    recipient = settings.alert_recipient
    if not recipient:
        return 0
    today = today if today is not None else dt.datetime.now(dt.UTC).date()
    sent = 0
    with engine.connect() as conn:
        candidates = conn.execute(
            text(_SELECT_PENDING_SQL), {"dedup_window": settings.alert_dedup_window_seconds}
        ).all()
    for dedup_key, kind, detail, occurrence_count in candidates:
        with engine.begin() as conn:
            reserved = conn.execute(
                text(_RESERVE_CAP_SQL), {"day": today, "cap": settings.alert_daily_cap}
            ).first()
        if reserved is None:
            # Daily cap reached: stop here for this run -- the remaining candidates (and
            # this one) are retried on the next run, `sent_at` untouched.
            logger.warning(
                "security alert daily cap reached (%s/day) -- further alerts this run are"
                " deferred to the next purge run",
                settings.alert_daily_cap,
            )
            break
        ok = emailer.send_security_alert_email(
            recipient, _subject(kind), _body(kind, detail, occurrence_count)
        )
        if not ok:
            # DA-15-H-alerts-1 (blocker): an SMTP failure must never be recorded as sent --
            # EMAIL_FAILED_TOTAL{kind="security_alert"} is already incremented inside
            # emailer._send; leave the row exactly as it was (pending_count/sent_at
            # untouched) so the NEXT purge run retries it, same "deferred, never lost"
            # contract the daily-cap branch above already has.
            continue
        with engine.begin() as conn:
            conn.execute(text(_MARK_SENT_SQL), {"key": dedup_key})
        sent += 1
    return sent


def purge_old_alerts(
    engine: Engine, *, retention_days: int = ALERT_RETENTION_DAYS, batch_size: int = 1000
) -> int:
    """Age-based retention sweep (run by the purger Job, ``secrag_purger``): deletes
    RESOLVED rows (no pending occurrence) older than ``retention_days`` — same batched,
    own-lock/statement-timeout shape as ``rag_app.lockout.purge_expired_lockouts``."""
    deleted = 0
    while True:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL lock_timeout = '2s'"))
            conn.execute(text("SET LOCAL statement_timeout = '5s'"))
            batch = conn.execute(
                text(_PURGE_OLD_SQL), {"days": retention_days, "n": batch_size}
            ).rowcount
        deleted += batch
        if batch < batch_size:
            break
    return deleted
