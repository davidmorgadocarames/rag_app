"""Recording half of ``rag_app.alerts`` — see the package docstring.

**X10 (no TOCTOU).** ``record_security_event`` is ONE atomic
``INSERT ... ON CONFLICT (dedup_key) DO UPDATE`` whose ``SET`` clauses only ever add to the
CURRENT row's own counters — never a SELECT to read ``occurrence_count``/``pending_count``
followed by a separate UPDATE. Same template as ``rag_app.lockout.record_failed_login``.

``dedup_key`` carries no personal data (X3): callers choose it (e.g. just the ``kind`` string
for a storm-wide dedup across every account, or their own caller-computed HMAC for a
narrower key) — this module never derives one from an email/account itself.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.orm import Session

_RECORD_EVENT_SQL = """
    INSERT INTO security_alerts
        (dedup_key, kind, detail, first_seen_at, last_seen_at, occurrence_count, pending_count,
         sent_at)
    VALUES (:dedup_key, :kind, :detail, now(), now(), 1, 1, NULL)
    ON CONFLICT (dedup_key) DO UPDATE SET
        last_seen_at = now(),
        occurrence_count = security_alerts.occurrence_count + 1,
        pending_count = security_alerts.pending_count + 1,
        detail = COALESCE(:detail, security_alerts.detail)
"""


def record_security_event(
    session: Session, *, kind: str, dedup_key: str, detail: str | None = None
) -> None:
    """Record one occurrence of a security event (e.g. ``kind="account_lockout"``).

    Cheap enough to call inline from any security code path (a DB write, no network, no
    e-mail send here) — the caller commits, same contract as
    ``rag_app.lockout.record_failed_login``. ``detail`` is a short, non-personal summary
    (e.g. "5 accounts locked in the last hour") shown in the eventual alert e-mail body —
    never an address or a token.
    """
    session.execute(
        text(_RECORD_EVENT_SQL),
        {"dedup_key": dedup_key, "kind": kind, "detail": detail},
    )
