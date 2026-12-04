"""Security alert e-mails (T15.11.2, 12-attack review req C1).

Two halves, deliberately on different cadences:

1. **Recording** (``record_security_event``): any security code path (the login lockout
   path, a future MFA-spraying guard, …) calls this with a ``kind`` and a ``dedup_key`` —
   ONE atomic upsert (X10, ``INSERT ... ON CONFLICT DO UPDATE``) against ``security_alerts``,
   cheap enough to run inline on the hot request path, never itself sending an e-mail or
   touching the network.
2. **Sending** (``process_pending_alerts``): wired into the hourly purge Job's own entry
   point (``rag_app.purger.Purger._run_locked``, right alongside
   ``purge_expired_lockouts``/``purge_expired_invites`` — the SAME Job/compose loop, no new
   Azure Job) — collapses every pending occurrence of the SAME ``dedup_key`` recorded since
   the last send into ONE e-mail ("a lockout storm sends one deduped mail"), and enforces a
   GLOBAL daily cap across every kind together (``rag_app.settings.alerts.AlertsSettings``).

Sender identity is whatever this deployment's ``SMTP_*``/``SMTP_FROM`` already is (Azure ACS
SMTP on Azure, the local operator's own SMTP from the installer elsewhere, Mailpit in dev) —
``rag_app.emailer`` is reused unchanged, so a send failure is counted on the SAME
``EMAIL_FAILED_TOTAL{kind="security_alert"}`` metric every other transactional e-mail uses
(the "send-failure counter" this block owns).

``ALERT_RECIPIENT`` empty = the whole mechanism is a no-op: ``record_security_event`` still
records occurrences (cheap, harmless), but ``process_pending_alerts`` returns 0 immediately
without sending or touching the dedup/cap tables (same "empty = no-op, nothing logged with
PII" contract ``SMTP_HOST`` already uses).
"""

from __future__ import annotations

from rag_app.alerts.events import record_security_event, record_security_event_safe
from rag_app.alerts.service import ALERT_RETENTION_DAYS, process_pending_alerts, purge_old_alerts

__all__ = [
    "ALERT_RETENTION_DAYS",
    "process_pending_alerts",
    "purge_old_alerts",
    "record_security_event",
    "record_security_event_safe",
]
