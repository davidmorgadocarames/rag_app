"""Recording half of ``rag_app.alerts`` — see the package docstring.

**X10 (no TOCTOU).** ``record_security_event`` is ONE atomic
``INSERT ... ON CONFLICT (dedup_key) DO UPDATE`` whose ``SET`` clauses only ever add to the
CURRENT row's own counters — never a SELECT to read ``occurrence_count``/``pending_count``
followed by a separate UPDATE. Same template as ``rag_app.lockout.record_failed_login``.

``dedup_key`` carries no personal data (X3): callers choose it (e.g. just the ``kind`` string
for a storm-wide dedup across every account, or their own caller-computed HMAC for a
narrower key) — this module never derives one from an email/account itself.

**Sanitisation (DA-15-H-alerts-2).** ``kind``/``detail`` end up verbatim in the eventual
alert e-mail's ``Subject``/body (``rag_app.alerts.service._subject``/``_body``) --
``EmailMessage.__setitem__`` raises an unhandled ``ValueError`` on a header containing
CR/LF, which would otherwise escape ``rag_app.emailer._send``'s own ``except OSError`` and
propagate out of the hourly purge run entirely. Every value is cleaned at THIS boundary --
the one point every caller (today's literal constants, a future free-text ``detail``) must
pass through -- so nothing downstream ever has to re-check it.
"""

from __future__ import annotations

import re

from sqlalchemy import text
from sqlalchemy.orm import Session

# Strip CR/LF and other C0 control characters (never allowed in a mail header or a sane log
# line); cap length so one caller's pathological input can never bloat a row or an e-mail body
# unboundedly. Applied to BOTH kind and detail -- kind is caller-controlled too (a literal
# constant today, but nothing stops a future caller building it from less-trusted input).
_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]")
_MAX_KIND_LEN = 64
_MAX_DETAIL_LEN = 500


def _sanitise(value: str, *, max_len: int) -> str:
    return _CONTROL_CHARS_RE.sub(" ", value)[:max_len]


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

    ``kind``/``detail`` are sanitised here (DA-15-H-alerts-2, see the module docstring)
    before they ever reach the ``security_alerts`` row -- no CR/LF or other control
    character, bounded length.
    """
    clean_detail = _sanitise(detail, max_len=_MAX_DETAIL_LEN) if detail is not None else None
    session.execute(
        text(_RECORD_EVENT_SQL),
        {
            "dedup_key": dedup_key,
            "kind": _sanitise(kind, max_len=_MAX_KIND_LEN),
            "detail": clean_detail,
        },
    )
