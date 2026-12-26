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

**Transaction isolation (DA-15-H-alerts-fix-1).** ``record_security_event`` itself commits
nothing -- same "caller commits" contract as ``rag_app.lockout.record_failed_login`` -- so a
caller that writes it in the SAME session as its own uncommitted work (the lockout-counter
upsert, an audit row) can have that write aborted by ANY error on the ``security_alerts``
INSERT (lock contention with the hourly purger, a future migration issue, ...), because
Postgres marks the whole transaction for rollback on a failed statement, not just the one
statement. ``record_security_event_safe`` below is the hot-path wrapper for exactly those
callers (``rag_app.lockout.record_failed_login``, ``rag_app.api.admin.mfa_step_up``): a
SAVEPOINT (``session.begin_nested()``) scopes the damage to the alert row alone, and
``except Exception`` means an alerts-table problem can never turn a routine 401/429/400 into
an unhandled 500. Alerts are observability-only -- never worth the primary security
control's own correctness.
"""

from __future__ import annotations

import logging
import re

from sqlalchemy import text
from sqlalchemy.orm import Session

logger = logging.getLogger("rag_app.alerts.events")

# Strip CR/LF, other C0 control characters and DEL (never allowed in a mail header or a sane
# log line); also a handful of non-ASCII characters that behave like a line break or a
# text-direction override in a terminal/log viewer/mail client even though they are not in
# the C0 range: NEL, LINE/PARAGRAPH SEPARATOR and the bidi mark/embedding/override/isolate
# characters. Built from codepoint integers via ``chr()`` below, deliberately NEVER as a
# ``\uXXXX`` escape inside a string literal: a source-code formatter that "simplifies" such
# an escape back into the literal character would plant the exact invisible bidi-override/
# line-separator bytes a Trojan-Source-style attack relies on straight into this file's own
# source (CVE-2021-42574 class issue) -- found happening for real to an earlier,
# escape-literal version of this same line (``test_admin_reason_sanitize.py`` pins the
# regression). Cap length so one caller's pathological input can never bloat a row or an
# e-mail body unboundedly. Reused by every free-text admin/caller-controlled field across the
# codebase (kind/detail here, an admin-typed "reason" elsewhere) so this is the one place such
# input ever needs stripping.
_EXTRA_CONTROL_CODEPOINTS = (
    0x85,  # NEL (next line)
    0x2028,  # LINE SEPARATOR
    0x2029,  # PARAGRAPH SEPARATOR
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x202A,  # LEFT-TO-RIGHT EMBEDDING
    0x202B,  # RIGHT-TO-LEFT EMBEDDING
    0x202C,  # POP DIRECTIONAL FORMATTING
    0x202D,  # LEFT-TO-RIGHT OVERRIDE
    0x202E,  # RIGHT-TO-LEFT OVERRIDE
    0x2066,  # LEFT-TO-RIGHT ISOLATE
    0x2067,  # RIGHT-TO-LEFT ISOLATE
    0x2068,  # FIRST STRONG ISOLATE
    0x2069,  # POP DIRECTIONAL ISOLATE
)
_EXTRA_CONTROL_CHARS = "".join(chr(codepoint) for codepoint in _EXTRA_CONTROL_CODEPOINTS)
_CONTROL_CHARS_RE = re.compile(
    "[" + r"\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x7f" + _EXTRA_CONTROL_CHARS + "]"
)
_MAX_KIND_LEN = 64
_MAX_DETAIL_LEN = 500


def sanitise_free_text(value: str, *, max_len: int) -> str:
    """Strip the control/line-break/bidi characters above and cap to ``max_len`` **code
    points**. Python ``str`` indexing/slicing is always by code point (never a raw UTF-16
    surrogate half), so the result is always valid, re-encodable Unicode -- a truncation can
    still land mid multi-codepoint grapheme (e.g. an emoji + a combining modifier), which is a
    display-only concern, not a decoding or storage one."""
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
    clean_detail = (
        sanitise_free_text(detail, max_len=_MAX_DETAIL_LEN) if detail is not None else None
    )
    session.execute(
        text(_RECORD_EVENT_SQL),
        {
            "dedup_key": dedup_key,
            "kind": sanitise_free_text(kind, max_len=_MAX_KIND_LEN),
            "detail": clean_detail,
        },
    )


def record_security_event_safe(
    session: Session, *, kind: str, dedup_key: str, detail: str | None = None
) -> None:
    """Best-effort wrapper around :func:`record_security_event` for a hot-path caller that
    shares ITS OWN uncommitted work in the same ``session`` (DA-15-H-alerts-fix-1) --
    ``rag_app.lockout.record_failed_login`` (the lockout-counter upsert) and
    ``rag_app.api.admin.mfa_step_up`` (the audit row). Runs the write inside a SAVEPOINT
    (``session.begin_nested()``) so a failure here rolls back ONLY the alert row -- never the
    caller's own pending write -- and never raises: any exception is caught, one fixed,
    PII-free line is logged (the caller-chosen ``kind`` literal, never free-text/exception
    args that could echo user input), and the function returns normally. The caller's HTTP
    outcome (401/429/400) and its own DB write are therefore always unaffected by an
    alerts-table problem."""
    try:
        with session.begin_nested():
            record_security_event(session, kind=kind, dedup_key=dedup_key, detail=detail)
    except Exception as exc:  # noqa: BLE001 - alerts are observability-only; must never
        # change the primary security control's outcome or roll back its own write.
        logger.warning(
            "record_security_event failed (kind=%s); continuing without an alert: %s",
            kind,
            type(exc).__name__,
        )
