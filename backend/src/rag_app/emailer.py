"""One SMTP implementation (T12.4.7) for verification/already-registered/reset links.

If SMTP is not configured, nothing is sent and nothing personal is logged: the address and
any link (it may carry a live token) never reach a log record (T11.2.15, R6-5). A link never
travels any other way either -- not even to the UI in dev (T12.1.11, DA-G2-5 taken further):
locally, compose points SMTP at Mailpit (127.0.0.1-only), so it is only ever visible in
Mailpit's own inbox. ACS SMTP on Azure (12b-P): the same ``SMTP_HOST``/``SMTP_PORT``/
``SMTP_USER``/``SMTP_PASSWORD`` settings point at the Azure Communication Services SMTP
endpoint instead -- no code path changes, only the configured values.

T12.4.5/T12.4.6: every link points at the FRONTEND's own page (``PUBLIC_APP_URL``) --
``/verify`` and ``/reset`` -- never the backend directly. A GET only renders the page; the
page's own button click issues the POST that actually consumes the token, so a mail scanner
pre-fetching the GET link can never consume it.

T12.4.7: ``EMAIL_SENT_TOTAL``/``EMAIL_FAILED_TOTAL`` (``rag_app.metrics``) count every send
attempt by ``kind`` -- never by recipient (no PII label).

T15.12.3 (15-OSS-migr, DEC-127): ``EMAIL_FAILED_TOTAL`` (``secrag_email_failed_total``) is
now also alerted on -- ``deploy/prometheus/alerts/email.yml``'s ``EmailSendFailuresHigh``
rule, shared verbatim by both the Docker and the Kubernetes Prometheus target (X12), fires
on 3+ failures inside a 10-minute window. No code here changes: the metric this block alerts
on already existed from T12.4.7.

**T15.24.6 (block asvs-audit, V1.3.11, SMTP header injection).** ``_send`` refuses/strips a
CR/LF (or other C0 control character) in ``To``/``Subject`` EXPLICITLY, before ever handing
either to ``email.message.EmailMessage`` -- independent of whatever that library's own
header policy happens to do (the matrix row's own "no automated test proves it either way"
gap this closes). ``to_email`` is REFUSED outright (never stripped): a stripped address could
silently resolve to a different, wrong recipient, so this is treated like any other send
failure (``EMAIL_FAILED_TOTAL``, no exception, same best-effort contract). ``subject`` is
NEUTRALISED (replaced with a space) instead -- a cosmetic field, safe to clean rather than
refuse the whole send over. The character class matches ``rag_app.alerts.events.
_CONTROL_CHARS_RE`` for consistency, duplicated rather than imported (this module's own,
self-contained guard -- same reasoning ``rag_app.api.features.stream_v2`` already gives for
duplicating a helper rather than importing a private one from another module).

**T15.24.5 (V16.3.4, Repudiation): SMTP TLS failures.** ``ssl.SSLError`` (TLS handshake/
certificate failure -- a Python ``OSError`` subclass, so it would otherwise just be logged
as an ordinary transient SMTP error by the broader ``except OSError`` below) is caught
SEPARATELY and recorded as ``audit.EVENT_UNEXPECTED_ERROR`` (``result="smtp_tls_failure"``)
on its own short-lived session (same shape as ``_email_sending_paused``'s own short-lived
engine, right above) -- best-effort, never raising: a problem recording the audit row must
never turn an already-best-effort email send into something that DOES raise. Scoped to
``ssl.SSLError`` specifically (never the broader ``OSError``) so an ordinary, benign
transient failure (Mailpit not healthy yet) is never mislabelled or over-alerted.
"""

from __future__ import annotations

import logging
import re
import smtplib
import ssl
from email.message import EmailMessage

from rag_app import metrics
from rag_app.config import get_settings

logger = logging.getLogger("rag_app.emailer")

# Same character class as `rag_app.alerts.events._CONTROL_CHARS_RE` (CR/LF + other C0
# control characters) -- never allowed in a mail header.
_HEADER_CONTROL_CHARS_RE = re.compile(r"[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]")


def _record_smtp_tls_failure() -> None:
    """Best-effort audit write for a TLS-specific SMTP failure (see the module docstring) --
    opens its OWN short-lived connection (same shape as ``_email_sending_paused`` below);
    never raises."""
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session

        from rag_app import audit

        url = get_settings().database_url
        engine = create_engine(
            url, future=True, hide_parameters=True, connect_args={"connect_timeout": 2}
        )
        try:
            with Session(engine) as session:
                audit.record_event(
                    session, audit.EVENT_UNEXPECTED_ERROR, result="smtp_tls_failure"
                )
                session.commit()
        finally:
            engine.dispose()
    except Exception:  # noqa: BLE001 - never let an audit-write failure escalate this
        logger.warning("failed to record smtp_tls_failure audit event", exc_info=True)


def _email_sending_paused() -> bool:
    """Best-effort check against the ``email:pause_sends`` emergency switch (T15.14.1, block
    15-switches-be). Opens its own short-lived connection (same shape as ``rag_app.
    features._short_engine``/``probe_postgres``) rather than taking a ``Session`` parameter:
    ``_send`` is called from many pre-existing call sites across this codebase (``auth.py``,
    ``admin.py``, ``invites.py``, ``alerts/service.py``) that would all need a new parameter
    threaded through for a convenience, non-security switch -- a much larger, riskier ripple
    for this block's own declared file to carry alone.

    **Fails OPEN** (returns ``False``, i.e. "not paused", on ANY error -- unset/unreachable
    database, missing table before this block's migration has run, etc.): unlike a security
    control, a DB hiccup here must never silently block every e-mail the app would otherwise
    send; the emergency switch is an ops convenience, not a fail-closed boundary (X13:
    "security controls are never switches")."""
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session

        from rag_app.switches.store import is_email_sending_paused

        url = get_settings().database_url
        engine = create_engine(
            url, future=True, hide_parameters=True, connect_args={"connect_timeout": 2}
        )
        try:
            with Session(engine) as session:
                return is_email_sending_paused(session)
        finally:
            engine.dispose()
    except Exception:  # noqa: BLE001 - fail open, see docstring
        return False


def verification_link(token: str) -> str:
    base = get_settings().public_app_url.rstrip("/")
    return f"{base}/verify?token={token}"


def password_reset_link(token: str) -> str:
    base = get_settings().public_app_url.rstrip("/")
    return f"{base}/reset?token={token}"


def _send(to_email: str, subject: str, body: str, *, kind: str) -> bool:
    """Shared best-effort send (T12.1.11): a transient SMTP failure (e.g. Mailpit's
    container not accepting connections yet right after `docker compose up` -- its
    `depends_on` only waits for "started", not healthy, since Mailpit has no healthcheck)
    never turns into a 500 on register/resend-verification/forgot-password/login. The
    address and the exception text never share a log record (T11.2.15, R6-5) -- only the
    exception's type name is logged, never str(exc), which could otherwise echo the
    recipient back (some SMTP errors include it). ``kind`` is a small fixed vocabulary (the
    EMAIL_SENT_TOTAL/EMAIL_FAILED_TOTAL label, T12.4.7) -- never the address itself.

    Returns ``True`` iff the message was actually handed to the SMTP server without
    raising, ``False`` on any failure (not configured, or a transport error) -- a `False`
    has already incremented ``EMAIL_FAILED_TOTAL{kind=...}`` before returning. A caller
    that must react to failure (DA-15-H-alerts-1:
    ``rag_app.alerts.service.process_pending_alerts`` only marks its row "sent" on a
    confirmed ``True``, leaving it pending for retry otherwise) checks the return value;
    every pre-existing fire-and-forget caller below simply ignores it -- the "never a 500"
    contract is unchanged."""
    settings = get_settings()
    if not settings.smtp_host:
        logger.warning(
            "SMTP not configured: email not sent"
            " (no SMTP configured -- set SMTP_HOST, e.g. Mailpit locally)"
        )
        metrics.EMAIL_FAILED_TOTAL.labels(kind=kind).inc()
        return False
    # T15.24.6 (V1.3.11): refuse a To containing CR/LF (or any other control character)
    # outright -- a stripped address could silently resolve to a DIFFERENT, wrong recipient,
    # so this is never worth sending partially. Explicit, independent of whatever
    # EmailMessage's own header policy happens to do.
    if _HEADER_CONTROL_CHARS_RE.search(to_email):
        logger.warning(
            "email not sent: To contains a control character (kind=%s)", kind
        )
        metrics.EMAIL_FAILED_TOTAL.labels(kind=kind).inc()
        return False
    if _email_sending_paused():
        logger.info("email not sent: email sending is paused by an admin switch")
        return False
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = to_email
    # T15.24.6: Subject is a cosmetic field -- neutralise rather than refuse the whole send.
    message["Subject"] = _HEADER_CONTROL_CHARS_RE.sub(" ", subject)
    message.set_content(body)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port) as server:
            if settings.smtp_user:
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(message)
    except ssl.SSLError as exc:
        logger.warning("email not sent: SMTP TLS error (%s)", type(exc).__name__)
        metrics.EMAIL_FAILED_TOTAL.labels(kind=kind).inc()
        _record_smtp_tls_failure()
        return False
    except OSError as exc:
        logger.warning("email not sent: SMTP error (%s)", type(exc).__name__)
        metrics.EMAIL_FAILED_TOTAL.labels(kind=kind).inc()
        return False
    metrics.EMAIL_SENT_TOTAL.labels(kind=kind).inc()
    return True


def send_verification_email(to_email: str, token: str) -> None:
    link = verification_link(token)
    _send(
        to_email,
        "Verify your SecRAG account",
        f"Verify your account: {link}",
        kind="verification",
    )


def send_already_registered_email(to_email: str) -> None:
    """T12.4.4: the enumeration-safe register contract sends this instead of the normal
    verification email when ``to_email`` already has an account -- the CALLER (the person
    submitting the register form) always gets the SAME generic 202 either way; only the
    real owner of the address, by actually having access to its inbox, learns anything.
    Carries no token/link -- there is nothing to consume."""
    _send(
        to_email,
        "You already have a SecRAG account",
        "Someone tried to register this email address, but you already have an account."
        " If this was you, sign in instead. If it wasn't, no action is needed -- your"
        " account is unaffected.",
        kind="already_registered",
    )


def send_password_reset_email(to_email: str, token: str) -> None:
    """T12.4.6: the real reset link, to the real account owner only."""
    link = password_reset_link(token)
    _send(
        to_email,
        "Reset your SecRAG password",
        f"Reset your password: {link} (expires in 30 minutes)",
        kind="password_reset",
    )


def send_account_created_email(to_email: str, token: str) -> None:
    """T15.9.2 (DEC-072 = E1): an admin-created account's one-time set-password link --
    reuses the SAME password-reset token machinery/page as ``send_password_reset_email``
    (single-use, hashed, expiring), just a different message and a longer-lived token
    (``rag_app.api.admin.ACCOUNT_SETUP_TOKEN_TTL``)."""
    link = password_reset_link(token)
    _send(
        to_email,
        "Your SecRAG account is ready",
        f"An administrator created a SecRAG account for you. Set your password: {link}",
        kind="account_created",
    )


def send_security_alert_email(to_email: str, subject: str, body: str) -> bool:
    """T15.11.2 (block 15-H-alerts): one deduped security-alert e-mail, sent by
    ``rag_app.alerts.service.process_pending_alerts`` from the hourly purge Job. Reuses the
    SAME best-effort ``_send`` every other transactional e-mail uses — a send failure counts
    on ``EMAIL_FAILED_TOTAL{kind="security_alert"}`` (the "send-failure counter" that block
    owns), never a new metric, and never raises back into the purger's run.

    DA-15-H-alerts-1 (blocker, fixed in 15-H-alerts-fix): returns the real outcome -- unlike
    every other caller of ``_send`` here, THIS caller cannot be fire-and-forget: a
    ``security_alerts`` row must only be marked "sent" on a confirmed success, or an SMTP
    outage would silently and permanently lose the alert (the daily-cap-deferral path
    already retries correctly; a swallowed send failure did not)."""
    return _send(to_email, subject, body, kind="security_alert")


def send_password_reset_unknown_account_email(to_email: str) -> None:
    """T12.4.6: the enumeration-safe forgot-password contract sends THIS instead of the
    real reset link when ``to_email`` has no (live, verified) account -- the CALLER always
    gets the SAME generic response either way (``GENERIC_FORGOT_PASSWORD_MESSAGE``); only
    whoever actually owns the address's inbox learns anything, and what they learn is
    harmless (no account exists here, or it is unverified). Carries no token/link."""
    _send(
        to_email,
        "SecRAG password reset requested",
        "Someone requested a password reset for this email address, but no SecRAG account"
        " uses it. If this was you, you may not have an account yet -- try registering"
        " instead. If it wasn't you, no action is needed.",
        kind="password_reset_unknown",
    )
