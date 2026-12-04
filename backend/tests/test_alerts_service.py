"""``rag_app.alerts.service`` (T15.11.2) — the literal done-when: "a lockout storm sends one
deduped mail (Mailpit) and the cap holds". No real e-mail is ever sent here: ``smtplib.SMTP``
is replaced by a fake sink (``_FakeSMTP`` below) that records every message in-process,
never opening a socket — ``rag_app.emailer`` itself (unchanged) decides whether to call it.
"""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from email.message import EmailMessage

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from rag_app.alerts.events import record_security_event
from rag_app.alerts.service import process_pending_alerts, purge_old_alerts

pytestmark = pytest.mark.db


class _FakeSMTP:
    """A fake SMTP sink (no socket, ever): records every sent message on the class so the
    test can assert on it, mirroring the shape ``rag_app.emailer._send`` expects
    (``with smtplib.SMTP(host, port) as server: ... server.send_message(message)``)."""

    sent: list[EmailMessage] = []

    def __init__(self, host: str, port: int) -> None:
        self.host, self.port = host, port

    def __enter__(self) -> _FakeSMTP:
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def starttls(self) -> None:
        pass

    def login(self, user: str, password: str) -> None:
        pass

    def send_message(self, message: EmailMessage) -> None:
        type(self).sent.append(message)


@pytest.fixture()
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> list[EmailMessage]:
    _FakeSMTP.sent = []
    monkeypatch.setattr("rag_app.emailer.smtplib.SMTP", _FakeSMTP)
    monkeypatch.setenv("SMTP_HOST", "fake-smtp.test")
    monkeypatch.setenv("SMTP_USER", "")
    monkeypatch.setenv("ALERT_RECIPIENT", "ops@example.test")
    return _FakeSMTP.sent


def _key() -> str:
    return "test-alert-" + uuid.uuid4().hex[:10]


def _unique_day() -> dt.date:
    """A distinct UTC date per call (far enough in the future that no real run could ever
    reach it, and drawn from a wide enough range -- ~1500 years -- that two calls in the
    same test session collide with negligible probability): isolates the GLOBAL,
    session-shared ``security_alert_daily`` cap counter between tests (see
    ``process_pending_alerts``'s own docstring)."""
    return dt.date(2100, 1, 1) + dt.timedelta(days=uuid.uuid4().int % 500_000)


# --- no-op when ALERT_RECIPIENT is unset ----------------------------------------------------


def test_no_recipient_is_a_noop(db_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALERT_RECIPIENT", "")
    key = _key()
    with Session(db_engine) as session:
        record_security_event(session, kind="account_lockout", dedup_key=key)
        session.commit()
    assert process_pending_alerts(db_engine, today=_unique_day()) == 0
    with Session(db_engine) as session:
        row = session.execute(
            text("SELECT pending_count, sent_at FROM security_alerts WHERE dedup_key = :k"),
            {"k": key},
        ).one()
    assert row.pending_count == 1 and row.sent_at is None  # untouched


# --- a lockout storm sends ONE deduped mail -------------------------------------------------


def test_a_storm_of_the_same_key_sends_exactly_one_mail(
    db_engine: Engine, fake_smtp: list[EmailMessage]
) -> None:
    key = _key()
    with Session(db_engine) as session:
        for _ in range(9):  # the storm
            record_security_event(
                session, kind="account_lockout", dedup_key=key, detail="9 accounts"
            )
            session.commit()

    sent = process_pending_alerts(db_engine, today=_unique_day())

    assert sent == 1
    assert len(fake_smtp) == 1
    assert fake_smtp[0]["To"] == "ops@example.test"
    assert "account_lockout" in str(fake_smtp[0]["Subject"])
    body = fake_smtp[0].get_content()
    assert "9" in body  # occurrence_count surfaced in the body

    with Session(db_engine) as session:
        row = session.execute(
            text("SELECT pending_count, sent_at FROM security_alerts WHERE dedup_key = :k"),
            {"k": key},
        ).one()
    assert row.pending_count == 0 and row.sent_at is not None

    # Running again right away (same dedup window): nothing new to send, no second mail.
    assert process_pending_alerts(db_engine, today=_unique_day()) == 0
    assert len(fake_smtp) == 1


def test_a_second_storm_within_the_dedup_window_does_not_resend(
    db_engine: Engine, fake_smtp: list[EmailMessage], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ALERT_DEDUP_WINDOW_SECONDS", "3600")
    key = _key()
    day = _unique_day()
    with Session(db_engine) as session:
        record_security_event(session, kind="account_lockout", dedup_key=key)
        session.commit()
    assert process_pending_alerts(db_engine, today=day) == 1
    assert len(fake_smtp) == 1

    # More occurrences of the SAME key, still inside the dedup window (sent_at is `now()`,
    # far newer than `now() - 3600s`): collapses into the pending row, no second send yet.
    with Session(db_engine) as session:
        record_security_event(session, kind="account_lockout", dedup_key=key)
        session.commit()
    assert process_pending_alerts(db_engine, today=day) == 0
    assert len(fake_smtp) == 1


def test_different_keys_each_get_their_own_mail(
    db_engine: Engine, fake_smtp: list[EmailMessage]
) -> None:
    keys = [_key() for _ in range(3)]
    with Session(db_engine) as session:
        for k in keys:
            record_security_event(session, kind="account_lockout", dedup_key=k)
            session.commit()

    sent = process_pending_alerts(db_engine, today=_unique_day())

    assert sent == 3
    assert len(fake_smtp) == 3


# --- the cap holds ---------------------------------------------------------------------------


def test_the_daily_cap_holds(
    db_engine: Engine, fake_smtp: list[EmailMessage], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ALERT_DAILY_CAP", "2")
    keys = [_key() for _ in range(5)]
    with Session(db_engine) as session:
        for k in keys:
            record_security_event(session, kind="account_lockout", dedup_key=k)
            session.commit()

    day = _unique_day()
    sent = process_pending_alerts(db_engine, today=day)

    assert sent == 2, "the cap must hold: only ALERT_DAILY_CAP mails go out, never more"
    assert len(fake_smtp) == 2

    # The 3 deferred ones are still pending (untouched) -- retried once the cap resets
    # (a later day), never silently dropped.
    with Session(db_engine) as session:
        still_pending = session.execute(
            text(
                "SELECT count(*) FROM security_alerts"
                " WHERE dedup_key = ANY(:keys) AND pending_count > 0 AND sent_at IS NULL"
            ),
            {"keys": keys},
        ).scalar_one()
    assert still_pending == 3

    # The next UTC day resets the cap counter (a fresh row, keyed by `day`) -- raise the cap
    # back up (a plain config change an operator could make) to prove the 3 deferred ones
    # are not lost, only deferred: they go out once there is budget for them.
    monkeypatch.setenv("ALERT_DAILY_CAP", "10")
    tomorrow = day + dt.timedelta(days=1)
    sent_tomorrow = process_pending_alerts(db_engine, today=tomorrow)
    assert sent_tomorrow == 3
    assert len(fake_smtp) == 5


def test_the_recipient_address_is_never_logged(
    db_engine: Engine, fake_smtp: list[EmailMessage], caplog: pytest.LogCaptureFixture
) -> None:
    """R6-5 (T11.2.15): same discipline as ``rag_app.emailer``'s own verification/reset
    e-mails -- the recipient address never shares a log record, even on the happy path."""
    key = _key()
    with Session(db_engine) as session:
        record_security_event(session, kind="account_lockout", dedup_key=key)
        session.commit()
    with caplog.at_level(logging.DEBUG):
        process_pending_alerts(db_engine, today=_unique_day())
    text_log = "\n".join(r.getMessage() for r in caplog.records)
    assert "ops@example.test" not in text_log


# --- retention purge --------------------------------------------------------------------------


def test_purge_old_alerts_removes_only_old_resolved_rows(db_engine: Engine) -> None:
    stale_resolved = _key()
    fresh_resolved = _key()
    stale_but_pending = _key()
    with Session(db_engine) as session:
        session.execute(
            text(
                "INSERT INTO security_alerts (dedup_key, kind, last_seen_at, pending_count,"
                " sent_at) VALUES (:k, 'account_lockout', now() - interval '31 days', 0, now())"
            ),
            {"k": stale_resolved},
        )
        session.execute(
            text(
                "INSERT INTO security_alerts (dedup_key, kind, last_seen_at, pending_count,"
                " sent_at) VALUES (:k, 'account_lockout', now(), 0, now())"
            ),
            {"k": fresh_resolved},
        )
        session.execute(
            text(
                "INSERT INTO security_alerts (dedup_key, kind, last_seen_at, pending_count,"
                " sent_at) VALUES (:k, 'account_lockout', now() - interval '31 days', 1, NULL)"
            ),
            {"k": stale_but_pending},
        )
        session.commit()

    purge_old_alerts(db_engine, retention_days=30)

    with Session(db_engine) as session:
        remaining = set(
            session.execute(
                text("SELECT dedup_key FROM security_alerts WHERE dedup_key = ANY(:keys)"),
                {"keys": [stale_resolved, fresh_resolved, stale_but_pending]},
            ).scalars()
        )
    assert remaining == {fresh_resolved, stale_but_pending}
