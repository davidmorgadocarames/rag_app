"""T15.24.6 (V1.3.11, block asvs-audit): ``emailer._send`` refuses/strips CR/LF (SMTP header
injection) in ``To``/``Subject`` explicitly, independent of whatever
``email.message.EmailMessage``'s own header policy happens to do. Every ``send_*`` wrapper
goes through ``_send``, so a per-wrapper test proves the guard reaches all six (T15.24.6's
own "every send_* function" done-when wording)."""

from __future__ import annotations

import smtplib

import pytest

from rag_app import emailer

_INJECTED_TO = "victim@example.test\r\nBcc: attacker@example.test"


@pytest.fixture(autouse=True)
def _configured_smtp(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("SMTP_PORT", "2525")


@pytest.fixture(autouse=True)
def _smtp_must_never_be_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    """RED->GREEN proof: before this guard existed, a `To` with an embedded CR/LF reached
    `smtplib.SMTP(...)` at all (whatever happened after was up to the library). After the
    guard, the refusal happens BEFORE any socket is even opened -- proven by monkeypatching
    `smtplib.SMTP` itself to fail loudly if called."""

    def _must_not_be_called(*args: object, **kwargs: object) -> None:
        raise AssertionError("smtplib.SMTP must not be reached for a rejected To/Subject")

    monkeypatch.setattr(smtplib, "SMTP", _must_not_be_called)


# --- To: refused for every send_* wrapper (RED->GREEN) --------------------------------------


def test_send_verification_email_refuses_a_crlf_to() -> None:
    emailer.send_verification_email(_INJECTED_TO, "tok")  # must not raise


def test_send_already_registered_email_refuses_a_crlf_to() -> None:
    emailer.send_already_registered_email(_INJECTED_TO)


def test_send_password_reset_email_refuses_a_crlf_to() -> None:
    emailer.send_password_reset_email(_INJECTED_TO, "tok")


def test_send_account_created_email_refuses_a_crlf_to() -> None:
    emailer.send_account_created_email(_INJECTED_TO, "tok")


def test_send_security_alert_email_refuses_a_crlf_to() -> None:
    assert emailer.send_security_alert_email(_INJECTED_TO, "subject", "body") is False


def test_send_password_reset_unknown_account_email_refuses_a_crlf_to() -> None:
    emailer.send_password_reset_unknown_account_email(_INJECTED_TO)


def test_send_refuses_a_crlf_to_directly_and_returns_false() -> None:
    assert emailer._send(_INJECTED_TO, "subject", "body", kind="verification") is False


def test_send_refuses_other_c0_control_characters_in_to_too() -> None:
    assert emailer._send("victim@example.test\x00evil", "s", "b", kind="verification") is False


# --- Subject: neutralised, not refused (cosmetic field) --------------------------------------


@pytest.mark.live_db_optional
def test_send_security_alert_email_neutralises_a_crlf_subject(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``send_security_alert_email`` is the one wrapper whose ``subject`` is genuinely
    caller-supplied (every other wrapper's subject is a fixed, code-controlled string that
    can never carry a caller's CR/LF) -- restore a real, inert `smtplib.SMTP` so `_send`'s
    own send path runs far enough to build the `EmailMessage` and inspect it.

    ``live_db_optional`` (DA-B-3 exemption, same precedent as ``test_log_hygiene.py``'s own
    ``test_emailer_with_an_unreachable_smtp_host_does_not_raise``): proceeding past the
    "configured" check reaches ``_email_sending_paused()``'s own read-only probe, which
    passes identically whether ``DATABASE_URL`` happens to be reachable in this environment
    or not."""
    captured: dict[str, object] = {}

    class _FakeServer:
        def __enter__(self) -> "_FakeServer":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def send_message(self, message: object) -> None:
            captured["message"] = message

    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **kw: _FakeServer())
    ok = emailer.send_security_alert_email(
        "ops@example.test", "Alert\r\nX-Injected: evil", "body"
    )
    assert ok is True
    message = captured["message"]
    subject = message["Subject"]
    assert "\r" not in subject and "\n" not in subject


@pytest.mark.live_db_optional
def test_send_neutralises_a_crlf_subject_directly(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class _FakeServer:
        def __enter__(self) -> "_FakeServer":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def send_message(self, message: object) -> None:
            captured["message"] = message

    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **kw: _FakeServer())
    ok = emailer._send(
        "ok@example.test", "Subject\r\nBcc: attacker@example.test", "body", kind="verification"
    )
    assert ok is True
    message = captured["message"]
    assert "\r" not in message["Subject"] and "\n" not in message["Subject"]
