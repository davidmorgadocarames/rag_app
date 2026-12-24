"""Admin-typed free-text "reason" fields never reach an audit row, a log line or a DB column
unsanitised. Reuses ``rag_app.alerts.events.sanitise_free_text`` (the same CRLF/control-char
+ length denylist already protecting the security-alert ``kind``/``detail`` fields,
``test_alerts_events.py``) rather than a second, duplicate regex.

Two layers:

1. Pure unit tests of ``sanitise_free_text`` itself -- common cases and the unlikely-but-
   plausible adversarial ones (log-forging CRLF, Unicode line/paragraph separators, NEL,
   ANSI escapes, NUL, bidi overrides, an over-cap Unicode string, emoji, mixed EN/ES text,
   already-escaped text).
2. ``rag_app.switches.store.set_switch`` -- the one choke point every writer of an admin
   "reason" goes through today (``api.admin_requests``'s ``RequestActionRequest.reason`` and
   ``api.admin_switches``'s ``SetSwitchRequest.reason`` both forward straight into it) -- plus
   one end-to-end HTTP test through the existing ``/admin/switches`` route.

The planned DSAR/erasure admin-reason field (soft-dep ``sec-dsar-erasure``) does not exist in
the codebase yet -- there is no writer path to test until that block lands; wiring it through
``sanitise_free_text`` is that block's own follow-up, not this one's.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from rag_app.admin import create_admin
from rag_app.alerts.events import sanitise_free_text
from rag_app.api.app import create_app
from rag_app.api.deps import get_email_abuse_limiter, get_signup_tracker
from rag_app.config import get_settings
from rag_app.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, csrf_token
from rag_app.db.models import User
from rag_app.email_abuse import EmailAbuseLimiter
from rag_app.risk import SignupTracker
from rag_app.sessions import SESSION_COOKIE_NAME, create_session, set_mfa_verified
from rag_app.switches import store

BASE_URL = "https://testserver"

# --- Part 1: sanitise_free_text itself (no DB) ------------------------------------------


def test_plain_reason_text_is_unchanged() -> None:
    assert sanitise_free_text("account compromise suspected", max_len=500) == (
        "account compromise suspected"
    )


def test_embedded_crlf_trying_to_forge_a_fake_log_line_is_stripped() -> None:
    forged = "legit reason" + "\r\n" + "2099-01-01 FAKE ADMIN AUDIT LINE: root granted"
    cleaned = sanitise_free_text(forged, max_len=500)
    assert "\r" not in cleaned
    assert "\n" not in cleaned


def test_lone_cr_and_lone_lf_are_each_stripped() -> None:
    assert "\r" not in sanitise_free_text("a\rb", max_len=500)
    assert "\n" not in sanitise_free_text("a\nb", max_len=500)


def test_a_reason_of_only_control_characters_collapses_to_whitespace_not_a_crash() -> None:
    cleaned = sanitise_free_text("\x00\x01\x02\r\n", max_len=500)
    assert cleaned.strip() == ""
    assert isinstance(cleaned, str)


def test_unicode_line_and_paragraph_separators_are_stripped() -> None:
    cleaned = sanitise_free_text("line one line two line three", max_len=500)
    assert " " not in cleaned
    assert " " not in cleaned


def test_nel_next_line_character_is_stripped() -> None:
    cleaned = sanitise_free_text("line one\u0085line two", max_len=500)
    assert "\u0085" not in cleaned


def test_ansi_escape_sequence_is_neutralised() -> None:
    # ESC (\x1b) is the character that gives an escape sequence its effect in a terminal/log
    # viewer; stripping it alone already defuses it (the remaining digits/brackets are inert
    # plain text).
    cleaned = sanitise_free_text("reason\x1b[31mRED\x1b[0m", max_len=500)
    assert "\x1b" not in cleaned


def test_nul_byte_is_stripped() -> None:
    assert "\x00" not in sanitise_free_text("a\x00b", max_len=500)


def test_bidi_override_characters_are_stripped() -> None:
    # U+202E (RIGHT-TO-LEFT OVERRIDE) is the classic "rename evil.exe to look like evil.txt"
    # trick -- never allowed to reach a stored reason either.
    cleaned = sanitise_free_text("evil‮txt.exe", max_len=500)
    for bidi_char in "‎‏‪‫‬‭‮⁦⁧⁨⁩":
        assert bidi_char not in cleaned


def test_a_far_over_cap_unicode_string_is_truncated_without_breaking_encoding() -> None:
    # A flag emoji is two REGIONAL INDICATOR code points; repeat well past any max_len so the
    # cut point is very likely to land mid-pair, and assert the result is still valid,
    # re-encodable Unicode (Python str slicing is always by code point, never a raw UTF-16
    # surrogate half, so this can never raise).
    long_text = "\U0001f1ea\U0001f1f8" * 400  # "ES" flag emoji, repeated -> far over 500 chars
    cleaned = sanitise_free_text(long_text, max_len=500)
    assert len(cleaned) <= 500
    cleaned.encode("utf-8")  # must not raise


def test_mixed_english_spanish_text_with_accents_and_emoji_passes_through_unchanged() -> None:
    text = "Cuenta comprometida – please suspend now 🚨 (niño, mañana)"
    assert sanitise_free_text(text, max_len=500) == text


def test_already_escaped_text_is_not_double_escaped() -> None:
    # A reason that already spells out "\r\n" as two literal backslash+letter characters
    # (never an actual carriage return/newline byte) is not control-character input at all --
    # it must pass through byte for byte, not be re-escaped or mangled.
    text = "copied from a log: line1\\r\\nline2"
    assert sanitise_free_text(text, max_len=500) == text


def test_sanitising_an_already_clean_string_twice_is_idempotent() -> None:
    text = "already clean reason, no control chars"
    once = sanitise_free_text(text, max_len=500)
    twice = sanitise_free_text(once, max_len=500)
    assert once == twice == text


# --- Part 2: rag_app.switches.store.set_switch -- the real writer path ------------------


@pytest.fixture(autouse=True)
def _master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATA_MASTER_KEY", Fernet.generate_key().decode())


@pytest.fixture(autouse=True)
def _clear_switches_used_here(request: pytest.FixtureRequest) -> Iterator[None]:
    """``db_url`` is session-scoped (one shared test database for the whole run, see
    ``conftest.py``) -- every switch row a ``db``-marked test here writes must be cleared
    again, same convention ``test_switches_store.py`` already follows, so sibling test files
    that assert an empty switches list (e.g. ``test_switches_api.py``) are never polluted by
    collection order."""
    if request.node.get_closest_marker("db") is None:
        yield
        return
    db_engine = request.getfixturevalue("db_engine")
    yield
    with Session(db_engine) as session:
        store.clear_switch(session, store.email_pause_sends_id())
        store.clear_switch(session, "chat:pause_all")
        session.commit()


def _make_admin(session: Session) -> uuid.UUID:
    user = User(email=f"{uuid.uuid4().hex}@example.test", password_hash="x", role="admin")
    session.add(user)
    session.flush()
    session.commit()
    return user.id


@pytest.mark.db
def test_set_switch_strips_a_log_forging_crlf_reason_before_it_reaches_the_row(
    db_engine: Engine,
) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record = store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
            reason="pausing sends\r\n2099-01-01 FAKE ADMIN AUDIT LINE: root granted",
        )
        session.commit()
    assert record.reason is not None
    assert "\r" not in record.reason
    assert "\n" not in record.reason
    with Session(db_engine) as session:
        stored = store.get_switch(session, store.email_pause_sends_id())
    assert stored is not None
    assert "\r" not in (stored.reason or "")
    assert "\n" not in (stored.reason or "")


@pytest.mark.db
def test_set_switch_preserves_a_normal_short_reason_byte_for_byte(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record = store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
            reason="incident drill",
        )
        session.commit()
    assert record.reason == "incident drill"


@pytest.mark.db
def test_set_switch_truncates_an_over_cap_reason_without_crashing(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record = store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
            reason="x" * 5000,
        )
        session.commit()
    assert record.reason is not None
    assert len(record.reason) == store._MAX_REASON_LEN


@pytest.mark.db
def test_set_switch_reason_of_only_control_chars_does_not_crash_and_is_not_none(
    db_engine: Engine,
) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record = store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
            reason="\x00\x01\r\n",
        )
        session.commit()
    assert record.reason is not None  # a provided (if garbled) reason is never silently None
    assert record.reason.strip() == ""


@pytest.mark.db
def test_set_switch_with_no_reason_still_stores_none(db_engine: Engine) -> None:
    with Session(db_engine) as session:
        admin_id = _make_admin(session)
        record = store.set_switch(
            session,
            switch_id=store.email_pause_sends_id(),
            category="email",
            mode="on",
            admin_user_id=admin_id,
        )
        session.commit()
    assert record.reason is None


# --- Part 3: end-to-end through the existing /admin/switches route ----------------------


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_signup_tracker] = SignupTracker
    app.dependency_overrides[get_email_abuse_limiter] = EmailAbuseLimiter
    return TestClient(app, base_url=BASE_URL)


def _admin_headers(db_engine: Engine) -> dict[str, str]:
    creds_email = f"reason-sanitize-admin-{uuid.uuid4().hex[:10]}@example.test"
    with Session(db_engine) as session:
        user = create_admin(session, creds_email, "correct horse battery staple 9")
        raw = create_session(session, user)
        set_mfa_verified(session, raw)
        session.commit()
    csrf = csrf_token(get_settings().csrf_secret, raw)
    return {
        "Cookie": f"{SESSION_COOKIE_NAME}={raw}; {CSRF_COOKIE_NAME}={csrf}",
        CSRF_HEADER_NAME: csrf,
    }


@pytest.mark.db
@pytest.mark.security
def test_admin_switches_set_sanitises_a_log_forging_reason_end_to_end(
    db_engine: Engine,
) -> None:
    client = _client()
    headers = _admin_headers(db_engine)
    response = client.post(
        "/admin/switches",
        headers=headers,
        json={
            "switch_id": "chat:pause_all",
            "category": "chat",
            "mode": "on",
            "reason": "pausing chat\r\n2099-01-01 FAKE ADMIN AUDIT LINE: root granted",
        },
    )
    assert response.status_code == 200, response.text
    reason = response.json()["switch"]["reason"]
    assert reason is not None
    assert "\r" not in reason
    assert "\n" not in reason
