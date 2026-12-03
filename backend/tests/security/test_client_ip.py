"""Signed client IP (T12.1.6, T5/V7): the BFF signs the real client address it derived from
``X-Forwarded-For``; the backend trusts only a fresh, correctly-signed
``X-SecRAG-Client-IP`` header and otherwise falls back to the raw connection address and
records a security event. Rate limiting is keyed by account/user + the resolved IP, so one
shared Azure-internal address can no longer bucket every caller together once the signature
is adopted.

Marked ``db`` (like every file in this package, T12.1.0): these specific tests build a
``Request`` directly and never touch the database, but staying inside
``backend/tests/security/`` keeps them out of the plain ``pytest`` step (``-m "not db"``)
and inside ``security-suite`` only -- the existing convention that stops a test running
twice across gate modes (see ``conftest.py``)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterator

import pytest
from fastapi import HTTPException
from sqlalchemy import Engine, text
from starlette.requests import Request

from rag_app import metrics
from rag_app.api import deps as deps_module
from rag_app.api.deps import _client_ip, rate_limit_chat, rate_limit_login
from rag_app.client_ip import (
    CLIENT_IP_HEADER,
    classify_client_ip_header,
    sign_client_ip,
    verify_client_ip_header,
)
from rag_app.config import get_settings
from rag_app.ratelimit import RateLimiter

pytestmark = [pytest.mark.db, pytest.mark.security]


@pytest.fixture(autouse=True)
def _reset_rate_limit_block_audit_cooldown() -> None:
    """15-C-fix5: same reasoning as ``test_wake.py``/``test_csp_report.py``'s own reset --
    ``_record_rate_limit_block``'s coalescing cache is a process-wide singleton keyed by
    action/user/IP; without a reset, an earlier test's block could still be inside the
    cooldown window and silently skip this file's own write, which this module's tests
    below now assert on directly."""
    deps_module._rate_limit_block_audit_last_write.clear()


def _clear_audit_events(engine: Engine) -> None:
    """Same helper as ``test_admin_api.py``'s own (duplicated rather than imported -- that
    module is not a shared fixture library): keeps this file's own new assertions isolated
    from whatever other test in the same session already wrote a ``rate_limit_block`` row."""
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_events"))


@pytest.fixture(autouse=True)
def _clear_audit_events_after_every_test(db_engine: Engine) -> Iterator[None]:
    """15-C-fix5: a handful of this file's tests call ``rate_limit_chat``/``rate_limit_login``
    directly, and those now genuinely write a ``rate_limit_block`` row (see
    ``_record_rate_limit_block``'s module docstring in ``rag_app.api.deps``). Clean up after
    EVERY test, not just the new ones that assert on the row, so this file never becomes
    another source of ``audit_anomaly`` pollution for a later ``e2e``/dashboard test sharing
    the same gate database (the exact class of bug 15-C-fix/fix2/fix3 already found and
    fixed for other files)."""
    yield
    _clear_audit_events(db_engine)


# Low-entropy, repeated-character throwaway values (not real secrets) -- a readable,
# "current-key-..." style literal here trips gitleaks' generic-api-key rule in git history.
KEY = "k" * 36
PREVIOUS_KEY = "p" * 36


def _request(
    headers: dict[str, str], *, method: str = "POST", path: str = "/chat/stream"
) -> Request:
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("10.0.0.5", 51234),  # the shared Azure-internal address, if ever reached
    }
    return Request(scope)


# --- rag_app.client_ip (pure sign/verify) --------------------------------------------------


def test_the_wire_format_matches_the_frontend_signer() -> None:
    """Cross-language fixed vector (frontend/lib/clientIp.test.ts): the real signer is the
    BFF (TypeScript); this proves both sides build the EXACT same header for the same inputs,
    so the format cannot silently drift between the two implementations."""
    header = sign_client_ip("shared-test-key-32-chars-long-00", "203.0.113.99", "POST",
                             "/chat/stream", now=1_700_000_000)  # fmt: skip
    assert header == (
        "203.0.113.99|1700000000|"
        "dd60e23e6ade9717baed6319761684493fbc7f4e32d38d08349cf89dd958e43a"
    )


def test_a_freshly_signed_header_verifies() -> None:
    header = sign_client_ip(KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    resolved = verify_client_ip_header(header, [KEY], "POST", "/chat/stream", now=1_010)
    assert resolved == "203.0.113.7"


def test_a_120s_old_signature_is_accepted() -> None:
    """T12.3.0a (DEBT-038): a cold start can take longer than the old 30 s window; 120 s
    must still verify."""
    header = sign_client_ip(KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    resolved = verify_client_ip_header(header, [KEY], "POST", "/chat/stream", now=1_120)
    assert resolved == "203.0.113.7"


def test_a_301s_old_signature_is_rejected_as_stale() -> None:
    """T12.3.0a (DEBT-038) Done-when: 301 s rejected, and classified as "stale" (a key DOES
    match -- it is genuinely too old), not "forged"."""
    header = sign_client_ip(KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    assert verify_client_ip_header(header, [KEY], "POST", "/chat/stream", now=1_301) is None
    client_ip, result = classify_client_ip_header(header, [KEY], "POST", "/chat/stream", now=1_301)
    assert client_ip is None
    assert result == "stale"


def test_signed_for_a_different_method_or_path_does_not_verify() -> None:
    header = sign_client_ip(KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    assert verify_client_ip_header(header, [KEY], "DELETE", "/chat/stream", now=1_000) is None
    assert verify_client_ip_header(header, [KEY], "POST", "/account", now=1_000) is None


def test_an_unknown_key_does_not_verify() -> None:
    header = sign_client_ip(KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    assert verify_client_ip_header(header, ["some-other-key-entirely-0000000000"], "POST",
                                    "/chat/stream", now=1_000) is None  # fmt: skip


def test_the_previous_key_still_verifies_during_a_rotation() -> None:
    header = sign_client_ip(PREVIOUS_KEY, "203.0.113.7", "POST", "/chat/stream", now=1_000)
    assert (
        verify_client_ip_header(header, [KEY, PREVIOUS_KEY], "POST", "/chat/stream", now=1_000)
        == "203.0.113.7"
    )


def test_a_malformed_header_does_not_verify() -> None:
    assert verify_client_ip_header("not-the-right-shape", [KEY], "POST", "/chat/stream") is None


# --- rag_app.api.deps._client_ip (missing/forged/stale -> fallback + event) ----------------


@pytest.fixture()
def client_ip_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", KEY)


def test_a_valid_signature_is_trusted_over_the_connection_address(client_ip_env: None) -> None:
    header = sign_client_ip(KEY, "198.51.100.9", "POST", "/chat/stream")
    assert _client_ip(_request({CLIENT_IP_HEADER: header})) == "198.51.100.9"


_STALE_HEADER = sign_client_ip(KEY, "198.51.100.9", "POST", "/chat/stream", now=1)


@pytest.mark.parametrize(
    ("headers", "expected_result"),
    [
        ({}, "fallback"),  # no header at all
        ({CLIENT_IP_HEADER: "198.51.100.9|9999999999|deadbeef"}, "forged"),  # wrong signature
        ({CLIENT_IP_HEADER: _STALE_HEADER}, "stale"),  # signed, but far outside the window
    ],
    ids=["missing", "forged", "stale"],
)
def test_missing_forged_or_stale_signature_falls_back_and_records_the_right_result(
    client_ip_env: None,
    headers: dict[str, str],
    expected_result: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """T12.3.0a (DEBT-038): the three non-``verified`` outcomes are told apart in the metric
    (``client_ip_signature_total{result=...}``), never just one generic "invalid" bucket."""
    before = metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result=expected_result)._value.get()
    with caplog.at_level(logging.WARNING, logger="rag_app.api.deps"):
        resolved = _client_ip(_request(headers))
    assert resolved == "10.0.0.5"  # the connection address, never the (possibly forged) header
    after = metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result=expected_result)._value.get()
    assert after == before + 1
    assert any("client IP" in r.message for r in caplog.records)
    # Log hygiene: the event line never carries the candidate/forged IP value itself.
    assert not any("198.51.100.9" in r.message for r in caplog.records)


def test_a_valid_signature_records_the_verified_result(client_ip_env: None) -> None:
    before = metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result="verified")._value.get()
    header = sign_client_ip(KEY, "198.51.100.9", "POST", "/chat/stream")
    _client_ip(_request({CLIENT_IP_HEADER: header}))
    after = metrics.CLIENT_IP_SIGNATURE_TOTAL.labels(result="verified")._value.get()
    assert after == before + 1


def test_a_signature_replayed_onto_a_different_path_does_not_verify_at_the_deps_level(
    client_ip_env: None,
) -> None:
    """Done-when: "a signature for another path rejected" -- checked at the level the
    backend actually uses it (``_client_ip``), not only the pure ``client_ip`` module."""
    header = sign_client_ip(KEY, "198.51.100.9", "POST", "/chat/stream")
    request = _request({CLIENT_IP_HEADER: header}, path="/account")
    assert _client_ip(request) == "10.0.0.5"


def test_an_incoming_header_is_simply_ignored_when_the_feature_is_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CLIENT_IP_HMAC_KEYS", "")
    header = sign_client_ip(KEY, "198.51.100.9", "POST", "/chat/stream")
    # No key configured at all: today's normal path (12a-C/D, before T12.1.7) -- the header,
    # even a validly-signed one, is beside the point, and this must not look like an attack.
    assert _client_ip(_request({CLIENT_IP_HEADER: header})) == "10.0.0.5"


# --- rate limiting keyed by account/user + real IP -----------------------------------------


def test_rate_limit_chat_buckets_two_signed_clients_separately(client_ip_env: None) -> None:
    """Done-when (T12.1.6): two simulated clients -> two buckets. Both requests carry the
    SAME user id (``request.state.user_id``, set by ``get_current_user``) but a DIFFERENT
    signed real IP, so only the IP half of the key can explain the separation."""
    cost = get_settings().rate_limit_chat_cost
    limiter = RateLimiter(capacity=cost, refill_per_second=0.0)
    user_id = "11111111-1111-1111-1111-111111111111"

    def req(ip: str) -> Request:
        request = _request({CLIENT_IP_HEADER: sign_client_ip(KEY, ip, "POST", "/chat/stream")})
        request.state.user_id = user_id
        return request

    rate_limit_chat(req("203.0.113.1"), limiter)  # exhausts client A's bucket
    with pytest.raises(HTTPException):
        rate_limit_chat(req("203.0.113.1"), limiter)  # same client again: refused
    rate_limit_chat(req("203.0.113.2"), limiter)  # a DIFFERENT real IP: its own bucket


def test_rate_limit_login_is_keyed_by_account_not_only_ip() -> None:
    """The submitted email is read from the raw body (not a second typed body parameter --
    see ``rate_limit_login``'s docstring) so two different accounts from the SAME connection
    address get separate buckets."""
    limiter = RateLimiter(capacity=1.0, refill_per_second=0.0)

    def make_request(email: str) -> Request:
        async def receive() -> dict[str, object]:
            body = json.dumps({"email": email, "password": "x"}).encode()
            return {"type": "http.request", "body": body, "more_body": False}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/auth/login",
            "headers": [(b"content-type", b"application/json")],
            "client": ("10.0.0.5", 51234),
        }
        return Request(scope, receive)

    asyncio.run(rate_limit_login(make_request("alice@example.test"), limiter))  # exhausts alice
    with pytest.raises(HTTPException):
        asyncio.run(rate_limit_login(make_request("alice@example.test"), limiter))
    asyncio.run(rate_limit_login(make_request("bob@example.test"), limiter))  # a different account


# --- 15-C-fix5: the rate_limit_block audit write, now synchronous ---------------------------


def test_rate_limit_chat_block_writes_a_real_audit_row(
    client_ip_env: None, db_engine: Engine
) -> None:
    """15-C-fix5 (DA-15-C-fix4-1): ``rate_limit_chat`` is a SYNC dependency -- this proves
    that shape of call site really writes a ``rate_limit_block`` row now (never reachable
    before 15-C-fix5, see ``rag_app.api.deps``'s own module comment). Fails on the pre-fix
    code (the write was queued via a dropped ``BackgroundTask`` and never ran at all)."""
    _clear_audit_events(db_engine)
    cost = get_settings().rate_limit_chat_cost
    limiter = RateLimiter(capacity=cost, refill_per_second=0.0)
    request = _request(
        {CLIENT_IP_HEADER: sign_client_ip(KEY, "203.0.113.50", "POST", "/chat/stream")}
    )
    request.state.user_id = "22222222-2222-2222-2222-222222222222"
    rate_limit_chat(request, limiter)  # exhausts the bucket
    with pytest.raises(HTTPException):
        rate_limit_chat(request, limiter)  # the real, audited block
    with db_engine.begin() as conn:
        rows = conn.execute(
            text("SELECT target, result FROM audit_events WHERE event_type = 'rate_limit_block'")
        ).all()
    assert [tuple(r) for r in rows] == [("chat", "blocked")]


def test_rate_limit_login_block_writes_a_real_audit_row(db_engine: Engine) -> None:
    """15-C-fix5: ``rate_limit_login`` is an ASYNC dependency -- the other distinct call
    shape (vs. ``rate_limit_chat``'s sync one) sharing the SAME ``_record_rate_limit_block``
    helper. Fails on the pre-fix code for the same reason as the chat test above."""
    _clear_audit_events(db_engine)
    limiter = RateLimiter(capacity=1.0, refill_per_second=0.0)

    def make_request() -> Request:
        async def receive() -> dict[str, object]:
            body = json.dumps({"email": "carol@example.test", "password": "x"}).encode()
            return {"type": "http.request", "body": body, "more_body": False}

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/auth/login",
            "headers": [(b"content-type", b"application/json")],
            "client": ("198.51.100.77", 51234),
        }
        return Request(scope, receive)

    asyncio.run(rate_limit_login(make_request(), limiter))
    with pytest.raises(HTTPException):
        asyncio.run(rate_limit_login(make_request(), limiter))
    with db_engine.begin() as conn:
        rows = conn.execute(
            text("SELECT target, result FROM audit_events WHERE event_type = 'rate_limit_block'")
        ).all()
    assert [tuple(r) for r in rows] == [("login", "blocked")]


def test_a_sustained_flood_writes_at_most_one_audit_row_per_cooldown_window(
    db_engine: Engine,
) -> None:
    """15-C-fix5: the realistic shape once a bucket is exhausted is MANY requests in a row,
    not one -- every one of them would previously have queued (never-run) a fresh
    ``add_task``; now every one calls ``_record_rate_limit_block`` directly, so without the
    in-memory cooldown a flood would open one DB engine/write per request. Calls the helper
    directly 50 times for the SAME key within the SAME cooldown window and asserts exactly
    ONE row landed -- proving the write is bounded, not proving the rate limiter itself
    (that is ``test_ratelimit.py``'s job)."""
    _clear_audit_events(db_engine)
    from rag_app.api.deps import _record_rate_limit_block

    for _ in range(50):
        _record_rate_limit_block("chat", None, "203.0.113.99")
    with db_engine.begin() as conn:
        count = conn.execute(
            text("SELECT count(*) FROM audit_events WHERE event_type = 'rate_limit_block'")
        ).scalar_one()
    assert count == 1


def test_the_audit_cooldown_map_stays_bounded_under_many_distinct_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DA-15-C-fix5-1: before this fix ``_rate_limit_block_audit_last_write`` had no
    eviction at all -- every distinct ``(action, user_id, client_ip)`` key that ever
    triggered a 429 stayed in the dict forever, so an attacker rotating keys (or just
    organic traffic from many distinct IPs) grows it without bound. Shrinks the cooldown
    to effectively zero (every earlier key is already expired the next time the sweep
    runs) and stubs ``make_engine`` to fail fast -- never a real DB write; this test is
    about the in-memory map, not the audit trail -- so many times the cap's worth of
    distinct keys can run quickly. Asserts the map never grows past the configured cap."""

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("db outage (simulated, irrelevant to this test)")

    monkeypatch.setattr(deps_module, "make_engine", _boom)
    monkeypatch.setattr(deps_module, "_RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS", 1e-9)
    cap = deps_module._RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS
    for i in range(cap * 5):
        deps_module._record_rate_limit_block("chat", None, f"203.0.113.{i}")
        # 15-C-fix7: tightened from `<= cap + 1` to `<= cap` -- the map is now a true hard
        # bound (OrderedDict, evict-oldest-if-still-at-cap), never "cap plus one".
        assert len(deps_module._rate_limit_block_audit_last_write) <= cap


def test_the_audit_cooldown_map_is_a_hard_bound_under_a_realistic_sustained_flood(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """15-C-fix7 (DA-15-C-fix6-1, medium, not a blocker): the test above shrinks the
    cooldown to ``1e-9`` so EVERY earlier entry is already expired by the very next call --
    it can never exercise the realistic case DA-15-C-fix6-1 flagged: a flood of MORE than
    the cap's worth of distinct keys arriving WITHIN one real cooldown window, where nothing
    has expired yet and the old implementation's full-map scan + "briefly above the cap"
    behaviour actually showed up. This test keeps the REAL
    ``_RATE_LIMIT_BLOCK_AUDIT_COOLDOWN_SECONDS`` (``5.0``, untouched -- no monkeypatch) and
    sends ``cap + 50`` distinct keys; the whole loop runs in well under a second (no real
    DB/network I/O -- ``make_engine`` returns a throwaway in-memory sqlite engine and
    ``audit.record_event`` is stubbed to a cheap in-process counter, so wall-clock speed is
    never the thing under test), so every one of those keys genuinely lands inside the SAME
    5.0s window -- the exact condition the old implementation mishandled.

    Asserts the three properties DA-15-C-fix6-1 asked for:

    1. **hard bound** -- the map's size never exceeds the cap at ANY point during the flood
       (not "briefly above it", as the pre-fix7 ADR wording put it);
    2. **no skipped row for a live key** -- the most-recently-written key (still inside its
       cooldown, never evicted since it sits at the newest end of the write order) writes
       NO additional audit row when repeated immediately;
    3. **documented residual trade, not a silent loss** -- the FIRST key sent (the one
       evicted purely to make room once the flood reached the cap, even though its own
       cooldown had not actually elapsed) writes AGAIN when repeated -- one extra row on
       that key, exactly the acceptable trade this fix documents, never a permanently
       skipped one."""
    from sqlalchemy import create_engine

    write_count = 0

    def _fake_record_event(session: object, event_type: object, **kwargs: object) -> None:
        nonlocal write_count
        write_count += 1

    monkeypatch.setattr(deps_module, "make_engine", lambda: create_engine("sqlite://"))
    monkeypatch.setattr(deps_module.audit, "record_event", _fake_record_event)

    cap = deps_module._RATE_LIMIT_BLOCK_AUDIT_MAX_KEYS
    flood = cap + 50
    max_size_seen = 0
    for i in range(flood):
        deps_module._record_rate_limit_block("chat", None, f"203.0.113.{i}")
        max_size_seen = max(max_size_seen, len(deps_module._rate_limit_block_audit_last_write))
    assert max_size_seen <= cap, (
        f"map grew past the cap during a {flood}-key flood inside one real cooldown "
        f"window: saw {max_size_seen} > {cap}"
    )

    # Property 2: the LAST key sent is still inside its cooldown (never evicted -- it sits
    # at the newest end of the write order) -- repeating it writes nothing new.
    write_count = 0
    deps_module._record_rate_limit_block("chat", None, f"203.0.113.{flood - 1}")
    assert write_count == 0, "a key still inside its real cooldown must not write again"

    # Property 3: the FIRST key sent was evicted purely to enforce the hard cap (its real
    # cooldown had not elapsed -- the flood finished in well under 5.0s) -- repeating it
    # must write again, never be silently and permanently skipped.
    write_count = 0
    deps_module._record_rate_limit_block("chat", None, "203.0.113.0")
    assert (
        write_count == 1
    ), "a key evicted only to enforce the cap must write again, not be skipped"


def test_a_db_outage_during_a_rate_limit_block_still_raises_429_not_500(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """15-C-fix5: failure injection -- the DB is unreachable (a bad engine, not just an
    unreachable URL this time, to prove the ``try/except`` around the write itself, not
    just connection refusal) while a dependency is blocking a request. The caller must
    still see its own 429, never a 500, and the failure must be logged, not swallowed
    silently."""
    import rag_app.api.deps as deps_module_local

    def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("db outage (simulated)")

    monkeypatch.setattr(deps_module_local, "make_engine", _boom)
    cost = get_settings().rate_limit_chat_cost
    limiter = RateLimiter(capacity=cost, refill_per_second=0.0)
    request = _request(
        {CLIENT_IP_HEADER: sign_client_ip(KEY, "203.0.113.60", "POST", "/chat/stream")}
    )
    request.state.user_id = "33333333-3333-3333-3333-333333333333"
    rate_limit_chat(request, limiter)
    with caplog.at_level(logging.ERROR, logger="rag_app.api.deps"):
        with pytest.raises(HTTPException) as excinfo:
            rate_limit_chat(request, limiter)
    assert excinfo.value.status_code == 429
    assert "rate-limit audit write failed" in caplog.text
