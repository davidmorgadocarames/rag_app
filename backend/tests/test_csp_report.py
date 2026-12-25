"""``/csp-report`` (T12.2.2, E5): unauthenticated, rate-limited per real IP, body-size
capped, logs only the violated directive + blocked origin (no query string, no PII),
explicitly CSRF-exempt, accepts both report shapes a browser sends.

No DB needed on the route's own hot path (in-memory rate limiter, no session/account
lookup) -- plain ``pytest`` step, like ``test_security_headers.py`` (T12.2.4's own gate).
**T15.3.2 added a ``BackgroundTask`` that DOES open its own engine** (``rag_app.csp_report.
_record_csp_report_events`` -> ``make_engine()``, from ``DATABASE_URL`` at call time) to
write the ``csp_report`` audit event -- see ``_no_live_database`` below for why every test
here pins that URL to a deliberately unreachable address rather than relying on it being
unset/absent."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient

from rag_app import metrics
from rag_app.api import deps as deps_module
from rag_app.api.app import create_app
from rag_app.api.deps import get_rate_limiter
from rag_app.csp_report import _sanitize_directive, blocked_origin, parse_report_entries
from rag_app.ratelimit import RateLimiter


@pytest.fixture(autouse=True)
def _reset_rate_limit_block_audit_cooldown() -> None:
    """15-C-fix5: ``_record_rate_limit_block``'s coalescing cache (module-level, keyed by
    action/user/IP) is a process-wide singleton -- without a reset, an earlier test's block
    (in THIS file or another one sharing TestClient's default loopback IP) could still be
    inside the cooldown window and silently skip this file's own write attempt, which would
    make the fail-closed log assertion below flaky depending on test order."""
    deps_module._rate_limit_block_audit_last_write.clear()


@pytest.fixture(autouse=True)
def _no_live_database(monkeypatch: pytest.MonkeyPatch) -> None:
    """15-C-fix3 (DA-15-C-fix2-1's own sibling bug): this file's module docstring has
    promised "No DB needed" since T12.2.2, but T15.3.2's ``BackgroundTask`` audit write
    (``_record_csp_report_events``) opens a REAL engine from ``DATABASE_URL`` at call time,
    with no marker/fixture enforcing isolation the way ``@pytest.mark.db`` tests get
    (``backend/tests/conftest.py``'s ``_db_tests_use_the_harness_database`` explicitly
    SKIPS non-``db`` tests, and ``test_db_isolation.py``'s own `DA-B-3` guard is never
    invoked for them either). Plain ``pytest`` (this file's own gate step, no ``db`` marker)
    never sets ``DATABASE_URL`` on its own, but when it runs as ONE step inside a single
    `scripts/gate.sh --only ...` invocation that ALSO brings up the real gate stack for an
    EARLIER step (`db-tests`, `security-suite`, ...), that stack's own `DATABASE_URL` stays
    exported globally for every LATER step too -- so this file's background task silently
    SUCCEEDS instead of failing closed, writing a real `csp_report` audit row into the
    SHARED `secrag_gate` database. Reproduced for real
    (`gate-20261130T062309Z-1789244.log`/`gate-20261130T070147Z`-shaped runs): that row's
    `(event_type, target)` group -- `('csp_report', 'script-src-elem:https://evil.
    example.com')` -- was the SOLE group inside `e2e`'s own 15-minute `audit_anomaly`
    window at the exact moment `admin-dashboard.spec.ts`'s "nothing to alert on" check ran,
    tripping the alert for real; neither `login_failure`/`lockout` nor the `wake`
    rate-limit floods this fix's OTHER half excludes were the actual cause. A deliberately
    unreachable, well-formed URL (never an unset/deleted env var, which would fall back to
    `Settings.database_url`'s own dev-Postgres default and could just as easily write into
    a DEVELOPER'S REAL local database instead) makes the background task fail closed
    exactly as `test_a_crlf_injection_in_the_directive_stays_a_single_log_line`'s own
    comment already documents as the expected "DB-less" path -- restoring this file's own
    promise regardless of what else happens to be up when it runs."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://x:x@127.0.0.1:1/x")


def _client() -> TestClient:
    return TestClient(create_app())


# --- pure helpers -----------------------------------------------------------------------


def test_blocked_origin_strips_path_and_query() -> None:
    assert (
        blocked_origin("https://evil.example.com:8443/x.js?secret=1")
        == "https://evil.example.com:8443"
    )


@pytest.mark.parametrize("token", ["inline", "eval", ""])
def test_blocked_origin_passes_through_non_url_tokens(token: str) -> None:
    assert blocked_origin(token) in (token, "(none)")


def test_blocked_origin_sanitises_a_hostile_non_url_fallback_value() -> None:
    """The non-URL fallback (``blocked-uri`` with no scheme/netloc) used to return the
    attacker-controlled value verbatim, capped only by length -- a log-injection risk
    (``logger.warning`` below) and a value that could carry a raw separator byte into the
    audit log's ``target`` field. It must now go through the same CRLF/ANSI/control-strip as
    ``_sanitize_directive``."""
    result = blocked_origin("\x1f\x1finjected\r\n\x1b[31mX")
    assert "\x1f" not in result
    assert "\r" not in result
    assert "\n" not in result
    assert "\x1b" not in result
    assert "X" in result


def test_parse_report_entries_legacy_shape() -> None:
    payload = {
        "csp-report": {
            "violated-directive": "script-src-elem",
            "blocked-uri": "https://evil.example.com/x.js?a=b",
        }
    }
    assert parse_report_entries(payload) == [("script-src-elem", "https://evil.example.com")]


def test_parse_report_entries_reporting_api_shape() -> None:
    payload = [
        {
            "type": "csp-violation",
            "body": {
                "effectiveDirective": "style-src-elem",
                "blockedURL": "https://cdn.example.com/evil.css?x=1",
            },
        }
    ]
    assert parse_report_entries(payload) == [("style-src-elem", "https://cdn.example.com")]


def test_parse_report_entries_ignores_unrelated_reporting_api_entries() -> None:
    payload = [{"type": "deprecation", "body": {}}]
    assert parse_report_entries(payload) == []


# --- _sanitize_directive (DA-12aE-1: cap + strip, mirroring blocked_origin()) ------------


def test_sanitize_directive_strips_newlines_and_crlf() -> None:
    result = _sanitize_directive("script-src\r\ninjected: fake log line\nFAIL=1")
    assert "\n" not in result
    assert "\r" not in result


def test_sanitize_directive_strips_ansi_escapes() -> None:
    result = _sanitize_directive("script-src\x1b[31mRED\x1b[0m")
    assert "\x1b" not in result


def test_sanitize_directive_caps_length() -> None:
    result = _sanitize_directive("a" * 500)
    assert len(result) == 64


def test_sanitize_directive_strips_unicode() -> None:
    result = _sanitize_directive("scrîpt-src\U0001f600")
    assert result == "scrpt-src"


def test_sanitize_directive_falls_back_to_unknown_when_nothing_survives() -> None:
    assert _sanitize_directive("\U0001f600\U0001f600") == "unknown"


def test_parse_report_entries_sanitizes_a_hostile_directive() -> None:
    payload = {
        "csp-report": {
            "violated-directive": "script-src\r\ninjected: fake log line",
            "blocked-uri": "",
        }
    }
    (directive, _origin) = parse_report_entries(payload)[0]
    assert "\n" not in directive
    assert "\r" not in directive


# --- the route --------------------------------------------------------------------------


def test_accepts_legacy_content_type(caplog: pytest.LogCaptureFixture) -> None:
    client = _client()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report",
            content=(
                b'{"csp-report": {"violated-directive": "script-src-elem", '
                b'"blocked-uri": "https://evil.example.com/x.js?token=abc"}}'
            ),
            headers={"Content-Type": "application/csp-report"},
        )
    assert response.status_code == 204
    assert "script-src-elem" in caplog.text
    assert "https://evil.example.com" in caplog.text
    assert "token=abc" not in caplog.text


def test_database_url_is_pinned_unreachable_for_every_test_in_this_file() -> None:
    """15-C-fix3: ``_no_live_database`` (autouse) must win over whatever ``DATABASE_URL`` an
    EARLIER `scripts/gate.sh` step in the SAME `--only` invocation (e.g. `db-tests`, which
    brings up the real gate stack before this file's own `pytest` step runs) already
    exported into this process's environment. Fails outright without that fixture -- a
    normal standalone run leaves it unset, a gate run leaves it pointing at the REAL
    `secrag_gate` database, neither matches this exact, deliberately-unreachable literal."""
    import os

    assert os.environ.get("DATABASE_URL") == "postgresql+psycopg://x:x@127.0.0.1:1/x"


def test_the_audit_write_background_task_cannot_reach_a_live_database(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """15-C-fix3: proves ``_no_live_database`` is actually enforced, not just documented --
    the SAME request as ``test_accepts_legacy_content_type`` above, but asserting the
    ``BackgroundTask``'s own audit write genuinely fails closed (logs "csp-report audit
    write failed", never raises, never reaches a real database) -- regardless of whatever
    real, reachable ``DATABASE_URL`` an EARLIER `scripts/gate.sh` step in the SAME
    invocation (e.g. `db-tests`, which brings up the real gate stack) left exported in this
    process's environment; this test asserts the autouse fixture's own override, not
    whatever happens to be ambient. Fails on the pre-fix code (no such fixture existed, so
    whatever ambient `DATABASE_URL` the gate run happened to export would have been used
    verbatim -- exactly the real failure this fix closes, `gate-20261130T062309Z-
    1789244.log`)."""
    client = _client()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report",
            content=(
                b'{"csp-report": {"violated-directive": "script-src-elem", '
                b'"blocked-uri": "https://evil.example.com/x.js?token=abc"}}'
            ),
            headers={"Content-Type": "application/csp-report"},
        )
    assert response.status_code == 204
    assert "csp-report audit write failed" in caplog.text


def test_accepts_reporting_api_content_type(caplog: pytest.LogCaptureFixture) -> None:
    client = _client()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report",
            content=(
                b'[{"type": "csp-violation", "body": {"effectiveDirective": "connect-src", '
                b'"blockedURL": "https://exfil.example.net/beacon?id=42"}}]'
            ),
            headers={"Content-Type": "application/reports+json"},
        )
    assert response.status_code == 204
    assert "connect-src" in caplog.text
    assert "https://exfil.example.net" in caplog.text
    assert "beacon" not in caplog.text
    assert "id=42" not in caplog.text


def test_malformed_json_is_dropped_silently() -> None:
    client = _client()
    response = client.post(
        "/csp-report",
        content=b"not json at all",
        headers={"Content-Type": "application/csp-report"},
    )
    assert response.status_code == 204


def test_oversized_body_is_rejected_by_content_length() -> None:
    client = _client()
    response = client.post(
        "/csp-report",
        content=b"{}",
        headers={"Content-Type": "application/csp-report", "Content-Length": str(10 * 1024)},
    )
    assert response.status_code == 204


def test_a_request_with_no_csrf_token_is_still_accepted() -> None:
    """Explicitly CSRF-exempt (no session cookie, no session to protect) -- unlike every
    other state-changing route, no ``X-CSRF-Token`` header is ever required here."""
    client = _client()
    response = client.post(
        "/csp-report",
        content=b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}',
        headers={"Content-Type": "application/csp-report"},
    )
    assert response.status_code == 204


def test_a_crlf_injection_in_the_directive_stays_a_single_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client()
    body = json.dumps(
        {
            "csp-report": {
                "violated-directive": "script-src\r\nFAKE LOG LINE level=CRITICAL",
                "blocked-uri": "",
            }
        }
    ).encode()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report", content=body, headers={"Content-Type": "application/csp-report"}
        )
    assert response.status_code == 204
    # T15.3.2: the audit-write BackgroundTask (rag_app.audit, best-effort) ALSO logs on this
    # module's logger when it cannot reach a database (expected in this DB-less fast test,
    # not the thing under test here) -- scope the "stays a single line" assertion to the CSP
    # violation message itself, not the whole logger's record count.
    csp_records = [r for r in caplog.records if r.getMessage().startswith("csp violation:")]
    assert len(csp_records) == 1
    message = csp_records[0].getMessage()
    assert "\n" not in message
    assert "\r" not in message


def test_an_ansi_escape_in_the_directive_is_stripped_before_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client()
    body = json.dumps(
        {"csp-report": {"violated-directive": "script-src\x1b[31mRED\x1b[0m", "blocked-uri": ""}}
    ).encode()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report", content=body, headers={"Content-Type": "application/csp-report"}
        )
    assert response.status_code == 204
    assert "\x1b" not in caplog.records[0].getMessage()


def test_an_oversized_directive_is_capped_before_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client()
    body = json.dumps({"csp-report": {"violated-directive": "x" * 500, "blocked-uri": ""}}).encode()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report", content=body, headers={"Content-Type": "application/csp-report"}
        )
    assert response.status_code == 204
    message = caplog.records[0].getMessage()
    assert "x" * 65 not in message
    assert "x" * 64 in message


def test_a_unicode_directive_is_stripped_before_logging(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client()
    body = json.dumps(
        {"csp-report": {"violated-directive": "scrîpt-src\U0001f600", "blocked-uri": ""}}
    ).encode()
    with caplog.at_level(logging.WARNING, logger="rag_app.csp_report"):
        response = client.post(
            "/csp-report", content=body, headers={"Content-Type": "application/csp-report"}
        )
    assert response.status_code == 204
    message = caplog.records[0].getMessage()
    assert "î" not in message
    assert "\U0001f600" not in message
    assert "scrpt-src" in message


def test_rate_limited_per_ip() -> None:
    app = create_app()
    # The SAME instance on every call: a fresh one per request (the real `get_rate_limiter`
    # memoizes a module-level singleton; a naive override lambda does not) would never let a
    # bucket actually empty across requests.
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    body = b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}'
    headers = {"Content-Type": "application/csp-report"}
    first = client.post("/csp-report", content=body, headers=headers)
    second = client.post("/csp-report", content=body, headers=headers)
    assert first.status_code == 204
    assert second.status_code == 429


def test_rate_limited_block_fails_closed_through_a_real_429_with_no_live_database(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """15-C-fix5 (DA-15-C-fix4-1): unlike before, ``rate_limit_csp_report``'s
    ``_record_rate_limit_block`` call is now SYNCHRONOUS (never a dropped
    ``BackgroundTask`` -- see ``rag_app.api.deps``'s own comment for why the old shape
    never worked), so a real 429 through this real route now genuinely exercises it. This
    file's own ``_no_live_database`` fixture (still pinned to the same unreachable URL)
    proves the write fails closed -- logged, swallowed, the response still 429, never a
    500 -- even though the write is reachable now."""
    app = create_app()
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    body = b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}'
    headers = {"Content-Type": "application/csp-report"}
    client.post("/csp-report", content=body, headers=headers)
    with caplog.at_level(logging.ERROR, logger="rag_app.api.deps"):
        second = client.post("/csp-report", content=body, headers=headers)
    assert second.status_code == 429
    assert "rate-limit audit write failed" in caplog.text


def test_rate_limited_report_increments_rate_limit_hits_total_csp_report_group() -> None:
    """T13.0.6: the SAME 429 as ``test_rate_limited_per_ip`` also counts in the registry's
    rate-limit metric, labelled ``route_group="csp_report"`` — never an IP or a path."""
    app = create_app()
    shared_limiter = RateLimiter(capacity=1, refill_per_second=0.0)
    app.dependency_overrides[get_rate_limiter] = lambda: shared_limiter
    client = TestClient(app)
    body = b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}'
    headers = {"Content-Type": "application/csp-report"}
    before = metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="csp_report")._value.get()
    client.post("/csp-report", content=body, headers=headers)
    second = client.post("/csp-report", content=body, headers=headers)
    assert second.status_code == 429
    after = metrics.RATE_LIMIT_HITS_TOTAL.labels(route_group="csp_report")._value.get()
    assert after == before + 1


def test_an_accepted_report_increments_csp_reports_total() -> None:
    client = _client()
    before = metrics.CSP_REPORTS_TOTAL._value.get()
    body = b'{"csp-report": {"violated-directive": "img-src", "blocked-uri": ""}}'
    response = client.post(
        "/csp-report", content=body, headers={"Content-Type": "application/csp-report"}
    )
    assert response.status_code == 204
    assert metrics.CSP_REPORTS_TOTAL._value.get() == before + 1
