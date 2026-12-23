"""T15.4.9 (DEBT-071, block 15-D): per-deployment pacing + bounded 429 retry in
``rag_app.llm.AzureOpenAIChat``.

No live Azure call -- a fake httpx transport that returns a real ``httpx.Response`` (a
"fake 429 server", per this row's own wording) so ``raise_for_status()``/the retry-after
headers behave exactly as they would against the real service.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from rag_app import llm
from rag_app.llm import (
    AzureOpenAIChat,
    _AzureDeploymentPacer,
    _call_with_bounded_retries,
    _retry_after_seconds,
    reset_azure_pacers_for_tests,
)


@pytest.fixture(autouse=True)
def _fresh_pacers() -> None:
    """Every test starts with an empty pacer registry -- pacing state must never leak
    between tests (the module-level dict is keyed by deployment name, shared process-wide
    in production by design, but that would make one test's pacing decisions depend on
    whichever test ran before it)."""
    reset_azure_pacers_for_tests()


def _ok_response() -> httpx.Response:
    request = httpx.Request("POST", "http://fake")
    return httpx.Response(200, request=request, json={"choices": [{"message": {"content": "ok"}}]})


def _rate_limited_response(**headers: str) -> httpx.Response:
    request = httpx.Request("POST", "http://fake")
    return httpx.Response(429, request=request, headers=headers)


# --- _retry_after_seconds --------------------------------------------------------------------


def test_retry_after_ms_header_wins_over_retry_after() -> None:
    response = _rate_limited_response(**{"retry-after-ms": "250", "retry-after": "5"})
    assert _retry_after_seconds(response, default=99.0) == 0.25


def test_retry_after_falls_back_to_the_default_when_neither_header_is_present() -> None:
    response = _rate_limited_response()
    assert _retry_after_seconds(response, default=3.5) == 3.5


def test_retry_after_caps_an_unreasonably_long_server_header() -> None:
    """L6 fix: a quota-exhausted deployment can answer with an arbitrarily large
    ``retry-after`` -- fails on pre-fix code, which slept for the FULL server-supplied
    value (3600 s here) with no ceiling at all."""
    response = _rate_limited_response(**{"retry-after": "3600"})
    assert _retry_after_seconds(response, default=1.0) == 10.0


def test_retry_after_ms_caps_an_unreasonably_long_server_header() -> None:
    response = _rate_limited_response(**{"retry-after-ms": "3600000"})
    assert _retry_after_seconds(response, default=1.0) == 10.0


def test_retry_after_caps_an_unreasonably_long_default_too() -> None:
    """The growing fallback backoff (``_AZURE_DEFAULT_RETRY_BACKOFF_SECONDS * (attempt +
    1)``) is also capped -- it is never asked to sleep for the server's EXACT instruction,
    but a future change to that formula must not reopen the same unbounded-wait gap."""
    response = _rate_limited_response()
    assert _retry_after_seconds(response, default=120.0) == 10.0


# --- _call_with_bounded_retries: the "fake 429 server" ---------------------------------------


def test_call_with_bounded_retries_retries_a_429_then_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-15-D code: there was no retry at all -- a single 429 always propagated."""
    sleeps: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", sleeps.append)
    attempts = {"n": 0}

    def fake_call() -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return _rate_limited_response(**{"retry-after": "1"})
        return _ok_response()

    response = _call_with_bounded_retries(fake_call)
    assert response.status_code == 200
    assert attempts["n"] == 2
    assert sleeps == [1.0]


def test_call_with_bounded_retries_caps_the_sleep_for_a_huge_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L6 fix: fails on pre-fix code -- the worker thread would sleep the full 3600 s the
    (fake, quota-exhausted) server asked for, holding the request open that whole time."""
    sleeps: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", sleeps.append)
    attempts = {"n": 0}

    def fake_call() -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return _rate_limited_response(**{"retry-after": "3600"})
        return _ok_response()

    response = _call_with_bounded_retries(fake_call)
    assert response.status_code == 200
    assert sleeps == [10.0]


def test_call_with_bounded_retries_gives_up_after_max_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 429 that never clears propagates as httpx.HTTPStatusError once the bounded retry
    budget is exhausted -- never a silent infinite loop."""
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)
    attempts = {"n": 0}

    def fake_call() -> httpx.Response:
        attempts["n"] += 1
        return _rate_limited_response()

    with pytest.raises(httpx.HTTPStatusError) as excinfo:
        _call_with_bounded_retries(fake_call, max_retries=3)
    assert excinfo.value.response.status_code == 429
    assert attempts["n"] == 4  # the first attempt + 3 retries


def test_call_with_bounded_retries_never_retries_a_non_429_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", sleeps.append)
    attempts = {"n": 0}

    def fake_call() -> httpx.Response:
        attempts["n"] += 1
        request = httpx.Request("POST", "http://fake")
        return httpx.Response(500, request=request)

    with pytest.raises(httpx.HTTPStatusError):
        _call_with_bounded_retries(fake_call)
    assert attempts["n"] == 1
    assert sleeps == []


# --- AzureOpenAIChat.chat end-to-end through the fake 429 server -----------------------------


def test_azure_chat_retries_a_429_and_then_returns_the_real_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-15-D code: ``chat()`` propagated the first 429 immediately."""
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)
    attempts = {"n": 0}

    def fake_post(_url: str, **_kw: Any) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return _rate_limited_response(**{"retry-after-ms": "10"})
        return _ok_response()

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = AzureOpenAIChat(endpoint="http://fake", api_key="k", deployment="d", api_version="v")
    content = client.chat([{"role": "user", "content": "hi"}], max_tokens=16, call_type="answer")
    assert content == "ok"
    assert attempts["n"] == 2


def test_azure_chat_degrades_to_the_same_error_once_retries_are_exhausted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T15.4.9's 'degrade gracefully when retries run out': the caller sees the same
    httpx.HTTPStatusError it always would have, only after the bounded retry budget is
    genuinely exhausted -- never a silent hang."""
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)

    def fake_post(_url: str, **_kw: Any) -> httpx.Response:
        return _rate_limited_response()

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = AzureOpenAIChat(endpoint="http://fake", api_key="k", deployment="d", api_version="v")
    with pytest.raises(httpx.HTTPStatusError):
        client.chat([{"role": "user", "content": "hi"}], max_tokens=16, call_type="answer")


# --- _AzureDeploymentPacer: proactive pacing --------------------------------------------------


def test_pacer_does_not_sleep_when_the_call_fits_the_budget() -> None:
    pacer = _AzureDeploymentPacer(tokens_per_minute=10_000.0)
    sleeps: list[float] = []
    pacer.wait_before_call(500.0, sleep=sleeps.append)
    assert sleeps == []


def test_pacer_sleeps_until_the_next_window_when_the_budget_would_be_exceeded() -> None:
    pacer = _AzureDeploymentPacer(tokens_per_minute=1000.0)
    sleeps: list[float] = []
    pacer.wait_before_call(900.0, sleep=sleeps.append)  # fits, consumes the budget
    pacer.wait_before_call(900.0, sleep=sleeps.append)  # would exceed -> must wait
    assert len(sleeps) == 1
    assert 0 < sleeps[0] <= 60.0


def test_pacer_prefers_azures_own_reported_remaining_tokens_over_the_estimate() -> None:
    pacer = _AzureDeploymentPacer(tokens_per_minute=10_000.0)
    request = httpx.Request("POST", "http://fake")
    pacer.observe_response(
        httpx.Response(200, request=request, headers={"x-ratelimit-remaining-tokens": "50"})
    )
    sleeps: list[float] = []
    pacer.wait_before_call(100.0, sleep=sleeps.append)  # only 50 left per Azure -> must wait
    assert len(sleeps) == 1


def test_pacer_waits_when_azure_reports_zero_remaining_requests() -> None:
    pacer = _AzureDeploymentPacer(tokens_per_minute=10_000.0)
    request = httpx.Request("POST", "http://fake")
    pacer.observe_response(
        httpx.Response(200, request=request, headers={"x-ratelimit-remaining-requests": "0"})
    )
    sleeps: list[float] = []
    pacer.wait_before_call(1.0, sleep=sleeps.append)
    assert len(sleeps) == 1


def test_azure_chat_paces_two_calls_on_the_same_deployment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on pre-15-D code: there was no pacing at all -- two large calls on the same
    deployment never slept between them."""
    sleeps: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", sleeps.append)

    def fake_post(_url: str, **_kw: Any) -> httpx.Response:
        return _ok_response()

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client = AzureOpenAIChat(endpoint="http://fake", api_key="k", deployment="d", api_version="v")
    # Each call reserves its own max_tokens worth of the (default 10k/minute) budget.
    client.chat([{"role": "user", "content": "hi"}], max_tokens=6000, call_type="answer")
    client.chat([{"role": "user", "content": "hi"}], max_tokens=6000, call_type="answer")
    assert len(sleeps) == 1


def test_azure_chat_on_a_different_deployment_is_paced_independently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", sleeps.append)

    def fake_post(_url: str, **_kw: Any) -> httpx.Response:
        return _ok_response()

    monkeypatch.setattr(llm.httpx, "post", fake_post)
    client_a = AzureOpenAIChat(endpoint="http://fake", api_key="k", deployment="a", api_version="v")
    client_b = AzureOpenAIChat(endpoint="http://fake", api_key="k", deployment="b", api_version="v")
    client_a.chat([{"role": "user", "content": "hi"}], max_tokens=9000, call_type="answer")
    client_b.chat([{"role": "user", "content": "hi"}], max_tokens=9000, call_type="answer")
    assert sleeps == []  # independent budgets -- neither deployment alone exceeded its own
