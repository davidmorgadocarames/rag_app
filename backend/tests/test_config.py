"""Smoke tests for configuration loading.

These give CI something real to run from day 1 and guard the config contract.
"""

import threading

import pytest

from rag_app import __version__
from rag_app import config as config_module
from rag_app.config import Settings, get_settings


def test_package_version() -> None:
    assert __version__ == "0.1.0"


def test_default_canary_token_is_the_same_under_concurrent_first_use(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lazy ``functools.lru_cache`` only locks around the cache dict, not around a call to
    the wrapped function itself: two threads racing to build the very first ``Settings()`` in
    a process could both miss the empty cache and each independently compute (and return) a
    DIFFERENT random token before either write won the cache slot. Forces that exact race
    deterministically: the underlying randomness source is patched to block both threads on a
    barrier and then return a value that differs per call, so two threads that would both
    reach it are guaranteed to disagree. Fails on a lazy, per-call-random default; the fix
    resolves the default exactly once, eagerly, at import time, so this patched function is
    never even reached and both threads just read the same already-resolved value."""
    barrier = threading.Barrier(2)
    call_count = [0]

    def fake_token_hex(_n: int) -> str:
        barrier.wait(timeout=5)
        call_count[0] += 1
        return f"race-token-{threading.get_ident()}-{call_count[0]}"

    monkeypatch.setattr(config_module.secrets, "token_hex", fake_token_hex)
    cache_clear = getattr(config_module._default_canary_token, "cache_clear", None)
    if cache_clear is not None:
        cache_clear()  # simulate a process where the default has never been resolved yet

    results: list[str] = []

    def worker() -> None:
        results.append(config_module._default_canary_token())

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)

    assert len(results) == 2
    assert results[0] == results[1], "two threads got different process-wide canary tokens"


def test_settings_load_with_defaults() -> None:
    settings = get_settings()
    assert isinstance(settings, Settings)


def test_three_model_contract() -> None:
    """The system deliberately uses exactly three models."""
    settings = get_settings()
    assert "qwen" in settings.llm_model.lower()
    assert settings.embed_model == "bge-m3"
    assert "bge-reranker" in settings.reranker_model.lower()


def test_retrieval_limits_are_sane() -> None:
    settings = get_settings()
    assert settings.rerank_top_n <= settings.top_k
    assert settings.max_agent_steps > 0


# --- T13.4.1/T13.4.2 (TF14, DA-13-C-4): admin_live_mode -----------------------------------


def test_admin_live_mode_defaults_to_polling_the_azure_safe_value(monkeypatch) -> None:
    """Same shape as `prometheus_url`'s own empty-by-default: the Azure-safe choice IS the
    default, so a Container App that forgets to set anything stays safe (no long-lived SSE
    connection against internal ingress + scale-to-zero) -- `docker-compose.yml`/
    `scripts/gate.sh` explicitly opt INTO "sse" for the local stack instead."""
    monkeypatch.delenv("ADMIN_LIVE_MODE", raising=False)
    assert get_settings().admin_live_mode == "polling"


def test_admin_live_mode_can_be_set_to_sse(monkeypatch) -> None:
    monkeypatch.setenv("ADMIN_LIVE_MODE", "sse")
    assert get_settings().admin_live_mode == "sse"


# --- M-3 (cache-A-fix, 2026-12-05 audit): answer-cache config validation -----------------


def test_answer_cache_zero_ttl_refuses_to_start_when_the_cache_is_enabled(monkeypatch) -> None:
    """Fails on pre-fix code: ``0`` passed straight through ``Settings`` and only blew up
    later, inside ``AnswerCache.__init__``, the first time something called
    ``get_answer_cache()`` (e.g. the indexing CLI's own unconditional ``invalidate_all()``,
    AFTER real corpus data was already written)."""
    from pydantic import ValidationError

    monkeypatch.setenv("ANSWER_CACHE_ENABLED", "true")
    monkeypatch.setenv("ANSWER_CACHE_TTL_SECONDS", "0")
    with pytest.raises(ValidationError, match="ANSWER_CACHE_TTL_SECONDS"):
        get_settings()


def test_answer_cache_zero_max_entries_refuses_to_start_when_the_cache_is_enabled(
    monkeypatch,
) -> None:
    from pydantic import ValidationError

    monkeypatch.setenv("ANSWER_CACHE_ENABLED", "true")
    monkeypatch.setenv("ANSWER_CACHE_MAX_ENTRIES", "0")
    with pytest.raises(ValidationError, match="ANSWER_CACHE_MAX_ENTRIES"):
        get_settings()


def test_answer_cache_negative_ttl_refuses_to_start_when_the_cache_is_enabled(
    monkeypatch,
) -> None:
    from pydantic import ValidationError

    monkeypatch.setenv("ANSWER_CACHE_ENABLED", "true")
    monkeypatch.setenv("ANSWER_CACHE_TTL_SECONDS", "-1")
    with pytest.raises(ValidationError, match="ANSWER_CACHE_TTL_SECONDS"):
        get_settings()


def test_answer_cache_zero_values_are_accepted_once_the_cache_is_disabled(monkeypatch) -> None:
    """The CORRECT way to disable the cache (``ANSWER_CACHE_ENABLED=false``) must never be
    refused just because the two numeric fields also happen to be ``0`` -- they are simply
    never read in that case."""
    monkeypatch.setenv("ANSWER_CACHE_ENABLED", "false")
    monkeypatch.setenv("ANSWER_CACHE_TTL_SECONDS", "0")
    monkeypatch.setenv("ANSWER_CACHE_MAX_ENTRIES", "0")
    settings = get_settings()
    assert settings.answer_cache_enabled is False
    assert settings.answer_cache_ttl_seconds == 0
    assert settings.answer_cache_max_entries == 0
