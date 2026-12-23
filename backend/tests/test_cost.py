"""Unit tests for per-answer token cost estimation (T14.5.4).

No DB/live LLM needed -- a plain ``Settings()`` instance (every field has a sane default,
same pattern ``test_db.py`` already uses) and the pure :func:`estimate_cost` function.
"""

from __future__ import annotations

from rag_app.config import Settings
from rag_app.cost import estimate_cost


def test_ollama_is_always_free_regardless_of_token_counts() -> None:
    """Fails on a hypothetical "always price it" implementation: local Ollama must never
    cost anything, no matter how many tokens were used."""
    settings = Settings()
    estimate = estimate_cost(
        "ollama", prompt_tokens=100_000, completion_tokens=50_000, settings=settings
    )
    assert estimate.amount == 0.0
    assert estimate.currency == "EUR"


def test_an_unknown_provider_is_also_free_not_an_error() -> None:
    settings = Settings()
    estimate = estimate_cost(
        "some_future_provider", prompt_tokens=1000, completion_tokens=1000, settings=settings
    )
    assert estimate.amount == 0.0


def test_any_provider_string_is_free_not_just_ollama() -> None:
    """No priced provider exists today -- every provider string (including a stale
    unsupported one) is free, never a pricing question."""
    settings = Settings()
    estimate = estimate_cost(
        "azure_openai", prompt_tokens=2000, completion_tokens=1000, settings=settings
    )
    assert estimate.amount == 0.0


def test_cost_currency_is_configurable() -> None:
    settings = Settings(cost_currency="USD")
    estimate = estimate_cost("ollama", prompt_tokens=10, completion_tokens=10, settings=settings)
    assert estimate.currency == "USD"
