"""T15.4.8 (DEBT-070, block 15-D): the eval gate's own Azure cost cap.

No live database/LLM -- ``_stack_available`` is monkeypatched so ``main()`` proceeds past
its stack check; ``evaluate``/``evaluate_dialogues`` are monkeypatched too, so these tests
exercise only the cap/guard wiring itself, never a real pipeline run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from rag_app.config import Settings
from rag_app.eval import gate
from rag_app.eval.azure_side_by_side import CostCapExceeded, CostGuard

_PRICES = {
    "fx_usd_to_eur": 0.9,
    "openai": {
        "models": {
            "gpt-4.1-mini": {
                "datazone_standard": {"input_per_1m_usd": 0.1, "output_per_1m_usd": 0.4}
            }
        }
    },
}


@pytest.fixture
def _prices_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "azure_prices.json"
    path.write_text(json.dumps(_PRICES), encoding="utf-8")
    monkeypatch.setenv("SECRAG_AZURE_PRICES", str(path))
    return path


def _ollama_settings() -> Settings:
    return Settings(_env_file=None, llm_provider="ollama")  # type: ignore[arg-type]


def _azure_settings() -> Settings:
    return Settings(_env_file=None, llm_provider="azure_openai")  # type: ignore[arg-type]


# --- _azure_cost_guard_or_none ---------------------------------------------------------------


def test_cost_guard_is_none_on_the_local_ollama_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on pre-15-D code semantics if this ever built a guard for the free, default
    local path -- it must be a true no-op."""
    monkeypatch.setattr(gate, "get_settings", _ollama_settings)
    assert gate._azure_cost_guard_or_none(0.20) is None


def test_cost_guard_is_built_when_the_provider_is_azure(
    monkeypatch: pytest.MonkeyPatch, _prices_file: Path
) -> None:
    monkeypatch.setattr(gate, "get_settings", _azure_settings)
    guard = gate._azure_cost_guard_or_none(0.20)
    assert isinstance(guard, CostGuard)
    assert guard.max_eur == 0.20


def test_cost_guard_fails_closed_when_the_prices_file_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``resolve_prices_path`` itself already fails closed (its own docstring/tests);
    this proves ``_azure_cost_guard_or_none`` lets that propagate rather than swallowing it."""
    monkeypatch.setattr(gate, "get_settings", _azure_settings)

    def _missing(*_a: Any, **_kw: Any) -> Path:
        raise FileNotFoundError("azure_prices.json not found")

    monkeypatch.setattr(gate, "resolve_prices_path", _missing)
    with pytest.raises(FileNotFoundError):
        gate._azure_cost_guard_or_none(0.20)


# --- _patched_azure_calls ---------------------------------------------------------------------


def test_patched_azure_calls_is_a_true_no_op_when_the_guard_is_none() -> None:
    sentinel: list[str] = []
    with gate._patched_azure_calls(None):
        sentinel.append("ran")
    assert sentinel == ["ran"]


def test_patched_azure_calls_restores_httpx_post_on_exit(
    monkeypatch: pytest.MonkeyPatch, _prices_file: Path
) -> None:
    import httpx

    monkeypatch.setattr(gate, "get_settings", _azure_settings)
    guard = CostGuard.from_file(0.20, _prices_file)
    original = httpx.post
    with gate._patched_azure_calls(guard):
        assert httpx.post is not original
    assert httpx.post is original


# --- main(): the cap is enforced as a clean gate FAIL, never a crash -------------------------


def test_main_fails_cleanly_when_the_v1_run_exceeds_the_cap(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fails on pre-15-D code: a CostCapExceeded (or any Azure overspend) was never caught
    here at all -- there was no cap, so this exact failure mode could not even occur."""
    monkeypatch.setattr(gate, "_stack_available", lambda: True)
    monkeypatch.setattr(gate, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(gate, "make_session_factory", lambda: (lambda: _NullSession()))

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise CostCapExceeded("eval_gate: projected EUR 0.50 would exceed --max-eur 0.20")

    monkeypatch.setattr(gate, "evaluate", _boom)
    monkeypatch.setattr(gate, "_azure_cost_guard_or_none", lambda _max_eur: None)

    assert gate.main(["--max-eur", "0.20"]) == 1
    assert "FAIL" in capsys.readouterr().out


def test_main_fails_cleanly_when_the_v2_run_exceeds_the_cap(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(gate, "_stack_available", lambda: True)
    monkeypatch.setattr(gate, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(gate, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(gate, "make_session_factory", lambda: (lambda: _NullSession()))
    monkeypatch.setattr(gate, "evaluate", lambda *_a, **_kw: [])
    monkeypatch.setattr(gate, "compute_metrics", lambda _results: _FakeMetrics())
    monkeypatch.setattr(gate, "EVAL_DIR", tmp_path)
    monkeypatch.setattr(gate, "RESULTS_PATH", tmp_path / "results.json")

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise CostCapExceeded("eval_gate: projected EUR 0.50 would exceed --max-eur 0.20")

    monkeypatch.setattr(gate, "evaluate_dialogues", _boom)
    monkeypatch.setattr(gate, "_azure_cost_guard_or_none", lambda _max_eur: None)

    assert gate.main(["--max-eur", "0.20"]) == 1
    assert "FAIL" in capsys.readouterr().out


class _NullSession:
    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *_exc: Any) -> None:
        return None


class _FakeMetrics:
    def as_dict(self) -> dict[str, float]:
        return {}
