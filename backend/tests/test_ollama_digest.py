"""``rag_app.devtools.ollama_digest`` (DA-B-9, gate-seed staleness; extended T15.17.2,
exam-v2-gate, which reuses ``model_digest``/``fetch_tags`` for the exam-environment
manifest's own live model-digest check). Previously had no dedicated test file at all --
these tests close that gap. No live Ollama: ``fetch_tags`` is monkeypatched for ``main()``;
``model_digest`` is a pure function, tested directly.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from rag_app.devtools import ollama_digest

_TAGS = {
    "models": [
        {"name": "bge-m3:latest", "model": "bge-m3:latest", "digest": "embed-digest"},
        {
            "name": "qwen2.5:7b-instruct-q4_K_M",
            "model": "qwen2.5:7b-instruct-q4_K_M",
            "digest": "llm-digest",
        },
    ]
}


# --- model_digest: pure function ------------------------------------------------------------


def test_exact_name_match() -> None:
    assert ollama_digest.model_digest(_TAGS, "qwen2.5:7b-instruct-q4_K_M") == "llm-digest"


def test_bare_name_matches_the_latest_tag() -> None:
    """A bare model name (no ":tag") means ":latest" -- "bge-m3" must match "bge-m3:latest"."""
    assert ollama_digest.model_digest(_TAGS, "bge-m3") == "embed-digest"


def test_unknown_model_returns_none() -> None:
    assert ollama_digest.model_digest(_TAGS, "not-a-model") is None


def test_empty_tags_returns_none() -> None:
    assert ollama_digest.model_digest({"models": []}, "bge-m3") is None


def test_a_model_with_no_digest_field_returns_none() -> None:
    tags = {"models": [{"name": "bge-m3:latest"}]}
    assert ollama_digest.model_digest(tags, "bge-m3") is None


# --- fetch_tags -------------------------------------------------------------------------------


def test_fetch_tags_raises_on_an_unreachable_host(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(httpx, "get", _boom)
    with pytest.raises(httpx.HTTPError):
        ollama_digest.fetch_tags("http://x:11434")


# --- main(): CLI wiring -----------------------------------------------------------------------


def test_main_prints_model_and_digest_on_success(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ollama_digest, "fetch_tags", lambda _host: _TAGS)
    rc = ollama_digest.main(["--host", "http://x:11434", "--model", "bge-m3"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.strip() == "bge-m3 embed-digest"


def test_main_fails_when_the_model_is_not_served(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(ollama_digest, "fetch_tags", lambda _host: _TAGS)
    rc = ollama_digest.main(["--host", "http://x:11434", "--model", "not-a-model"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "not served" in err


def test_main_fails_when_the_host_is_unreachable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _boom(_host: str) -> dict[str, Any]:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(ollama_digest, "fetch_tags", _boom)
    rc = ollama_digest.main(["--host", "http://x:11434", "--model", "bge-m3"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "unreachable" in err
