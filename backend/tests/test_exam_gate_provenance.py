"""Model identity in the eval gate's own cache provenance.

``_write_results_provenance`` now also records the model that produced a run
(``_active_model_identity``, read from ``Settings.llm_model`` / ``LLM_MODEL``) into
``results.json``/``golden_set_v2_results.json`` -- a consumer (``rag_app.eval.shadow``, see
its own tests) must match this value before trusting a cached run as the active model's.
Every test here fails on code before this fix: ``_active_model_identity`` did not exist, and
``_write_results_provenance`` raised ``TypeError`` on an ``active_model`` keyword argument.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval import gate


def test_active_model_identity_reads_the_configured_llm_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "llama3.1:8b-instruct-q4_K_M")
    assert gate._active_model_identity() == "llama3.1:8b-instruct-q4_K_M"


def test_active_model_identity_reflects_a_change_with_no_caching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``get_settings()`` is uncached (see its own docstring) -- a later call in the same
    process must see a later env change, exactly the override pattern
    ``rag_app.models_catalog.exam_gate.run_model_exam`` relies on."""
    monkeypatch.setenv("LLM_MODEL", "model-a:tag")
    assert gate._active_model_identity() == "model-a:tag"
    monkeypatch.setenv("LLM_MODEL", "model-b:tag")
    assert gate._active_model_identity() == "model-b:tag"


def test_write_results_provenance_records_the_active_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results_path = tmp_path / "results.json"
    v2_results_path = tmp_path / "v2_results.json"
    results_path.write_text(json.dumps({"items": []}), encoding="utf-8")
    v2_results_path.write_text(json.dumps({"turns": []}), encoding="utf-8")
    monkeypatch.setattr(gate, "RESULTS_PATH", results_path)
    monkeypatch.setattr(gate, "V2_RESULTS_PATH", v2_results_path)

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="golden-hash",
        golden_v2_sha256="golden-v2-hash",
        verdict="PASS",
        active_model="llama3.1:8b-instruct-q4_K_M",
    )

    v1_payload = json.loads(results_path.read_text(encoding="utf-8"))
    v2_payload = json.loads(v2_results_path.read_text(encoding="utf-8"))
    assert v1_payload["active_model"] == "llama3.1:8b-instruct-q4_K_M"
    assert v2_payload["active_model"] == "llama3.1:8b-instruct-q4_K_M"


def test_write_results_provenance_records_a_different_model_distinctly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two runs of the same catalogue model id but a different engine tag/quantisation
    (a 'different digest' of the same logical model) must be recorded as two DIFFERENT
    ``active_model`` strings -- the full engine tag, not just a catalogue id, is what gets
    compared against on the read side."""
    results_path = tmp_path / "results.json"
    v2_results_path = tmp_path / "v2_results.json"
    results_path.write_text(json.dumps({"items": []}), encoding="utf-8")
    v2_results_path.write_text(json.dumps({"turns": []}), encoding="utf-8")
    monkeypatch.setattr(gate, "RESULTS_PATH", results_path)
    monkeypatch.setattr(gate, "V2_RESULTS_PATH", v2_results_path)

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="h1",
        golden_v2_sha256="h2",
        verdict="PASS",
        active_model="qwen2.5:7b-instruct-q4_K_M",
    )
    first = json.loads(results_path.read_text(encoding="utf-8"))["active_model"]

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="h1",
        golden_v2_sha256="h2",
        verdict="PASS",
        active_model="qwen2.5:7b-instruct-q8_0",
    )
    second = json.loads(results_path.read_text(encoding="utf-8"))["active_model"]

    assert first != second
