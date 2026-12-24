"""Model identity in the eval gate's own cache provenance, and the candidate exam's own
results-path isolation.

``_write_results_provenance`` now also records the model that produced a run
(``_active_model_identity``, read from ``Settings.llm_model`` / ``LLM_MODEL``) into
``results.json``/``golden_set_v2_results.json`` -- a consumer (``rag_app.eval.shadow``, see
its own tests) must match this value before trusting a cached run as the active model's.
``rag_app.models_catalog.exam_gate.run_model_exam`` also redirects ``gate.RESULTS_PATH``/
``gate.V2_RESULTS_PATH`` to a candidate-only subdirectory for the duration of a candidate
exam, so it can never write into those same files at all. Every test here fails on code
before this fix: ``_active_model_identity`` did not exist, ``_write_results_provenance``
raised ``TypeError`` on an ``active_model`` keyword argument, and ``run_model_exam`` never
touched ``gate.RESULTS_PATH``/``gate.V2_RESULTS_PATH``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rag_app.eval import gate
from rag_app.models_catalog import exam_gate
from rag_app.models_catalog.catalog import ModelEntry


def _entry(**overrides: object) -> ModelEntry:
    base: dict[str, object] = {
        "id": "m1",
        "label": "Model One",
        "engine_model_name": "m1:latest",
        "enabled": True,
        "eval_passed": True,
    }
    base.update(overrides)
    return ModelEntry(**base)  # type: ignore[arg-type]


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


# --- run_model_exam: candidate results-path isolation ----------------------------------------
#
# A candidate exam must never write its answers into the SAME eval/results.json /
# eval/golden_set_v2_results.json that a real active-model gate run writes (and that
# rag_app.eval.shadow trusts as the active model's own last run) -- these tests fail on code
# before this fix, where run_model_exam never touched gate.RESULTS_PATH/V2_RESULTS_PATH at all.


def test_run_model_exam_redirects_gate_results_paths_during_the_call() -> None:
    original_results = gate.RESULTS_PATH
    original_v2_results = gate.V2_RESULTS_PATH
    seen: dict[str, Path] = {}

    def runner_that_reads_gate_paths() -> int:
        seen["results"] = gate.RESULTS_PATH
        seen["v2_results"] = gate.V2_RESULTS_PATH
        return 0

    exam_gate.run_model_exam(_entry(id="candidate-1"), runner=runner_that_reads_gate_paths)

    assert seen["results"] != original_results
    assert seen["v2_results"] != original_v2_results
    assert "candidate-1" in str(seen["results"])
    assert "candidate-1" in str(seen["v2_results"])
    # restored to the original (active) paths once the call is over
    assert gate.RESULTS_PATH == original_results
    assert gate.V2_RESULTS_PATH == original_v2_results


def test_run_model_exam_restores_gate_results_paths_even_on_a_runner_exception() -> None:
    original_results = gate.RESULTS_PATH
    original_v2_results = gate.V2_RESULTS_PATH

    def failing_runner() -> int:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        exam_gate.run_model_exam(_entry(id="candidate-2"), runner=failing_runner)

    assert gate.RESULTS_PATH == original_results
    assert gate.V2_RESULTS_PATH == original_v2_results


def test_two_candidates_get_two_different_isolated_paths() -> None:
    """Concurrent-looking candidate runs (one nested inside the other here, the same
    process-level effect a true overlap would have) never share a file -- each model id gets
    its own subdirectory."""
    seen: list[Path] = []

    def outer_runner() -> int:
        seen.append(gate.RESULTS_PATH)

        def inner_runner() -> int:
            seen.append(gate.RESULTS_PATH)
            return 0

        exam_gate.run_model_exam(_entry(id="candidate-b"), runner=inner_runner)
        seen.append(gate.RESULTS_PATH)  # back to candidate-a's own path, not candidate-b's
        return 0

    exam_gate.run_model_exam(_entry(id="candidate-a"), runner=outer_runner)

    assert seen[0] != seen[1]
    assert seen[0] == seen[2]


def test_candidate_model_id_with_unsafe_filesystem_characters_is_sanitised() -> None:
    seen: dict[str, Path] = {}

    def runner() -> int:
        seen["results"] = gate.RESULTS_PATH
        return 0

    exam_gate.run_model_exam(_entry(id="weird/../id:v2"), runner=runner)

    candidates_dir = gate.EVAL_DIR / "candidates"
    assert candidates_dir in seen["results"].parents
    assert ".." not in seen["results"].relative_to(candidates_dir).parts
