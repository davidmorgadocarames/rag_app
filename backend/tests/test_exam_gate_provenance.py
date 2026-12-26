"""Model identity in the eval gate's own cache provenance, and the candidate exam's own
results-path isolation.

``_write_results_provenance`` now also records the model that produced a run
(``_active_model_identity``, read from ``Settings.llm_model`` / ``LLM_MODEL``) into
``results.json``/``golden_set_v2_results.json`` -- a consumer (``rag_app.eval.shadow``, see
its own tests) must match this value before trusting a cached run as the active model's.
``rag_app.models_catalog.exam_gate.run_model_exam`` calls ``gate.main()`` with EXPLICIT
``results_path``/``v2_results_path`` arguments pointing at a candidate-only, traversal-proof
directory -- never by mutating the module-level ``gate.RESULTS_PATH``/``gate.V2_RESULTS_PATH``
globals, so two concurrent candidate exams (or a candidate and the real active gate run) in
the same process never race over shared mutable state. Every test here fails on code before
this fix: ``_active_model_identity`` did not exist, ``_write_results_provenance`` raised
``TypeError`` on an ``active_model``/explicit-path keyword argument, ``gate.main`` took no
``results_path``/``v2_results_path`` keywords at all, and ``_candidate_results_dir`` did not
exist (a model id of ``".."`` would have sanitised to itself unchanged, pointing straight at
``eval/`` -- the active results directory).
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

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


# --- _active_model_identity / _write_results_provenance --------------------------------------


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


def test_write_results_provenance_records_the_active_model(tmp_path: Path) -> None:
    results_path = tmp_path / "results.json"
    v2_results_path = tmp_path / "v2_results.json"
    results_path.write_text(json.dumps({"items": []}), encoding="utf-8")
    v2_results_path.write_text(json.dumps({"turns": []}), encoding="utf-8")

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="golden-hash",
        golden_v2_sha256="golden-v2-hash",
        verdict="PASS",
        active_model="llama3.1:8b-instruct-q4_K_M",
        results_path=results_path,
        v2_results_path=v2_results_path,
    )

    v1_payload = json.loads(results_path.read_text(encoding="utf-8"))
    v2_payload = json.loads(v2_results_path.read_text(encoding="utf-8"))
    assert v1_payload["active_model"] == "llama3.1:8b-instruct-q4_K_M"
    assert v2_payload["active_model"] == "llama3.1:8b-instruct-q4_K_M"


def test_write_results_provenance_records_a_different_model_distinctly(tmp_path: Path) -> None:
    """Two runs of the same catalogue model id but a different engine tag/quantisation
    (a 'different digest' of the same logical model) must be recorded as two DIFFERENT
    ``active_model`` strings -- the full engine tag, not just a catalogue id, is what gets
    compared against on the read side."""
    results_path = tmp_path / "results.json"
    v2_results_path = tmp_path / "v2_results.json"
    results_path.write_text(json.dumps({"items": []}), encoding="utf-8")
    v2_results_path.write_text(json.dumps({"turns": []}), encoding="utf-8")

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="h1",
        golden_v2_sha256="h2",
        verdict="PASS",
        active_model="qwen2.5:7b-instruct-q4_K_M",
        results_path=results_path,
        v2_results_path=v2_results_path,
    )
    first = json.loads(results_path.read_text(encoding="utf-8"))["active_model"]

    gate._write_results_provenance(
        corpus_version=1,
        golden_sha256="h1",
        golden_v2_sha256="h2",
        verdict="PASS",
        active_model="qwen2.5:7b-instruct-q8_0",
        results_path=results_path,
        v2_results_path=v2_results_path,
    )
    second = json.loads(results_path.read_text(encoding="utf-8"))["active_model"]

    assert first != second


def test_gate_main_writes_to_an_explicit_results_path_instead_of_the_module_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A direct, minimal proof that ``main()`` honours explicit ``results_path``/
    ``v2_results_path`` arguments -- the module-level defaults are never even read when they
    are supplied."""
    default_results = tmp_path / "default" / "results.json"
    default_v2_results = tmp_path / "default" / "golden_set_v2_results.json"
    monkeypatch.setattr(gate, "RESULTS_PATH", default_results)
    monkeypatch.setattr(gate, "V2_RESULTS_PATH", default_v2_results)
    monkeypatch.setattr(gate, "_stack_available", lambda: True)
    monkeypatch.setattr(gate, "load_golden_set", lambda _path: [])
    monkeypatch.setattr(gate, "load_dialogues", lambda _path: [])
    monkeypatch.setattr(gate, "make_session_factory", lambda: (lambda: _NullSession()))
    monkeypatch.setattr(gate, "evaluate", lambda *_a, **_kw: [])
    monkeypatch.setattr(gate, "evaluate_dialogues", lambda *_a, **_kw: [])
    monkeypatch.setattr(gate, "_azure_cost_guard_or_none", lambda _max_eur: None)
    monkeypatch.setattr(gate, "load_catalogue", lambda: [])
    monkeypatch.setattr(gate, "validate_catalogue_eval_claims", lambda *_a, **_kw: [])
    monkeypatch.setattr(gate, "validate_catalogue_performance_claims", lambda *_a, **_kw: [])
    monkeypatch.setattr(gate, "EVAL_DIR", tmp_path)

    explicit_results = tmp_path / "explicit" / "results.json"
    explicit_v2_results = tmp_path / "explicit" / "golden_set_v2_results.json"

    gate.main([], results_path=explicit_results, v2_results_path=explicit_v2_results)

    assert explicit_results.exists()
    assert explicit_v2_results.exists()
    assert not default_results.exists()
    assert not default_v2_results.exists()


class _NullSession:
    def __enter__(self) -> _NullSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


# --- _candidate_results_dir: traversal-proof, collision-resistant directory naming -----------


@pytest.mark.parametrize(
    "model_id",
    ["..", ".", "", "../x", "a/../../b", "/etc/passwd", "....//....//", "x" * 5000],
    ids=[
        "dotdot",
        "dot",
        "empty",
        "dotdot-slash-x",
        "a-dotdot-dotdot-b",
        "absolute-path",
        "many-dots-slashes",
        "very-long-id",
    ],
)
def test_candidate_results_dir_never_escapes_the_candidates_root(model_id: str) -> None:
    """The literal blocker this fix targets: a model id of exactly ``".."`` (or ``"."``) must
    never resolve to ``eval/candidates/..`` == ``eval/`` -- the ACTIVE results directory."""
    candidate_dir = exam_gate._candidate_results_dir(model_id)
    candidates_root = (gate.EVAL_DIR / "candidates").resolve()
    assert candidate_dir == candidates_root or candidates_root in candidate_dir.parents
    assert candidate_dir != candidates_root  # always a real subdirectory, never the root itself
    assert ".." not in candidate_dir.relative_to(candidates_root).parts
    assert "." not in candidate_dir.relative_to(candidates_root).parts


def test_candidate_results_dir_handles_a_unicode_id_safely() -> None:
    candidate_dir = exam_gate._candidate_results_dir("模型:v1é")
    candidates_root = (gate.EVAL_DIR / "candidates").resolve()
    assert candidates_root in candidate_dir.parents
    # a plain ASCII filesystem name -- no raw unicode/control characters leaked into the path
    assert candidate_dir.name.encode("ascii", errors="strict")


def test_candidate_results_dir_is_stable_for_the_same_id() -> None:
    assert exam_gate._candidate_results_dir("same-id") == exam_gate._candidate_results_dir(
        "same-id"
    )


def test_two_ids_that_sanitise_to_the_same_slug_get_different_dirs() -> None:
    """``"model!!!"``/``"model???"`` both sanitise to the slug ``"model"`` -- the hash suffix
    (derived from the RAW id, not the slug) must still keep them apart."""
    dir_a = exam_gate._candidate_results_dir("model!!!")
    dir_b = exam_gate._candidate_results_dir("model???")
    assert dir_a != dir_b
    assert dir_a.name.startswith("model-")
    assert dir_b.name.startswith("model-")


def test_two_different_normal_ids_get_two_different_dirs() -> None:
    assert exam_gate._candidate_results_dir("candidate-a") != exam_gate._candidate_results_dir(
        "candidate-b"
    )


# --- run_model_exam: candidate results-path isolation ----------------------------------------
#
# A candidate exam must never write its answers into the SAME eval/results.json /
# eval/golden_set_v2_results.json that a real active-model gate run writes (and that
# rag_app.eval.shadow trusts as the active model's own last run) -- these tests fail on code
# before this fix, where run_model_exam never passed any results_path/v2_results_path to
# gate.main() at all.


def test_run_model_exam_default_runner_calls_gate_main_with_the_isolated_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_main(_argv: list[str], *, results_path: Path, v2_results_path: Path) -> int:
        calls.append({"results_path": results_path, "v2_results_path": v2_results_path})
        return 0

    monkeypatch.setattr(gate, "main", fake_main)

    exam_gate.run_model_exam(_entry(id="candidate-1"))

    expected_dir = exam_gate._candidate_results_dir("candidate-1")
    assert calls == [
        {
            "results_path": expected_dir / "results.json",
            "v2_results_path": expected_dir / "golden_set_v2_results.json",
        }
    ]


def test_run_model_exam_restores_llm_model_even_when_gate_main_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_MODEL", "original:tag")

    def boom(*_a: Any, **_kw: Any) -> int:
        raise RuntimeError("boom")

    monkeypatch.setattr(gate, "main", boom)

    with pytest.raises(RuntimeError):
        exam_gate.run_model_exam(_entry(id="candidate-2", engine_model_name="candidate:tag"))

    import os

    assert os.environ.get("LLM_MODEL") == "original:tag"


def test_run_model_exam_with_an_injected_runner_never_calls_gate_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The pre-existing zero-argument ``ExamRunner`` contract is unchanged: a caller-supplied
    ``runner`` is still called with no arguments, exactly like before this fix."""

    def boom(*_a: Any, **_kw: Any) -> int:
        raise AssertionError("gate.main must not be called when an explicit runner is given")

    monkeypatch.setattr(gate, "main", boom)

    outcome = exam_gate.run_model_exam(_entry(id="candidate-3"), runner=lambda: 0)
    assert outcome.passed is True


def test_two_concurrent_candidate_exams_never_touch_each_others_files_or_the_active_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Fails on pre-fix code: the old implementation redirected the module-level
    ``gate.RESULTS_PATH``/``gate.V2_RESULTS_PATH`` globals, so two overlapping calls in the
    same process raced over that shared, mutable state. Here, a barrier forces genuine overlap
    between two threads; ``fake_main`` only ever touches the explicit paths it was called
    with, never the module globals -- proving the active files are never written by either
    candidate run.

    Both candidates share one ``engine_model_name`` ("m1:latest"), so the two threads also
    race on ``_llm_model_override``'s own ``os.environ["LLM_MODEL"]`` mutation -- a known,
    accepted boundary (``run_model_exam`` is only ever invoked from a separate OS process in
    production today, see the module docstring), but genuinely exercised here on purpose. A
    real gate run hit exactly this: the race left ``LLM_MODEL`` permanently set to
    ``"m1:latest"`` in the test process's own environment after this test returned, which
    then made a LATER, unrelated live-model test in ``test_generation.py`` ask Ollama for a
    model that was never pulled (404) instead of the one actually configured. This test must
    therefore restore the ambient ``LLM_MODEL`` itself once the race is over, rather than
    trust ``_llm_model_override``'s own (deliberately raced) restore -- never ``monkeypatch``
    here, since the mutation happens on a different thread than the one ``monkeypatch`` would
    revert from."""
    import os

    active_results = tmp_path / "active" / "results.json"
    active_v2_results = tmp_path / "active" / "golden_set_v2_results.json"
    active_results.parent.mkdir(parents=True)
    active_results.write_text("UNTOUCHED", encoding="utf-8")
    active_v2_results.write_text("UNTOUCHED", encoding="utf-8")
    monkeypatch.setattr(gate, "RESULTS_PATH", active_results)
    monkeypatch.setattr(gate, "V2_RESULTS_PATH", active_v2_results)

    barrier = threading.Barrier(2)

    def fake_main(_argv: list[str], *, results_path: Path, v2_results_path: Path) -> int:
        barrier.wait(timeout=5)  # force the two calls to overlap in time
        results_path.parent.mkdir(parents=True, exist_ok=True)
        results_path.write_text(f"written by {results_path.parent.name}", encoding="utf-8")
        v2_results_path.write_text("v2", encoding="utf-8")
        return 0

    monkeypatch.setattr(gate, "main", fake_main)

    errors: list[BaseException] = []

    def run(model_id: str) -> None:
        try:
            exam_gate.run_model_exam(_entry(id=model_id))
        except BaseException as exc:  # pragma: no cover - surfaced via `errors` below
            errors.append(exc)

    ambient_llm_model = os.environ.get("LLM_MODEL")
    threads = [threading.Thread(target=run, args=(mid,)) for mid in ("cand-x", "cand-y")]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
    finally:
        # Unconditional, regardless of how the race above resolved -- see the docstring.
        if ambient_llm_model is None:
            os.environ.pop("LLM_MODEL", None)
        else:
            os.environ["LLM_MODEL"] = ambient_llm_model

    assert (
        os.environ.get("LLM_MODEL") == ambient_llm_model
    ), "this test must never leak LLM_MODEL into later tests in the same pytest process"
    assert not errors
    dir_x = exam_gate._candidate_results_dir("cand-x")
    dir_y = exam_gate._candidate_results_dir("cand-y")
    assert dir_x != dir_y
    assert (dir_x / "results.json").read_text(encoding="utf-8") == f"written by {dir_x.name}"
    assert (dir_y / "results.json").read_text(encoding="utf-8") == f"written by {dir_y.name}"
    assert active_results.read_text(encoding="utf-8") == "UNTOUCHED"
    assert active_v2_results.read_text(encoding="utf-8") == "UNTOUCHED"
