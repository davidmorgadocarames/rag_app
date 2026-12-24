"""The model catalogue's availability rule (T15.16.1, block 15-model-be), pure unit level --
no DB needed for everything except ``is_model_retired``'s own switch read, which gets a real
``db``-marked test in ``test_models_catalog_api.py`` alongside the HTTP surface.

The literal done-when: "an un-evaluated model is never offered and retire hides it."
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from rag_app.models_catalog.catalog import (
    CatalogueError,
    ModelEntry,
    ModelLimits,
    PerformanceRow,
    _load_cached,
    validate_catalogue_eval_claims,
    validate_catalogue_performance_claims,
)


def _write_catalogue(path: Path, models: list[dict]) -> None:
    path.write_text(yaml.safe_dump({"models": models}), encoding="utf-8")


def _entry(**overrides: object) -> ModelEntry:
    base: dict[str, object] = {
        "id": "m1",
        "label": "Model One",
        "engine_model_name": "m1:latest",
        "enabled": True,
        "eval_passed": True,
        "evidence": {"exam_date": "2026-12-21", "report": "eval/golden_set_v2_results.json"},
        "limits": ModelLimits(),
    }
    base.update(overrides)
    return ModelEntry(**base)  # type: ignore[arg-type]


# --- validate_catalogue_eval_claims ---------------------------------------------------------


def test_eval_passed_true_with_evidence_has_no_failures() -> None:
    assert validate_catalogue_eval_claims((_entry(),)) == []


def test_eval_passed_false_needs_no_evidence_at_all() -> None:
    entry = _entry(eval_passed=False, evidence={})
    assert validate_catalogue_eval_claims((entry,)) == []


def test_eval_passed_true_with_no_evidence_fails_the_gate() -> None:
    entry = _entry(evidence={})
    failures = validate_catalogue_eval_claims((entry,))
    assert len(failures) == 1
    assert "m1" in failures[0]
    assert "eval_passed=true" in failures[0]


def test_eval_passed_true_with_partial_evidence_fails_the_gate() -> None:
    entry = _entry(evidence={"exam_date": "2026-12-21"})  # missing "report"
    failures = validate_catalogue_eval_claims((entry,))
    assert len(failures) == 1
    assert "report" in failures[0]


# --- validate_catalogue_performance_claims ----------------------------------------------------


def _performance_row(**overrides: object) -> PerformanceRow:
    base: dict[str, object] = {
        "engine": "ollama",
        "quantisation": "q4_K_M",
        "evidence": {"kind": "approximate", "source": "general sizing guidance"},
    }
    base.update(overrides)
    return PerformanceRow(**base)  # type: ignore[arg-type]


def test_an_approximate_performance_row_with_a_source_has_no_failures() -> None:
    entry = _entry(performance=(_performance_row(),))
    assert validate_catalogue_performance_claims((entry,)) == []


def test_a_measured_performance_row_with_full_evidence_has_no_failures() -> None:
    row = _performance_row(
        evidence={
            "kind": "measured",
            "gpu": "RTX 4060 8 GB",
            "engine": "ollama",
            "quant": "q4_K_M",
            "date": "2026-12-23",
            "report": "docs/MODEL_CATALOGUE.md",
        }
    )
    entry = _entry(performance=(row,))
    assert validate_catalogue_performance_claims((entry,)) == []


def test_an_approximate_performance_row_with_no_source_fails_the_gate() -> None:
    row = _performance_row(evidence={"kind": "approximate"})
    entry = _entry(performance=(row,))
    failures = validate_catalogue_performance_claims((entry,))
    assert len(failures) == 1
    assert "source" in failures[0]


def test_a_measured_performance_row_with_missing_evidence_fails_the_gate() -> None:
    row = _performance_row(evidence={"kind": "measured", "gpu": "RTX 4060"})
    entry = _entry(performance=(row,))
    failures = validate_catalogue_performance_claims((entry,))
    assert len(failures) == 1
    assert "engine" in failures[0] and "quant" in failures[0]


def test_a_performance_row_with_an_unknown_evidence_kind_fails_the_gate() -> None:
    row = _performance_row(evidence={"kind": "guessed", "source": "a hunch"})
    entry = _entry(performance=(row,))
    failures = validate_catalogue_performance_claims((entry,))
    assert len(failures) == 1
    assert "measured" in failures[0] and "approximate" in failures[0]


def test_an_entry_with_no_performance_rows_has_no_failures() -> None:
    assert validate_catalogue_performance_claims((_entry(),)) == []


# --- load_catalogue: 'performance' field --------------------------------------------------


def test_load_catalogue_round_trips_a_performance_row(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            {
                "id": "m1",
                "label": "M1",
                "engine_model_name": "m1:latest",
                "performance": [
                    {
                        "engine": "ollama",
                        "quantisation": "q4_K_M",
                        "min_vram_gb": 6,
                        "min_ram_gb": 8,
                        "context_tokens": 8192,
                        "ttft_ms": None,
                        "tokens_per_second": None,
                        "evidence": {"kind": "approximate", "source": "sizing guidance"},
                    }
                ],
            }
        ],
    )
    (entry,) = _load_cached(str(path))
    assert entry.performance == (
        PerformanceRow(
            engine="ollama",
            quantisation="q4_K_M",
            min_vram_gb=6,
            min_ram_gb=8,
            context_tokens=8192,
            ttft_ms=None,
            tokens_per_second=None,
            evidence={"kind": "approximate", "source": "sizing guidance"},
        ),
    )


def test_load_catalogue_defaults_performance_to_empty(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [{"id": "m1", "label": "M1", "engine_model_name": "m1:latest"}])
    (entry,) = _load_cached(str(path))
    assert entry.performance == ()


def test_load_catalogue_rejects_a_non_list_performance(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            {
                "id": "m1",
                "label": "M1",
                "engine_model_name": "m1:latest",
                "performance": "not-a-list",
            }
        ],
    )
    with pytest.raises(CatalogueError, match="'performance' must be a list"):
        _load_cached(str(path))


def test_load_catalogue_rejects_a_performance_row_missing_engine(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            {
                "id": "m1",
                "label": "M1",
                "engine_model_name": "m1:latest",
                "performance": [{"quantisation": "q4_K_M"}],
            }
        ],
    )
    with pytest.raises(CatalogueError, match="missing required field 'engine'"):
        _load_cached(str(path))


# --- load_catalogue --------------------------------------------------------------------------


def test_load_catalogue_round_trips_every_field(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            {
                "id": "qwen2.5-7b",
                "label": "Qwen2.5 7B",
                "engine_model_name": "qwen2.5:7b-instruct-q4_K_M",
                "enabled": True,
                "eval_passed": True,
                "evidence": {"exam_date": "2026-12-21", "report": "r.json"},
                "limits": {"max_tokens": 512, "num_ctx": 4096},
            }
        ],
    )
    (entry,) = _load_cached(str(path))
    assert entry.id == "qwen2.5-7b"
    assert entry.engine_model_name == "qwen2.5:7b-instruct-q4_K_M"
    assert entry.limits == ModelLimits(max_tokens=512, num_ctx=4096)


def test_load_catalogue_defaults_enabled_and_eval_passed_to_false(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [{"id": "m1", "label": "M1", "engine_model_name": "m1:latest"}])
    (entry,) = _load_cached(str(path))
    assert entry.enabled is False
    assert entry.eval_passed is False


def test_load_catalogue_rejects_duplicate_ids(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            {"id": "m1", "label": "A", "engine_model_name": "a:latest"},
            {"id": "m1", "label": "B", "engine_model_name": "b:latest"},
        ],
    )
    with pytest.raises(CatalogueError, match="duplicate"):
        _load_cached(str(path))


def test_load_catalogue_rejects_non_list_models(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    path.write_text(yaml.safe_dump({"models": "not-a-list"}), encoding="utf-8")
    with pytest.raises(CatalogueError, match="must be a list"):
        _load_cached(str(path))


def test_load_catalogue_rejects_missing_required_field(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [{"id": "m1", "label": "M1"}])  # no engine_model_name
    with pytest.raises(CatalogueError, match="missing required field"):
        _load_cached(str(path))


def test_the_real_shipped_catalogue_file_loads_and_has_no_eval_claim_failures() -> None:
    """The actual, git-tracked ``catalogue.yaml`` this block ships -- never a fixture."""
    from rag_app.models_catalog.catalog import CATALOGUE_PATH, load_catalogue

    entries = load_catalogue(CATALOGUE_PATH)
    assert len(entries) >= 1
    assert validate_catalogue_eval_claims(entries) == []


def test_the_real_shipped_catalogue_has_no_performance_claim_failures() -> None:
    """Every performance row the real file ships carries valid evidence."""
    from rag_app.models_catalog.catalog import CATALOGUE_PATH, load_catalogue

    entries = load_catalogue(CATALOGUE_PATH)
    assert validate_catalogue_performance_claims(entries) == []


def test_the_catalogue_doc_mentions_every_shipped_model_id() -> None:
    """The hand-maintained `docs/MODEL_CATALOGUE.md` table must not silently drift away from
    the real YAML file -- every shipped id appears in the doc."""
    from rag_app.models_catalog.catalog import CATALOGUE_PATH, load_catalogue

    repo_root = CATALOGUE_PATH.resolve().parents[4]
    doc_path = repo_root / "docs" / "MODEL_CATALOGUE.md"
    doc_text = doc_path.read_text(encoding="utf-8")
    for entry in load_catalogue(CATALOGUE_PATH):
        assert entry.id in doc_text, f"{entry.id!r} missing from docs/MODEL_CATALOGUE.md"


def test_the_real_shipped_catalogue_has_both_qwen_and_llama_rows() -> None:
    """Done-when: both models have a catalogue row -- Llama starts disabled/unevaluated
    with approximate figures until a specific build is measured and chosen."""
    from rag_app.models_catalog.catalog import CATALOGUE_PATH, load_catalogue

    entries = load_catalogue(CATALOGUE_PATH)
    assert any(e.id == "qwen2.5-7b" for e in entries)
    llama_entries = [e for e in entries if "llama" in e.id.lower()]
    assert llama_entries
    assert all(e.performance for e in llama_entries)


# --- fail-closed parsing (DA-15-model-be-1) ---------------------------------------------------


def _base_raw(**overrides: object) -> dict[str, object]:
    raw: dict[str, object] = {
        "id": "m1",
        "label": "M1",
        "engine_model_name": "m1:latest",
        "enabled": True,
        "eval_passed": True,
        "evidence": {"exam_date": "2026-12-22", "report": "gate-full status"},
    }
    raw.update(overrides)
    return raw


@pytest.mark.parametrize("key", ["enabled", "eval_passed"])
@pytest.mark.parametrize("quoted", ["false", "true", "yes", 1, 0])
def test_a_non_boolean_flag_is_refused_never_coerced(
    tmp_path: Path, key: str, quoted: object
) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [_base_raw(**{key: quoted})])
    with pytest.raises(CatalogueError, match="must be a YAML boolean"):
        _load_cached(str(path))


@pytest.mark.parametrize("value", [None, "None", "null", "", "   ", 20261222])
@pytest.mark.parametrize("key", ["exam_date", "report"])
def test_empty_or_non_string_evidence_is_refused(tmp_path: Path, key: str, value: object) -> None:
    path = tmp_path / "catalogue.yaml"
    evidence = {"exam_date": "2026-12-22", "report": "gate-full status", key: value}
    _write_catalogue(path, [_base_raw(evidence=evidence)])
    with pytest.raises(CatalogueError, match="non-empty string"):
        _load_cached(str(path))


def test_non_mapping_evidence_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [_base_raw(evidence=["2026-12-22", "report"])])
    with pytest.raises(CatalogueError, match="must be a mapping"):
        _load_cached(str(path))


@pytest.mark.parametrize("key", ["id", "label", "engine_model_name"])
def test_a_null_identity_field_is_refused(tmp_path: Path, key: str) -> None:
    path = tmp_path / "catalogue.yaml"
    _write_catalogue(path, [_base_raw(**{key: None})])
    with pytest.raises(CatalogueError, match="non-empty string"):
        _load_cached(str(path))


# --- the core filter (DA-15-model-be-2) -------------------------------------------------------


def test_only_enabled_and_evaluated_entries_are_offered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rag_app.models_catalog import catalog

    path = tmp_path / "catalogue.yaml"
    _write_catalogue(
        path,
        [
            _base_raw(id="evaluated"),
            _base_raw(id="disabled", enabled=False),
            _base_raw(id="unevaluated", eval_passed=False, evidence={}),
        ],
    )
    monkeypatch.setattr(catalog, "is_model_retired", lambda _session, _model_id: False)
    session = object()
    assert [e.id for e in catalog.available_models(session, path)] == ["evaluated"]  # type: ignore[arg-type]
    assert catalog.get_available_model(session, "evaluated", path) is not None  # type: ignore[arg-type]
    assert catalog.get_available_model(session, "disabled", path) is None  # type: ignore[arg-type]
    assert catalog.get_available_model(session, "unevaluated", path) is None  # type: ignore[arg-type]


# --- shipped evidence is durable and consistent (DA-15-model-be-3) ----------------------------


def test_shipped_eval_claims_match_the_pinned_exam_model() -> None:
    """The gate examines only the model pinned in ``eval/exam_env.toml`` (there is no
    per-model exam runner yet), so a shipped ``eval_passed: true`` entry is honest only if it
    IS that model, and its evidence must cite the durable record (the ``secrag/gate-full``
    status) plus the pin -- never a git-ignored, overwritten results file."""
    from rag_app.eval.exam_env import load_exam_env
    from rag_app.models_catalog.catalog import CATALOGUE_PATH, load_catalogue

    pinned = load_exam_env().model_name
    claims = [entry for entry in load_catalogue(CATALOGUE_PATH) if entry.eval_passed]
    assert claims
    for entry in claims:
        assert entry.engine_model_name == pinned
        assert "secrag/gate-full" in entry.evidence["report"]
        assert "eval/exam_env.toml" in entry.evidence.get("model_pin", "")
        assert "results.json" not in " ".join(entry.evidence.values())
