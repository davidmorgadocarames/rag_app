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
    _load_cached,
    validate_catalogue_eval_claims,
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
