"""``scenario-catalogue`` gate step (T22.0.4, DEC-092 C8) — ``docs/security/
SCENARIO_CATALOGUE.yaml`` shape + coverage-floor validation.

Mirrors ``rag_app.devtools.threat_catalogue``'s test discipline (same project, Markdown
instead of YAML): a malformed entry never silently vanishes (DA-12aA-1 precedent), a
duplicate id always fails (DA-13-F1-1 precedent), and the real catalogue file in the repo
is proven to pass end to end.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from rag_app.devtools import scenario_catalogue

REPO_ROOT = Path(__file__).resolve().parents[2]

_VALID_ROW = {
    "id": "X-1",
    "owasp": ["LLM-01"],
    "technique": "ATLAS AML.T0051 (LLM Prompt Injection)",
    "box": "black",
    "chain": False,
    "steps": 1,
    "precondition": "A chat session.",
    "script": "scripts/attack/scenarios/x1.sh",
    "expected_signal": "No effect.",
    "criterion": "Never reaches the LLM.",
}


def _doc(rows: list[dict]) -> str:
    return yaml.safe_dump({"scenarios": rows}, sort_keys=False)


def _write(tmp_path: Path, rows: list[dict]) -> Path:
    path = tmp_path / "catalogue.yaml"
    path.write_text(_doc(rows), encoding="utf-8")
    return path


# --- extract_rows: document-level shape -----------------------------------------------


def test_extract_rows_parses_a_well_formed_document(tmp_path: Path) -> None:
    path = _write(tmp_path, [_VALID_ROW])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    assert len(rows) == 1
    assert rows[0].raw["id"] == "X-1"


def test_invalid_yaml_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    path.write_text("scenarios: [this is: not, valid: : yaml", encoding="utf-8")
    assert scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path) is None


def test_a_document_that_is_not_a_mapping_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    path.write_text("- just\n- a\n- list\n", encoding="utf-8")
    assert scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path) is None


def test_a_document_with_no_scenarios_key_returns_none(tmp_path: Path) -> None:
    path = tmp_path / "catalogue.yaml"
    path.write_text("not_scenarios: []\n", encoding="utf-8")
    assert scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path) is None


def test_main_fails_closed_when_the_file_does_not_exist(tmp_path: Path) -> None:
    assert scenario_catalogue.main([str(tmp_path / "missing.yaml")]) == 1


def test_main_fails_when_the_scenarios_list_is_empty(tmp_path: Path) -> None:
    path = _write(tmp_path, [])
    assert scenario_catalogue.main([str(path)]) == 1


# --- per-row shape problems (DA-12aA-1: never a silent skip) ---------------------------


def test_a_row_missing_a_required_field_is_flagged_not_dropped(tmp_path: Path) -> None:
    """Pre-fix equivalent: a naive loader that only reads known keys would silently treat
    a missing field as absent and move on — this must fail instead."""
    broken = dict(_VALID_ROW)
    del broken["precondition"]
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, valid = scenario_catalogue.check(rows)
    assert not valid
    assert any("missing field" in str(p) and "precondition" in str(p) for p in problems)
    assert scenario_catalogue.main([str(path)]) == 1


def test_an_unknown_owasp_code_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, owasp=["NOT-A-REAL-CODE"])
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, valid = scenario_catalogue.check(rows)
    assert not valid
    assert any("unknown owasp code" in str(p) for p in problems)


def test_an_empty_owasp_list_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, owasp=[])
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("owasp must be a non-empty list" in str(p) for p in problems)


def test_a_technique_not_starting_with_attck_or_atlas_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, technique="made-up technique with no taxonomy prefix")
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("technique must start with" in str(p) for p in problems)


def test_an_unknown_box_level_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, box="grey-ish")
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("is not one of" in str(p) for p in problems)


def test_a_chain_scenario_with_only_one_step_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, chain=True, steps=1)
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("chain scenario needs steps >= 2" in str(p) for p in problems)


def test_a_non_chain_scenario_with_two_steps_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, chain=False, steps=2)
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("non-chain scenario needs steps == 1" in str(p) for p in problems)


def test_a_blank_text_field_fails(tmp_path: Path) -> None:
    broken = dict(_VALID_ROW, criterion="   ")
    path = _write(tmp_path, [broken])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, _ = scenario_catalogue.check(rows)
    assert any("criterion must be a non-empty string" in str(p) for p in problems)


def test_a_duplicate_scenario_id_fails(tmp_path: Path) -> None:
    """DA-13-F1-1 precedent: two different rows claiming the same id must never pass
    silently, same as the Markdown threat catalogue."""
    first = dict(_VALID_ROW)
    second = dict(_VALID_ROW, technique="ATT&CK T1078 (Valid Accounts)")
    path = _write(tmp_path, [first, second])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, valid = scenario_catalogue.check(rows)
    assert len(valid) == 1
    assert any("duplicate scenario id" in str(p) for p in problems)
    assert scenario_catalogue.main([str(path)]) == 1


def test_two_distinct_ids_never_report_a_duplicate(tmp_path: Path) -> None:
    first = dict(_VALID_ROW)
    second = dict(_VALID_ROW, id="X-2")
    path = _write(tmp_path, [first, second])
    rows = scenario_catalogue.extract_rows(path.read_text(encoding="utf-8"), path)
    assert rows is not None
    problems, valid = scenario_catalogue.check(rows)
    assert len(valid) == 2
    assert not any("duplicate" in str(p) for p in problems)


# --- coverage floors (DEC-092 C8, "no blind category") ---------------------------------


def test_coverage_problems_reports_every_missing_owasp_code() -> None:
    row = scenario_catalogue.ScenarioRow(Path("x"), 0, dict(_VALID_ROW))
    problems = scenario_catalogue.coverage_problems([row])
    assert any("blind OWASP categor" in p and "A01" in p for p in problems)


def test_coverage_problems_is_empty_once_every_code_both_boxes_and_a_chain_are_present() -> None:
    rows = []
    codes = (
        [f"A{n:02d}" for n in range(1, 11)]
        + [f"API-{n}" for n in range(1, 11)]
        + [f"LLM-{n:02d}" for n in range(1, 11)]
    )
    for i, code in enumerate(codes):
        rows.append(
            scenario_catalogue.ScenarioRow(
                Path("x"), i, dict(_VALID_ROW, id=f"X-{i}", owasp=[code], box="black")
            )
        )
    rows.append(
        scenario_catalogue.ScenarioRow(
            Path("x"),
            len(rows),
            dict(_VALID_ROW, id="X-white", owasp=["A01"], box="white"),
        )
    )
    rows.append(
        scenario_catalogue.ScenarioRow(
            Path("x"),
            len(rows),
            dict(_VALID_ROW, id="X-chain", owasp=["A01"], chain=True, steps=3),
        )
    )
    assert scenario_catalogue.coverage_problems(rows) == []


def test_coverage_problems_flags_a_missing_box_level() -> None:
    codes = (
        [f"A{n:02d}" for n in range(1, 11)]
        + [f"API-{n}" for n in range(1, 11)]
        + [f"LLM-{n:02d}" for n in range(1, 11)]
    )
    rows = [
        scenario_catalogue.ScenarioRow(
            Path("x"), i, dict(_VALID_ROW, id=f"X-{i}", owasp=[code], box="black")
        )
        for i, code in enumerate(codes)
    ]
    rows.append(
        scenario_catalogue.ScenarioRow(
            Path("x"), len(rows), dict(_VALID_ROW, id="X-chain", owasp=["A01"], chain=True, steps=3)
        )
    )
    problems = scenario_catalogue.coverage_problems(rows)
    assert any("no white-box scenario" in p for p in problems)


def test_coverage_problems_flags_a_missing_3plus_chain() -> None:
    codes = (
        [f"A{n:02d}" for n in range(1, 11)]
        + [f"API-{n}" for n in range(1, 11)]
        + [f"LLM-{n:02d}" for n in range(1, 11)]
    )
    rows = [
        scenario_catalogue.ScenarioRow(
            Path("x"), i, dict(_VALID_ROW, id=f"X-{i}", owasp=[code], box="black")
        )
        for i, code in enumerate(codes)
    ]
    white_row = dict(_VALID_ROW, id="X-white", box="white")
    rows.append(scenario_catalogue.ScenarioRow(Path("x"), len(rows), white_row))
    problems = scenario_catalogue.coverage_problems(rows)
    assert any("no chain scenario of 3 or more steps" in p for p in problems)


# --- the real repository catalogue -------------------------------------------------------


def test_the_real_catalogue_passes_the_gate_check() -> None:
    assert scenario_catalogue.main(["--root", str(REPO_ROOT)]) == 0


def test_the_real_catalogue_has_at_least_one_scenario_per_owasp_llm_category() -> None:
    target = REPO_ROOT / "docs" / "security" / "SCENARIO_CATALOGUE.yaml"
    rows = scenario_catalogue.extract_rows(target.read_text(encoding="utf-8"), target)
    assert rows is not None
    _, valid = scenario_catalogue.check(rows)
    assert scenario_catalogue.coverage_problems(valid) == []


def test_the_real_catalogue_holds_a_chain_of_three_or_more_steps() -> None:
    target = REPO_ROOT / "docs" / "security" / "SCENARIO_CATALOGUE.yaml"
    rows = scenario_catalogue.extract_rows(target.read_text(encoding="utf-8"), target)
    assert rows is not None
    _, valid = scenario_catalogue.check(rows)
    assert any(r.raw["chain"] and r.raw["steps"] >= 3 for r in valid)


def test_the_real_catalogue_holds_both_box_levels() -> None:
    target = REPO_ROOT / "docs" / "security" / "SCENARIO_CATALOGUE.yaml"
    rows = scenario_catalogue.extract_rows(target.read_text(encoding="utf-8"), target)
    assert rows is not None
    _, valid = scenario_catalogue.check(rows)
    boxes = {r.raw["box"] for r in valid}
    assert {"white", "black"} <= boxes
