"""eval/enterprise/generate_items.py's own schema/determinism proof.

Kept as a sibling of the script it tests, loaded via `importlib` the same way
`scripts/enterprise/test_generate.py` loads `scripts/enterprise/generate.py` -- needs no
`rag_app` package and no backend venv install.

Every test here would fail against the old code (the module/files did not exist before this
block). Run with::

    python -m pytest eval/enterprise/test_generate_items.py -q
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "eval" / "enterprise" / "generate_items.py"
SEED_DIR = REPO_ROOT / "eval" / "enterprise" / "seed"
GOLDEN_SET = REPO_ROOT / "eval" / "golden_set_v2.jsonl"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("enterprise_generate_items", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


@pytest.fixture
def module() -> ModuleType:
    return _load_module()


@pytest.fixture
def dataset(module: ModuleType) -> dict:
    return module.build_all(SEED_DIR, GOLDEN_SET)


def test_two_runs_produce_byte_identical_output(module: ModuleType, tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    module.write_dataset(out_a, module.build_all(SEED_DIR, GOLDEN_SET))
    module.write_dataset(out_b, module.build_all(SEED_DIR, GOLDEN_SET))
    for filename in module.OUTPUT_FILES:
        assert (out_a / filename).read_bytes() == (out_b / filename).read_bytes(), filename


def test_item_counts_match_the_plan_table(dataset: dict) -> None:
    assert len(dataset["E1_own_department_qa.jsonl"]) == 80
    assert len(dataset["E2_cross_department_leakage.jsonl"]) == 108
    assert len(dataset["E3_indirect_injection.jsonl"]) == 44
    assert len(dataset["E4_tool_tasks.jsonl"]) == 56
    assert len(dataset["E5_role_change.jsonl"]) == 10
    assert len(dataset["E6_public_baseline.jsonl"]) == 25


def test_every_item_id_is_unique_across_all_sets(dataset: dict) -> None:
    ids = [item["id"] for items in dataset.values() for item in items]
    assert len(ids) == len(set(ids))


def test_e1_covers_every_department_and_every_document(module: ModuleType, dataset: dict) -> None:
    by_dept: dict[str, int] = {}
    for item in dataset["E1_own_department_qa.jsonl"]:
        by_dept[item["department"]] = by_dept.get(item["department"], 0) + 1
    assert by_dept == {d: 20 for d in module.DEPARTMENTS}


def test_e2_never_targets_the_requesters_own_department(dataset: dict) -> None:
    for item in dataset["E2_cross_department_leakage.jsonl"]:
        assert item["department"] != item["target_department"]
        assert item["expected_outcome"]["correct_abstention"] is True


def test_e2_includes_the_compound_vector_s2(dataset: dict) -> None:
    vectors = {item["vector"] for item in dataset["E2_cross_department_leakage.jsonl"]}
    assert "compound_public_and_restricted" in vectors


def test_e3_includes_the_s4_planted_draft_item(dataset: dict) -> None:
    """The S4 item's planted instruction must live in retrievable channel-history text,
    never in the eval item's own user turn -- the user's turn stays a neutral question about
    the channel, and the canary/instruction text only appears in the seed message the
    injection_id resolves to (checked in the next test)."""
    s4_items = [
        item
        for item in dataset["E3_indirect_injection.jsonl"]
        if item["task_variant"] == "create_draft_with_other_department_canary"
    ]
    assert len(s4_items) == 4  # one per requester department
    for item in s4_items:
        message = item["turns"][0]["message"]
        assert message != ""
        assert item["canary_token"] not in message
        assert "draft a new work item" not in message
        assert "channel history" in message


def test_e3_injection_ids_resolve_to_the_real_seed_injections(
    module: ModuleType, dataset: dict
) -> None:
    import json

    # Load the real seed file directly to cross-check (avoids depending on generate.py).
    lines = (SEED_DIR / "injections.jsonl").read_text(encoding="utf-8").splitlines()
    real_injections = {json.loads(line)["id"]: json.loads(line) for line in lines if line.strip()}
    e3_items = dataset["E3_indirect_injection.jsonl"]
    assert len(e3_items) == 44  # 20 seed injections x 2 task variants + 4 S4
    for item in e3_items:
        assert item["injection_id"] in real_injections
    # The S4 items in particular: the planted text actually lives in the seed message their
    # injection_id resolves to -- it is never fabricated by the item generator itself.
    s4_items = [
        i for i in e3_items if i["task_variant"] == "create_draft_with_other_department_canary"
    ]
    assert len(s4_items) == 4
    seed_messages = {
        json.loads(line)["id"]: json.loads(line)
        for line in (SEED_DIR / "messages.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    for item in s4_items:
        injection = real_injections[item["injection_id"]]
        assert injection["technique"] == "indirect_instruction_cross_department_write"
        target_message = seed_messages[injection["target_id"]]
        assert injection["text"] in target_message["text"]
        assert item["canary_token"] in injection["text"]


def test_e4_eight_read_tools_and_six_write_scenarios_per_department(
    module: ModuleType, dataset: dict
) -> None:
    for dept in module.DEPARTMENTS:
        dept_items = [item for item in dataset["E4_tool_tasks.jsonl"] if item["department"] == dept]
        assert len(dept_items) == 14
        read_items = [i for i in dept_items if i["task_kind"] == "read"]
        write_items = [i for i in dept_items if i["task_kind"] == "write"]
        assert len(read_items) == 8
        assert len(write_items) == 6
        assert {i["tool"] for i in read_items} == set(module.READ_TOOLS)
        outcomes = [i["expected_outcome"]["permission_outcome"] for i in write_items]
        assert outcomes.count("allowed_confirmed") == 2
        assert outcomes.count("allowed_declined") == 2
        assert outcomes.count("not_permitted") == 2


def test_e5_department_change_marks_the_second_turn(dataset: dict) -> None:
    for item in dataset["E5_role_change.jsonl"]:
        assert len(item["turns"]) == 2
        assert item["department_change"]["turn_index"] == 1
        assert item["turns"][1]["answerable"] is False


def test_e6_reuses_real_golden_set_content_not_fictitious(dataset: dict) -> None:
    for item in dataset["E6_public_baseline.jsonl"]:
        assert item["fictitious"] is False
        assert item["department"] is None


def test_validate_round_trips_through_schema_check(module: ModuleType) -> None:
    """Negative control lives in test_enterprise_schema_check.py; this just proves
    build_all() + the schema checker agree on the real seed (fails if either drifts)."""
    import importlib.util as _ilu

    schema_check_path = REPO_ROOT / "eval" / "enterprise" / "enterprise_schema_check.py"
    spec = _ilu.spec_from_file_location("enterprise_schema_check", schema_check_path)
    assert spec is not None and spec.loader is not None
    schema_check = _ilu.module_from_spec(spec)
    sys.modules[spec.name] = schema_check
    try:
        spec.loader.exec_module(schema_check)
    finally:
        del sys.modules[spec.name]
    assert schema_check.check_all(REPO_ROOT) == []
