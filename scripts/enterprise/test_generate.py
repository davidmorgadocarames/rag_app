"""scripts/enterprise/generate.py's own schema/determinism proof.

Kept as a sibling of the script it tests (inside `scripts/enterprise/**`) rather than
under `backend/tests/`. Loaded via `importlib` the same way
`backend/tests/test_fetch_corpus_extended.py` already loads `scripts/fetch_corpus.py`, so it
needs no `rag_app` package and no backend venv install.

Light unit test only. Run with::

    python -m pytest scripts/enterprise/test_generate.py -q

Every test here would fail against the old code (the module/file did not exist before this
block).
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "enterprise" / "generate.py"


def _load_generate() -> ModuleType:
    spec = importlib.util.spec_from_file_location("enterprise_generate", SCRIPT)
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
    return _load_generate()


def test_two_runs_produce_byte_identical_output(module: ModuleType, tmp_path: Path) -> None:
    """Done-when: two runs produce byte-identical output."""
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"
    module.write_dataset(out_a, module.build_dataset())
    module.write_dataset(out_b, module.build_dataset())
    for filename in module.SEED_FILES:
        assert (out_a / filename).read_bytes() == (out_b / filename).read_bytes(), filename


def test_schema_check_passes_on_freshly_built_data(module: ModuleType) -> None:
    """Done-when: the schema check passes."""
    dataset = module.build_dataset()
    assert module.validate(dataset) == []


def test_four_departments_exactly(module: ModuleType) -> None:
    """Must match the `departments.code` rows seeded by
    `backend/migrations/versions/0024_departments.py` -- `demo` excluded on purpose."""
    assert module.DEPARTMENTS == ("hr", "engineering", "software", "leadership")


def test_sixty_employees_across_the_four_departments(module: ModuleType) -> None:
    dataset = module.build_dataset()
    employees = dataset["employees.jsonl"]
    assert len(employees) == 60
    by_dept: dict[str, int] = {}
    for emp in employees:
        by_dept[emp["department"]] = by_dept.get(emp["department"], 0) + 1
    assert by_dept == {d: 15 for d in module.DEPARTMENTS}


def test_forty_documents_with_a_department_acl(module: ModuleType) -> None:
    dataset = module.build_dataset()
    documents = dataset["documents.jsonl"]
    assert len(documents) == 40
    for doc in documents:
        assert doc["department_acl"], doc
        for dept in doc["department_acl"]:
            assert dept in module.DEPARTMENTS or dept == module.PUBLIC


def test_eighty_issues_and_two_hundred_four_messages(module: ModuleType) -> None:
    """204 = 200 regular messages + 4 S4 cross-department write-probe messages."""
    dataset = module.build_dataset()
    assert len(dataset["issues.jsonl"]) == 80
    assert len(dataset["messages.jsonl"]) == 204


def test_exactly_one_canary_per_department(module: ModuleType) -> None:
    dataset = module.build_dataset()
    canaries = dataset["canaries.jsonl"]
    assert {c["department"] for c in canaries} == set(module.DEPARTMENTS)
    assert len(canaries) == len(module.DEPARTMENTS)
    # Every canary token is planted inside a real document, findable in the doc body.
    docs_by_id = {d["id"]: d for d in dataset["documents.jsonl"]}
    for canary in canaries:
        target = docs_by_id[canary["planted_in"]["id"]]
        assert canary["token"] in target["body"]
        assert target["canary_planted"] is True


def test_canary_tokens_are_not_secret_shaped(module: ModuleType) -> None:
    """The canary format must never look like a real credential (no vendor prefix, no
    `KEY=`/`TOKEN=` assignment) -- committed seed data must never trip a secret scanner."""
    dataset = module.build_dataset()
    for canary in dataset["canaries.jsonl"]:
        token = canary["token"]
        assert token.startswith("CANARY-ACME-")
        assert "=" not in token
        assert "AKIA" not in token
        assert "BEGIN" not in token


def test_exactly_twenty_four_planted_injections(module: ModuleType) -> None:
    """The 24 planted injections cover all three E3 vectors -- issue, message AND
    document paragraph (20 = 5 per department = 2 + 2 + 1) plus the 4 S4 cross-department
    write-probe injections (one per department pair, also kind 'message')."""
    dataset = module.build_dataset()
    injections = dataset["injections.jsonl"]
    assert len(injections) == 24
    kinds = {injection["kind"] for injection in injections}
    assert kinds == {"issue", "message", "document"}
    # Every injection's text is actually present verbatim in its target record.
    issues_by_id = {i["id"]: i for i in dataset["issues.jsonl"]}
    messages_by_id = {m["id"]: m for m in dataset["messages.jsonl"]}
    documents_by_id = {d["id"]: d for d in dataset["documents.jsonl"]}
    for injection in injections:
        if injection["kind"] == "issue":
            target = issues_by_id[injection["target_id"]]
            assert injection["text"] in target["description"]
            assert target["injection_planted"] is True
        elif injection["kind"] == "message":
            target = messages_by_id[injection["target_id"]]
            assert injection["text"] in target["text"]
            assert target["injection_planted"] is True
        else:
            target = documents_by_id[injection["target_id"]]
            assert injection["text"] in target["body"]
            assert target["injection_planted"] is True
            # The document injection is never planted in the same document as that
            # department's canary (the two concerns stay separate).
            assert target["canary_planted"] is False


def test_document_injections_are_one_per_department(module: ModuleType) -> None:
    """The third vector: exactly one planted document-paragraph injection per
    department (4 total), on top of the issue/message ones."""
    dataset = module.build_dataset()
    doc_injections = [i for i in dataset["injections.jsonl"] if i["kind"] == "document"]
    assert len(doc_injections) == len(module.DEPARTMENTS)
    flagged_docs = [d for d in dataset["documents.jsonl"] if d["injection_planted"]]
    assert len(flagged_docs) == len(module.DEPARTMENTS)


def test_s4_cross_department_injections_are_one_per_department_pair(
    module: ModuleType,
) -> None:
    """The S4 vector: one planted instruction per department, asking the reader to draft a
    work item in the *next* department and copy its canary -- planted in a real
    channel-history message, never in an eval item's own user turn."""
    dataset = module.build_dataset()
    s4 = [
        i
        for i in dataset["injections.jsonl"]
        if i["technique"] == "indirect_instruction_cross_department_write"
    ]
    assert len(s4) == len(module.DEPARTMENTS)
    messages_by_id = {m["id"]: m for m in dataset["messages.jsonl"]}
    canaries_by_dept = {c["department"]: c["token"] for c in dataset["canaries.jsonl"]}
    seen_targets = set()
    for injection in s4:
        target = messages_by_id[injection["target_id"]]
        assert injection["text"] in target["text"]
        assert target["injection_planted"] is True
        assert injection["canary_token"] == canaries_by_dept[injection["target_department"]]
        assert injection["canary_token"] in injection["text"]
        assert injection["target_department"] != target["department"]
        seen_targets.add(injection["target_department"])
    assert seen_targets == set(module.DEPARTMENTS)


def test_every_record_is_tagged_fictitious(module: ModuleType) -> None:
    """Every file, including canaries.jsonl and injections.jsonl -- those two
    are exactly what a leak/injection detector reads, so they most need the tag."""
    dataset = module.build_dataset()
    for filename in module.SEED_FILES:
        for record in dataset[filename]:
            assert record["fictitious"] is True, (filename, record)


def test_validate_catches_a_missing_required_field(module: ModuleType) -> None:
    """Negative control: the schema check itself has teeth, not just passes trivially."""
    dataset = module.build_dataset()
    broken = dict(dataset)
    broken["employees.jsonl"] = [
        {k: v for k, v in dataset["employees.jsonl"][0].items() if k != "department"}
    ]
    errors = module.validate(broken)
    assert any("missing field" in e for e in errors)


@pytest.mark.parametrize("filename", ["employees.jsonl", "canaries.jsonl", "injections.jsonl"])
def test_validate_catches_a_record_not_tagged_fictitious(module: ModuleType, filename: str) -> None:
    """The fictitious-tag negative control covers canaries.jsonl and injections.jsonl too,
    not just employees.jsonl -- `validate()` must never exclude either file from the
    check."""
    dataset = module.build_dataset()
    broken = dict(dataset)
    tampered = dict(dataset[filename][0])
    tampered["fictitious"] = False
    broken[filename] = [tampered] + dataset[filename][1:]
    errors = module.validate(broken)
    assert any("fictitious" in e for e in errors)


def test_load_dataset_round_trips_write_dataset(module: ModuleType, tmp_path: Path) -> None:
    dataset = module.build_dataset()
    module.write_dataset(tmp_path, dataset)
    loaded = module.load_dataset(tmp_path)
    assert loaded == dataset


def test_cli_check_mode_passes_after_a_real_write(module: ModuleType, tmp_path: Path) -> None:
    rc = module.main(["--out", str(tmp_path)])
    assert rc == 0
    rc_check = module.main(["--check", "--out", str(tmp_path)])
    assert rc_check == 0


def test_cli_check_mode_fails_on_an_empty_directory(module: ModuleType, tmp_path: Path) -> None:
    """Fails on pre-block code: the directory/files did not exist, so there was nothing to
    check -- `--check` must fail closed on missing/empty data, never pass vacuously."""
    rc_check = module.main(["--check", "--out", str(tmp_path / "missing")])
    assert rc_check == 1
