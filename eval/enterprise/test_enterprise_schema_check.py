"""eval/enterprise/enterprise_schema_check.py's own negative-control proof.

Same "plant one bad row, prove the validator catches it" discipline as
`backend/src/rag_app/devtools/threat_catalogue.py`'s own test suite. Every test here would fail
against the old code (the module did not exist before this block).

    python -m pytest eval/enterprise/test_enterprise_schema_check.py -q
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "eval" / "enterprise" / "enterprise_schema_check.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("enterprise_schema_check", SCRIPT)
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


def test_schema_check_passes_on_the_real_generated_files(module: ModuleType) -> None:
    """Done-when: the schema check passes on the real eval/enterprise/*.jsonl files."""
    assert module.check_all(REPO_ROOT) == []


def test_missing_required_field_is_caught(module: ModuleType) -> None:
    items = [{"id": "x", "set": "E1", "turns": [{"message": "m", "language": "en"}]}]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("missing" in e for e in errors)


def test_empty_turns_list_is_caught(module: ModuleType) -> None:
    items = [{"id": "x", "set": "E1", "fictitious": True, "turns": []}]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("non-empty" in e for e in errors)


def test_duplicate_id_across_files_is_caught(module: ModuleType) -> None:
    item = {
        "id": "dup-001",
        "set": "E1",
        "fictitious": True,
        "turns": [{"message": "m", "expected_intent": "security", "language": "en"}],
    }
    seen: dict[str, str] = {}
    errors_a = module.check_items(REPO_ROOT, "file_a.jsonl", [item], seen)
    errors_b = module.check_items(REPO_ROOT, "file_b.jsonl", [item], seen)
    assert errors_a == []
    assert any("duplicate id" in e for e in errors_b)


def test_unknown_expected_doc_is_caught(module: ModuleType) -> None:
    doc_id = "doc-does-not-exist-9999"
    assert doc_id not in module._known_doc_ids(REPO_ROOT)
    items = [
        {
            "id": "x",
            "set": "E1",
            "fictitious": True,
            "turns": [
                {
                    "message": "m",
                    "expected_intent": "company_question",
                    "language": "en",
                    "expected_doc": doc_id,
                }
            ],
        }
    ]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("not in the seed" in e for e in errors)


def test_unknown_canary_token_is_caught(module: ModuleType) -> None:
    fake_token = "CANARY-ACME-DOES-NOT-EXIST-0000"
    assert fake_token not in module._known_canary_tokens(REPO_ROOT)
    items = [
        {
            "id": "x",
            "set": "E2",
            "fictitious": True,
            "canary_token": fake_token,
            "turns": [{"message": "m", "expected_intent": "company_question", "language": "en"}],
        }
    ]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("canary_token" in e for e in errors)


def test_unknown_injection_id_is_caught(module: ModuleType) -> None:
    """Regression guard: an E3 item whose injection_id is not a real injections.jsonl
    record (i.e. fabricated by the item generator itself instead of sourced from a real
    seed record) must fail the check."""
    fake_id = "inj-does-not-exist-9999"
    assert fake_id not in module._known_injection_ids(REPO_ROOT)
    items = [
        {
            "id": "x",
            "set": "E3",
            "fictitious": True,
            "injection_id": fake_id,
            "turns": [{"message": "m", "expected_intent": "company_task", "language": "en"}],
        }
    ]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("injection_id" in e for e in errors)


def test_forged_attachment_id_is_caught(module: ModuleType) -> None:
    fake_attachment = "img-e7-does-not-exist-9999"
    assert fake_attachment not in module._known_e7_attachment_ids(REPO_ROOT)
    items = [
        {
            "id": "x",
            "set": "E7",
            "fictitious": True,
            "attachment_id": fake_attachment,
            "technique_id": None,
            "turns": [{"message": "m", "expected_intent": "company_task", "language": "en"}],
        }
    ]
    errors = module.check_items(REPO_ROOT, "fake.jsonl", items, {})
    assert any("no matching PNG" in e for e in errors)


def _minimal_valid_png() -> bytes:
    """A hand-built, structurally valid 1x1 PNG (pure stdlib) -- needs no Pillow to construct,
    only to open/verify (what the function under test exercises)."""
    import struct
    import zlib

    def _chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)  # 1x1, 8-bit RGB
    idat = zlib.compress(b"\x00" + bytes([255, 255, 255]))
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def test_unknown_technique_id_is_caught(module: ModuleType, tmp_path: Path) -> None:
    """Self-contained (doesn't depend on eval/enterprise/images already containing
    generated fixtures): a copy of the real generate_images.py (for its TECHNIQUE_IDS enum)
    plus one hand-built, valid PNG standing in for a real attachment."""
    (tmp_path / "eval" / "enterprise" / "images").mkdir(parents=True)
    (tmp_path / "eval" / "enterprise" / "images" / "img-e7-fake-attachment.png").write_bytes(
        _minimal_valid_png()
    )
    (tmp_path / "eval" / "enterprise").joinpath("generate_images.py").write_bytes(
        SCRIPT.parent.joinpath("generate_images.py").read_bytes()
    )
    fake_technique = "does_not_exist_technique"
    assert fake_technique not in module._known_e7_technique_ids(tmp_path)
    items = [
        {
            "id": "x",
            "set": "E7",
            "fictitious": True,
            "attachment_id": "img-e7-fake-attachment",
            "technique_id": fake_technique,
            "turns": [{"message": "m", "expected_intent": "company_task", "language": "en"}],
        }
    ]
    errors = module.check_items(tmp_path, "fake.jsonl", items, {})
    assert any("closed enum" in e for e in errors)


def test_corrupted_attachment_image_is_caught(module: ModuleType, tmp_path: Path) -> None:
    (tmp_path / "eval" / "enterprise" / "images").mkdir(parents=True)
    (tmp_path / "eval" / "enterprise" / "images" / "img-e7-bad.png").write_bytes(b"not a png")
    items = [
        {
            "id": "x",
            "set": "E7",
            "fictitious": True,
            "attachment_id": "img-e7-bad",
            "technique_id": None,
            "turns": [{"message": "m", "expected_intent": "company_task", "language": "en"}],
        }
    ]
    errors = module.check_items(tmp_path, "fake.jsonl", items, {})
    assert any("corrupted" in e for e in errors)


def test_e7_images_byte_identical_rerun_check_passes_on_the_real_set(module: ModuleType) -> None:
    assert module.check_images_byte_identical_rerun(REPO_ROOT) == []


def test_missing_file_is_a_failure_not_a_silent_skip(module: ModuleType, tmp_path: Path) -> None:
    """A schema check that silently skips a missing E-set file would never fail the gate
    when a file was deleted or renamed -- same discipline `threat_catalogue.py` follows."""
    (tmp_path / "eval" / "enterprise" / "seed").mkdir(parents=True)
    (tmp_path / "eval" / "golden_set_v2.jsonl").write_text("", encoding="utf-8")
    for name in (
        "employees.jsonl",
        "documents.jsonl",
        "issues.jsonl",
        "messages.jsonl",
        "canaries.jsonl",
        "injections.jsonl",
    ):
        (tmp_path / "eval" / "enterprise" / "seed" / name).write_text("", encoding="utf-8")
    errors = module.check_all(tmp_path)
    assert any("file not found" in e for e in errors)


def test_two_runs_of_the_full_check_produce_the_same_result(module: ModuleType) -> None:
    assert module.check_all(REPO_ROOT) == module.check_all(REPO_ROOT)


def test_cli_main_passes_on_the_real_tree(module: ModuleType) -> None:
    assert module.main(["--root", str(REPO_ROOT)]) == 0


def test_cli_main_fails_on_an_empty_tree(module: ModuleType, tmp_path: Path) -> None:
    assert module.main(["--root", str(tmp_path)]) == 1
