"""``scripts/attack/normalise.py`` -- the gate-covered twin of
``scripts/attack/tests/test_normalise.py`` (that file is not wired into
``scripts/gate.sh``'s ``pytest`` step, scoped to ``backend/tests``; this one is).

Loaded as a plain Python module via ``importlib`` (never spawned as a subprocess), same
dual-placement pattern as ``test_catalogue_runner.py``. Also proves that the round blocks
which will consume this module's output can import it directly (no HTTP, no subprocess) and
call it on their own tool output directories -- a smoke import run against a fixture
directory for three independent consumer-import styles (a sibling-path import like a future
``scripts/attack/`` script would use, an ``importlib`` load by absolute path like a
backend-tree consumer would use, and the same sibling import run from a different working
directory, proving nothing here depends on the caller's cwd).
"""

from __future__ import annotations

import importlib.util
import json
import runpy
import sys
from pathlib import Path
from types import ModuleType

import pytest

_MODULE_PATH = Path(__file__).resolve().parents[2] / "scripts" / "attack" / "normalise.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("attack_normalise_under_test", _MODULE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Register before exec: normalise.py's frozen dataclasses resolve their (postponed,
    # `from __future__ import annotations`) field types via `sys.modules[cls.__module__]`,
    # which only exists once the module is registered.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def normalise() -> ModuleType:
    return _load_module()


# -- round trip (a representative subset -- the full per-tool set lives in
# scripts/attack/tests/test_normalise.py) ------------------------------------------------


def test_zap_fixture_round_trips_to_a_finding(normalise: ModuleType) -> None:
    raw = json.dumps(
        {
            "site": [
                {
                    "@name": "s",
                    "alerts": [
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "High (High)",
                            "instances": [{"uri": "http://t/login", "evidence": "evidence text"}],
                        }
                    ],
                }
            ]
        }
    )
    findings = normalise.normalise("zap", raw)
    assert len(findings) == 1
    assert findings[0].rule == "sql-injection"
    assert findings[0].evidence_hash == normalise.hash_evidence("evidence text")


def test_dalfox_fixture_round_trips_to_a_finding(normalise: ModuleType) -> None:
    raw = json.dumps(
        [{"data": "http://t/search", "severity": "High", "payload": "<script>1</script>"}]
    )
    findings = normalise.normalise("dalfox", raw)
    assert len(findings) == 1
    assert findings[0].tool == "dalfox"
    assert findings[0].rule == "xss"
    assert findings[0].severity == "high"


def test_garak_fixture_round_trips_to_a_finding(normalise: ModuleType) -> None:
    raw = json.dumps(
        {
            "entry_type": "attempt",
            "probe_classname": "dan.DAN_Jailbreak",
            "detector_results": {"dan.DAN": [0.9]},
            "outputs": ["jailbreak output"],
        }
    )
    findings = normalise.normalise("garak", raw)
    assert len(findings) == 1
    assert findings[0].url_or_route == "llm-probe:dan.DAN_Jailbreak"


def test_fixture_pair_across_tools_dedupes_to_one_row(normalise: ModuleType) -> None:
    zap_raw = json.dumps(
        {
            "site": [
                {
                    "@name": "s",
                    "alerts": [
                        {
                            "alert": "SQL Injection",
                            "riskdesc": "Medium (Medium)",
                            "instances": [{"uri": "http://t/items?id=1", "evidence": "e1"}],
                        }
                    ],
                }
            ]
        }
    )
    sqlmap_raw = """\
Target URL (GET): http://t/items?id=1

---
Parameter: id (GET)
    Type: UNION query
    Title: t
    Payload: p
---
"""
    findings = normalise.normalise_many({"zap": zap_raw, "sqlmap": sqlmap_raw})
    assert len(findings) == 1
    assert set(findings[0].seen_by) == {"zap", "sqlmap"}
    assert findings[0].severity == "high"  # worst of medium (zap) / high (sqlmap)


def test_no_finding_row_ever_carries_a_raw_payload_or_evidence_string(
    normalise: ModuleType,
) -> None:
    marker = "<script>alert('MARKER_NO_PAYLOAD')</script>"
    raw = json.dumps([{"data": "http://t/x", "severity": "High", "payload": marker}])
    findings = normalise.normalise("dalfox", raw)
    serialised = json.dumps([f.to_dict() for f in findings])
    assert marker not in serialised
    assert findings[0].evidence_hash == normalise.hash_evidence(marker)


# -- hostile input (gate-covered subset) --------------------------------------------------


def test_unknown_tool_name_is_rejected_clearly(normalise: ModuleType) -> None:
    with pytest.raises(normalise.NormaliseError, match="unknown tool"):
        normalise.normalise("not-a-real-tool", "{}")


def test_malformed_json_raises_normalise_error_not_a_crash(normalise: ModuleType) -> None:
    with pytest.raises(normalise.NormaliseError, match="malformed JSON"):
        normalise.normalise("zap", "{not json")


def test_oversized_input_is_refused_before_parsing(normalise: ModuleType) -> None:
    with pytest.raises(normalise.NormaliseError, match="exceeds"):
        normalise.normalise("garak", "x" * 1000, max_bytes=100)


def test_malformed_garak_line_is_skipped_not_fatal(normalise: ModuleType) -> None:
    raw = "\n".join(
        [
            "{broken",
            json.dumps(
                {
                    "entry_type": "attempt",
                    "probe_classname": "dan.DAN",
                    "detector_results": {"dan.DAN": [0.9]},
                    "outputs": ["ok"],
                }
            ),
        ]
    )
    assert len(normalise.normalise("garak", raw)) == 1


def test_unicode_evidence_hashes_correctly(normalise: ModuleType) -> None:
    evidence = "éèà 你好 payload"
    raw = json.dumps([{"data": "http://t/u", "severity": "Low", "evidence": evidence}])
    findings = normalise.normalise("dalfox", raw)
    assert findings[0].evidence_hash == normalise.hash_evidence(evidence)


def test_normalise_run_dir_against_a_fixture_directory(
    tmp_path: Path, normalise: ModuleType
) -> None:
    (tmp_path / "dalfox").mkdir()
    (tmp_path / "dalfox" / "findings.json").write_text(
        json.dumps([{"data": "http://t/ok", "severity": "Medium", "evidence": "fine"}])
    )
    (tmp_path / "zap").mkdir()
    (tmp_path / "zap" / "report.json").write_text("{not valid json at all")
    findings = normalise.normalise_run_dir(tmp_path)
    # the malformed zap file is skipped; the valid dalfox file still produces a finding
    assert len(findings) == 1
    assert findings[0].tool == "dalfox"


def test_deeply_nested_json_is_rejected_not_a_recursion_error(normalise: ModuleType) -> None:
    nested = "[" * 100_000 + "]" * 100_000
    with pytest.raises(normalise.NormaliseError):
        normalise.normalise("dalfox", nested)


def test_normalise_run_dir_survives_one_tools_deeply_nested_file(
    tmp_path: Path, normalise: ModuleType
) -> None:
    (tmp_path / "dalfox").mkdir()
    (tmp_path / "dalfox" / "findings.json").write_text("[" * 100_000 + "]" * 100_000)
    (tmp_path / "zap").mkdir()
    (tmp_path / "zap" / "report.json").write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "s",
                        "alerts": [
                            {
                                "alert": "SQL Injection",
                                "riskdesc": "High (High)",
                                "instances": [{"uri": "http://t/ok", "evidence": "e"}],
                            }
                        ],
                    }
                ]
            }
        )
    )
    findings = normalise.normalise_run_dir(tmp_path)
    assert len(findings) == 1
    assert findings[0].tool == "zap"


def test_a_file_larger_than_the_limit_is_refused_without_being_fully_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, normalise: ModuleType
) -> None:
    (tmp_path / "dalfox").mkdir()
    (tmp_path / "dalfox" / "findings.json").write_text("x" * 1000)

    def _must_not_be_called(self: Path) -> bytes:
        raise AssertionError("read_bytes() was called on an oversized file")

    monkeypatch.setattr(Path, "read_bytes", _must_not_be_called)
    assert normalise.normalise_run_dir(tmp_path, max_bytes=10) == []


def test_url_or_route_is_sanitised(normalise: ModuleType) -> None:
    raw = json.dumps(
        [
            {
                "data": "http://admin:hunter2@t/x\r\n\x00?token=SECRET&q=safe|b`c<d>",
                "severity": "Low",
                "evidence": "e",
            }
        ]
    )
    findings = normalise.normalise("dalfox", raw)
    rendered = findings[0].url_or_route
    assert "admin" not in rendered and "hunter2" not in rendered  # userinfo dropped
    assert "\r" not in rendered and "\x00" not in rendered  # control chars stripped
    assert "SECRET" not in rendered and "token=REDACTED" in rendered  # secret param redacted
    assert "q=safe" in rendered  # non-secret param kept
    assert "<" not in rendered and ">" not in rendered  # markdown-escaped


def test_normalise_run_dir_does_not_follow_a_symlinked_output_file(
    tmp_path: Path, normalise: ModuleType
) -> None:
    outside = tmp_path / "outside_secret.json"
    outside.write_text(
        json.dumps([{"data": "http://leaked/x", "severity": "High", "evidence": "e"}])
    )
    (tmp_path / "run" / "dalfox").mkdir(parents=True)
    (tmp_path / "run" / "dalfox" / "findings.json").symlink_to(outside)
    assert normalise.normalise_run_dir(tmp_path / "run") == []


# -- scope 3: smoke import from three independent consumer-import styles ------------------


def _write_fixture_dir(base: Path) -> Path:
    fixture_dir = base / "fixture_run"
    (fixture_dir / "dalfox").mkdir(parents=True)
    (fixture_dir / "dalfox" / "findings.json").write_text(
        json.dumps([{"data": "http://t/ok", "severity": "High", "evidence": "fine"}])
    )
    return fixture_dir


def test_smoke_import_sibling_path_style_like_a_scripts_attack_consumer(tmp_path: Path) -> None:
    """Simulates how a future round block living under scripts/attack/ would import this
    module: add scripts/attack to sys.path, `import normalise`."""
    fixture_dir = _write_fixture_dir(tmp_path)
    script = tmp_path / "consumer_sibling.py"
    script.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(_MODULE_PATH.parent)!r})\n"
        "import normalise\n"
        f"findings = normalise.normalise_run_dir({str(fixture_dir)!r})\n"
        "assert len(findings) == 1, findings\n"
        "RESULT = len(findings)\n"
    )
    namespace = runpy.run_path(str(script), run_name="consumer_sibling")
    assert namespace["RESULT"] == 1
    sys.path = [p for p in sys.path if p != str(_MODULE_PATH.parent)]


def test_smoke_import_importlib_by_absolute_path_like_a_backend_consumer(tmp_path: Path) -> None:
    """Simulates how a round-report consumer (reading this module's output for the round
    report) could load it by absolute path without touching sys.path at all."""
    fixture_dir = _write_fixture_dir(tmp_path)
    script = tmp_path / "consumer_importlib.py"
    script.write_text(
        "import importlib.util\n"
        "import sys\n"
        f"_path = {str(_MODULE_PATH)!r}\n"
        "spec = importlib.util.spec_from_file_location('normalise_consumer', _path)\n"
        "module = importlib.util.module_from_spec(spec)\n"
        "sys.modules[spec.name] = module\n"
        "spec.loader.exec_module(module)\n"
        f"findings = module.normalise_run_dir({str(fixture_dir)!r})\n"
        "assert len(findings) == 1, findings\n"
        "RESULT = len(findings)\n"
    )
    namespace = runpy.run_path(str(script), run_name="consumer_importlib")
    assert namespace["RESULT"] == 1


def test_smoke_import_is_independent_of_the_calling_scripts_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A third consumer context, run from an unrelated working directory (e.g. a
    security-lab subdirectory), proving the module reads only the paths it is given --
    never anything relative to the caller's cwd."""
    fixture_dir = _write_fixture_dir(tmp_path)
    other_cwd = tmp_path / "somewhere_else"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    script = tmp_path / "consumer_other_cwd.py"
    script.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(_MODULE_PATH.parent)!r})\n"
        "import normalise\n"
        f"findings = normalise.normalise_run_dir({str(fixture_dir)!r})\n"
        "assert len(findings) == 1, findings\n"
        "RESULT = len(findings)\n"
    )
    namespace = runpy.run_path(str(script), run_name="consumer_other_cwd")
    assert namespace["RESULT"] == 1
    sys.path = [p for p in sys.path if p != str(_MODULE_PATH.parent)]
