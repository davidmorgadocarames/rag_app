"""``scripts/attack/catalogue_runner.py`` -- the catalogue runner's own gate ("pytest, dry
run").

Loaded here as a plain Python module (never spawned as a subprocess by this test file) so the
whole suite stays "unit tests with fakes only": every scenario, every script path and every
``subprocess.run`` call is a fake constructed in the test itself. No real file under
``scripts/attack/`` is ever executed, and no network/Docker call happens.

Lives under ``backend/tests`` (not ``scripts/attack/tests``) because the gate's pytest step
only runs ``backend/tests`` (``backend/pyproject.toml``'s ``testpaths``); ``scripts/attack/
tests`` is not wired into the gate at all.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "attack" / "catalogue_runner.py"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("catalogue_runner_under_test", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def runner() -> ModuleType:
    return _load_module()


def test_missing_script_is_recorded_not_implemented(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    scenario = {"id": "FAKE-MISSING", "script": "scripts/attack/scenarios/does_not_exist.sh"}
    step = runner.run_scenario(tmp_path, tmp_path, scenario, target=None)
    assert step["status"] == "not_implemented"
    assert step["returncode"] is None
    assert calls == []  # never spawned anything -- "not yet implemented" is not a crash


def test_existing_fake_script_is_recorded_ran(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenarios_dir = tmp_path / "scripts" / "attack" / "scenarios"
    scenarios_dir.mkdir(parents=True)
    fake_script = scenarios_dir / "fake_scenario.sh"
    fake_script.write_text("#!/usr/bin/env bash\necho fake\n", encoding="utf-8")
    fake_script.chmod(0o755)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    scenario = {"id": "FAKE-RAN", "script": "scripts/attack/scenarios/fake_scenario.sh"}
    step = runner.run_scenario(tmp_path, tmp_path, scenario, target="http://localhost:3000/")
    assert step["status"] == "ran"
    assert step["returncode"] == 0
    assert calls == [[str(fake_script), "http://localhost:3000/"]]


def test_a_failed_step_is_recorded_with_its_returncode(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenarios_dir = tmp_path / "scripts" / "attack" / "scenarios"
    scenarios_dir.mkdir(parents=True)
    fake_script = scenarios_dir / "fails.sh"
    fake_script.write_text("#!/usr/bin/env bash\nexit 7\n", encoding="utf-8")
    fake_script.chmod(0o755)
    monkeypatch.setattr(
        runner.subprocess, "run", lambda args, **kw: subprocess.CompletedProcess(args, 7)
    )
    scenario = {"id": "FAKE-FAILS", "script": "scripts/attack/scenarios/fails.sh"}
    step = runner.run_scenario(tmp_path, tmp_path, scenario, target="http://localhost:3000/")
    assert step["status"] == "ran"
    assert step["returncode"] == 7


def test_run_campaign_exits_non_zero_when_a_step_that_ran_failed(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenarios_dir = tmp_path / "scripts" / "attack" / "scenarios"
    scenarios_dir.mkdir(parents=True)
    (scenarios_dir / "fails.sh").write_text("#!/usr/bin/env bash\nexit 7\n", encoding="utf-8")
    (scenarios_dir / "fails.sh").chmod(0o755)
    monkeypatch.setattr(
        runner.subprocess, "run", lambda args, **kw: subprocess.CompletedProcess(args, 7)
    )
    scenarios = {"A": {"id": "A", "script": "scripts/attack/scenarios/fails.sh"}}
    run_dir = tmp_path / "run"
    log_path = run_dir / "catalogue_run.jsonl"
    exit_code = runner.run_campaign(
        tmp_path, scenarios, ["A"], run_dir, "http://localhost:3000/", log_path
    )
    assert exit_code == 3
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert lines[0]["returncode"] == 7


def test_run_campaign_logs_start_time_for_every_step_in_order(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        runner.subprocess, "run", lambda args, **kw: subprocess.CompletedProcess(args, 0)
    )
    scenarios = {
        "A": {"id": "A", "script": "missing_a.sh"},
        "B": {"id": "B", "script": "missing_b.sh"},
    }
    run_dir = tmp_path / "run"
    log_path = run_dir / "catalogue_run.jsonl"
    exit_code = runner.run_campaign(tmp_path, scenarios, ["A", "B"], run_dir, None, log_path)
    assert exit_code == 0
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [entry["scenario_id"] for entry in lines] == ["A", "B"]
    # a later purple-matrix generator can consume this in file order -- every entry has a
    # start_time and they are non-decreasing.
    assert all("start_time" in entry for entry in lines)
    assert lines[0]["start_time"] <= lines[1]["start_time"]


def test_run_campaign_stops_at_an_existing_kill_switch_file(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    scenarios = {"A": {"id": "A", "script": "missing_a.sh"}}
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "KILL").touch()
    log_path = run_dir / "catalogue_run.jsonl"
    exit_code = runner.run_campaign(tmp_path, scenarios, ["A"], run_dir, None, log_path)
    assert exit_code == 1
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert lines[0]["status"] == "skipped_kill_switch"
    assert calls == []  # the kill switch stopped the run before any script was attempted


@pytest.mark.parametrize(
    "script_rel",
    [
        "../outside_scenarios.sh",  # traversal out of scripts/attack/scenarios/
        "/etc/passwd",  # absolute path escape
    ],
)
def test_a_script_path_outside_scenarios_dir_is_refused(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script_rel: str
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    scenario = {"id": "FAKE-ESCAPE", "script": script_rel}
    step = runner.run_scenario(tmp_path, tmp_path, scenario, target=None)
    assert step["status"] == "refused_path"
    assert step["returncode"] is None
    assert calls == []  # never spawned anything outside scripts/attack/scenarios/


def test_main_exits_2_on_a_refused_target_matching_the_docstring(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalogue = tmp_path / "catalogue.yaml"
    catalogue.write_text("scenarios:\n  - id: KNOWN\n    script: missing.sh\n", encoding="utf-8")
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: subprocess.CompletedProcess(args, 1, stdout="", stderr="refused"),
    )
    argv = [
        "--root",
        str(tmp_path),
        "--catalogue",
        str(catalogue),
        "--results-dir",
        str(tmp_path / "results"),
        "--run-id",
        "r1",
        "--target",
        "https://example.com/",
        "KNOWN",
    ]
    with pytest.raises(SystemExit) as exc_info:
        runner.main(argv)
    assert exc_info.value.code == 2


def test_main_requires_target_when_a_requested_scenarios_script_exists(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scenarios_dir = tmp_path / "scripts" / "attack" / "scenarios"
    scenarios_dir.mkdir(parents=True)
    (scenarios_dir / "real.sh").write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
    (scenarios_dir / "real.sh").chmod(0o755)
    catalogue = tmp_path / "catalogue.yaml"
    catalogue.write_text(
        "scenarios:\n  - id: REAL\n    script: scripts/attack/scenarios/real.sh\n",
        encoding="utf-8",
    )
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    argv = [
        "--root",
        str(tmp_path),
        "--catalogue",
        str(catalogue),
        "--results-dir",
        str(tmp_path / "results"),
        "--run-id",
        "r1",
        "REAL",
    ]
    exit_code = runner.main(argv)
    assert exit_code == 2
    assert calls == []  # refused before anything ran


def test_load_scenarios_reads_the_real_catalogue_without_crashing(runner: ModuleType) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    catalogue_path = repo_root / "docs" / "security" / "SCENARIO_CATALOGUE.yaml"
    scenarios = runner.load_scenarios(catalogue_path)
    assert len(scenarios) >= 50
    assert all("script" in row for row in scenarios.values())


def test_main_rejects_an_unknown_scenario_id_before_running_anything(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalogue = tmp_path / "catalogue.yaml"
    catalogue.write_text("scenarios:\n  - id: KNOWN\n    script: missing.sh\n", encoding="utf-8")
    calls: list[list[str]] = []
    monkeypatch.setattr(
        runner.subprocess,
        "run",
        lambda args, **kw: calls.append(args) or subprocess.CompletedProcess(args, 0),
    )
    argv = [
        "--root",
        str(tmp_path),
        "--catalogue",
        str(catalogue),
        "--results-dir",
        str(tmp_path / "results"),
        "--run-id",
        "r1",
        "UNKNOWN-ID",
    ]
    exit_code = runner.main(argv)
    assert exit_code == 2
    assert calls == []


def test_check_target_in_scope_reuses_the_roe_guard_and_never_bypasses_it(
    runner: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, list[str]] = {}

    def fake_run(args: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
        seen["args"] = args
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="refused by fake guard")

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    with pytest.raises(SystemExit):
        runner.check_target_in_scope(tmp_path, "https://example.com/")
    # the call must shell through attack_roe_guard, never re-implement the pattern list here
    assert any("attack_roe_guard" in str(part) for part in seen["args"])


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
