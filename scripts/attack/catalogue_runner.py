#!/usr/bin/env python3
"""scripts/attack/catalogue_runner.py — runs single or chained scenarios from
``docs/security/SCENARIO_CATALOGUE.yaml``.

This is the harness, not the content: most of the catalogue's 53 scenarios still point at a
placeholder ``script:`` path that does not exist yet (each round that builds a real
per-scenario wrapper fills one in). For a scenario whose script does not exist, the runner
records "not yet implemented" and moves on rather than crashing the whole run or fabricating a
result. Every step (run or not-yet-implemented) gets its start time logged, in the order it
was attempted, so a later purple-matrix generator can consume the log.

RoE: the per-scenario scripts enforce their own target/kill-switch checks once they exist
(the same ``scripts/attack/lib/common.sh`` every wrapper already uses); this runner adds its
own orchestration-level kill-switch check between steps (the per-scenario scripts cannot
provide that yet since most do not exist) and, when a ``--target`` is given, validates it
against the same allow-list by shelling out to ``attack_roe_guard`` instead of duplicating its
pattern list here.

    python scripts/attack/catalogue_runner.py [--root REPO] [--catalogue FILE]
        [--results-dir DIR] [--run-id ID] [--target URL] [SCENARIO_ID ...]

With no scenario ids, every catalogue scenario runs in catalogue order. Exit code: 0 if every
requested id was known, no kill switch stopped the run early and every step that ran exited 0;
1 if the kill switch stopped it; 2 for a usage/lookup error (unknown scenario id, bad target,
or a requested scenario whose script exists but no ``--target`` was given); 3 if the run
completed but at least one step that ran exited non-zero.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CATALOGUE = Path("docs/security/SCENARIO_CATALOGUE.yaml")
_COMMON_SH = Path("scripts/attack/lib/common.sh")
_SCENARIOS_DIR = Path("scripts/attack/scenarios")


def load_scenarios(catalogue_path: Path) -> dict[str, dict[str, Any]]:
    """Every ``scenarios:`` row keyed by its ``id``. Shape validation (required fields,
    OWASP codes, coverage floors) is the ``scenario-catalogue`` gate step's job, already
    enforced separately -- this only needs ``id`` and ``script`` to orchestrate a run."""
    doc = yaml.safe_load(catalogue_path.read_text(encoding="utf-8"))
    scenarios = doc.get("scenarios", []) if isinstance(doc, dict) else []
    return {
        row["id"]: row
        for row in scenarios
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def kill_switch_present(run_dir: Path) -> bool:
    return (run_dir / "KILL").exists()


def check_target_in_scope(root: Path, target: str) -> None:
    """Reuses ``attack_roe_guard`` (scripts/attack/lib/common.sh) instead of a second,
    independently-drifting allow-list written in Python."""
    common_sh = root / _COMMON_SH
    result = subprocess.run(
        ["bash", "-c", f'source "{common_sh}" && attack_roe_guard "$1"', "--", target],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        print(result.stderr.strip() or "catalogue_runner: target refused", file=sys.stderr)
        raise SystemExit(2)


def resolve_scenario_script(root: Path, script_rel: str) -> Path | None:
    """Resolves ``script_rel`` and requires it to sit under ``scripts/attack/scenarios/``
    (``root``-relative). The catalogue's ``script:`` field is data a round can freely edit --
    an absolute path or a ``../`` escape must never let it run something outside that one
    directory. Returns ``None`` (refused) rather than raising so the caller can record the
    refusal per-scenario instead of aborting the whole run."""
    allowed_root = (root / _SCENARIOS_DIR).resolve()
    candidate = (root / script_rel).resolve()
    try:
        candidate.relative_to(allowed_root)
    except ValueError:
        return None
    return candidate


def run_scenario(
    root: Path, run_dir: Path, scenario: dict[str, Any], target: str | None
) -> dict[str, Any]:
    scenario_id = scenario["id"]
    script_rel = scenario.get("script")
    start_time = now_iso()

    if not isinstance(script_rel, str):
        return {
            "scenario_id": scenario_id,
            "start_time": start_time,
            "status": "not_implemented",
            "script": script_rel,
            "returncode": None,
        }

    script_path = resolve_scenario_script(root, script_rel)
    if script_path is None:
        return {
            "scenario_id": scenario_id,
            "start_time": start_time,
            "status": "refused_path",
            "script": script_rel,
            "returncode": None,
        }

    if not script_path.is_file():
        return {
            "scenario_id": scenario_id,
            "start_time": start_time,
            "status": "not_implemented",
            "script": script_rel,
            "returncode": None,
        }

    args = [str(script_path)] + ([target] if target else [])
    completed = subprocess.run(args, cwd=run_dir, check=False)
    return {
        "scenario_id": scenario_id,
        "start_time": start_time,
        "status": "ran",
        "script": script_rel,
        "returncode": completed.returncode,
    }


def run_campaign(
    root: Path,
    scenarios: dict[str, dict[str, Any]],
    scenario_ids: list[str],
    run_dir: Path,
    target: str | None,
    log_path: Path,
) -> int:
    run_dir.mkdir(parents=True, exist_ok=True)
    steps: list[dict[str, Any]] = []
    exit_code = 0
    any_ran_step_failed = False
    with log_path.open("a", encoding="utf-8") as log_file:
        for scenario_id in scenario_ids:
            if kill_switch_present(run_dir):
                stopped = {
                    "scenario_id": scenario_id,
                    "start_time": now_iso(),
                    "status": "skipped_kill_switch",
                    "script": None,
                    "returncode": None,
                }
                steps.append(stopped)
                log_file.write(json.dumps(stopped) + "\n")
                log_file.flush()
                exit_code = 1
                break
            step = run_scenario(root, run_dir, scenarios[scenario_id], target)
            steps.append(step)
            log_file.write(json.dumps(step) + "\n")
            log_file.flush()
            if step["status"] == "ran" and step["returncode"] != 0:
                any_ran_step_failed = True
    for step in steps:
        rc_suffix = f" (rc={step['returncode']})" if step["returncode"] is not None else ""
        print(f"{step['start_time']} {step['scenario_id']}: {step['status']}{rc_suffix}")
    if exit_code == 0 and any_ran_step_failed:
        exit_code = 3
    return exit_code


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=_REPO_ROOT)
    parser.add_argument("--catalogue", type=Path, default=None)
    parser.add_argument("--results-dir", type=Path, default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--target", default=None)
    parser.add_argument("scenario_ids", nargs="*")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    root = args.root.resolve()
    catalogue_path = args.catalogue or (root / _DEFAULT_CATALOGUE)
    scenarios = load_scenarios(catalogue_path)

    requested = args.scenario_ids or list(scenarios.keys())
    unknown = [sid for sid in requested if sid not in scenarios]
    if unknown:
        print(f"catalogue_runner: unknown scenario id(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    if args.target:
        check_target_in_scope(root, args.target)
    else:
        needs_target = [
            sid
            for sid in requested
            if isinstance(scenarios[sid].get("script"), str)
            and (resolved := resolve_scenario_script(root, scenarios[sid]["script"])) is not None
            and resolved.is_file()
        ]
        if needs_target:
            print(
                "catalogue_runner: --target is required to run " f"{', '.join(needs_target)}",
                file=sys.stderr,
            )
            return 2

    results_base = args.results_dir or Path(
        os.environ.get("SECRAG_ATTACK_RESULTS_DIR", str(Path.home() / "secrag-attack-results"))
    )
    run_id = args.run_id or f"catalogue-{now_iso().replace(':', '').replace('+00:00', 'Z')}"
    run_dir = results_base / run_id
    log_path = run_dir / "catalogue_run.jsonl"

    return run_campaign(root, scenarios, requested, run_dir, args.target, log_path)


if __name__ == "__main__":
    raise SystemExit(main())
