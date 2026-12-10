"""The `secrag/gate-full` commit status (D-2026-09-27-7 b): `scripts/cd/gate_status.sh`'s own
`verify`/`publish` logic.

Extracted from the former `test_cd_pipeline.py` (DEC-098, AZ-freeze-fix, 2026-12-10): that file
also covered `cd.yml`'s own structure and the Azure-only `scripts/cd/{plan,azure_jobs,
resolve_image,health_check,ci_status}.sh`, all removed from `next` (they now live only on the
read-only `azure` branch — see `docs/adr/adr_azure_freeze.md`). `gate_status.sh` itself is NOT
Azure-only: `scripts/gate.sh` calls `scripts/cd/gate_publish.sh` (which calls `gate_status.sh
publish`) after every real `--full` run, on ANY target (local, Kubernetes or Azure) — it is the
general "this exact SHA passed the full gate" proof the DoD and the promotion process rely on,
independent of whether a deploy to Azure ever happens.

`gh` is replaced by a fake that answers per endpoint, so no test talks to GitHub. A route
gives either canned (already filtered) `stdout`, or `json` — a realistic API response to
which the fake applies the script's own `--jq` expression with the real `jq` (DA-C2-2), so
the filters are tested too.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_STATUS = REPO_ROOT / "scripts" / "cd" / "gate_status.sh"
SHA = "a" * 40

needs_tools = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("git") is None, reason="needs bash and git"
)

FAKE_GH = """\
import json, os, subprocess, sys
argv = sys.argv[1:]
args = " ".join(argv)
with open(os.environ["FAKE_GH_LOG"], "a", encoding="utf-8") as log:
    log.write(args + "\\n")
for route in json.load(open(os.environ["FAKE_GH_ROUTES"], encoding="utf-8")):
    if route["match"] in args:
        if "json" in route:
            # Like `gh api --jq`: the expression runs on the response, strings print raw.
            expr = argv[argv.index("--jq") + 1] if "--jq" in argv else "."
            proc = subprocess.run(["jq", "-r", expr], input=json.dumps(route["json"]),
                                  capture_output=True, text=True)
            sys.stdout.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            sys.exit(proc.returncode or route.get("rc", 0))
        sys.stdout.write(route.get("stdout", ""))
        sys.exit(route.get("rc", 0))
sys.exit(1)
"""


def _fake_gh(tmp_path: Path, routes: list[dict[str, object]]) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "fake_gh.py").write_text(FAKE_GH, encoding="utf-8")
    gh = bin_dir / "gh"
    gh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{bin_dir / "fake_gh.py"}" "$@"\n')
    gh.chmod(0o755)
    (tmp_path / "routes.json").write_text(json.dumps(routes), encoding="utf-8")
    return {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_GH_LOG": str(tmp_path / "gh.log"),
        "FAKE_GH_ROUTES": str(tmp_path / "routes.json"),
        "GH_REPO": "owner/repo",
        "GATE_STATUS_POLL_SECONDS": "0",
    }


def _run(script: Path, *args: str, env: dict[str, str], cwd: Path | None = None):
    return subprocess.run(
        ["bash", str(script), *args],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )


@needs_tools
@pytest.mark.parametrize(
    ("latest", "creator", "rc", "expected"),
    [
        ("success owner", "owner", 0, "deploy allowed"),
        ("success owner", "", 0, "deploy allowed"),
        (" ", "owner", 1, "REFUSED — no secrag/gate-full status"),
        ("failure owner", "owner", 1, "REFUSED — secrag/gate-full is 'failure'"),
        ("success github-actions[bot]", "owner", 1, "posted by 'github-actions[bot]'"),
    ],
)
def test_verify(tmp_path: Path, latest: str, creator: str, rc: int, expected: str) -> None:
    env = _fake_gh(tmp_path, [{"match": f"commits/{SHA}/statuses", "stdout": latest + "\n"}])
    args = ["verify", SHA, *(["--creator", creator] if creator else [])]
    proc = _run(GATE_STATUS, *args, env=env)
    assert proc.returncode == rc, proc.stdout + proc.stderr
    assert expected in proc.stdout


@needs_tools
def test_verify_waits_for_a_late_status(tmp_path: Path) -> None:
    """With --wait the check polls: a background publisher may post a little later.

    Deterministic (11a open item / 11b flaky-test fix): GATE_STATUS_FAKE_CLOCK replaces
    real wall-clock sleeping with a fake counter inside gate_status.sh that advances by
    exactly one second per poll (same --wait loop, same deadline arithmetic — only the
    time source differs), so the poll count no longer depends on real scheduling. Before
    this fix the test slept for real (GATE_STATUS_POLL_SECONDS=0.3, --wait 1) and failed
    once on CI under load (fewer than 2 polls completed in the 1 s budget).
    """
    env = _fake_gh(tmp_path, [{"match": "statuses", "stdout": " \n"}])
    proc = _run(
        GATE_STATUS,
        "verify",
        SHA,
        "--wait",
        "2",
        env={**env, "GATE_STATUS_FAKE_CLOCK": "1"},
    )
    assert proc.returncode == 1
    polls = (tmp_path / "gh.log").read_text(encoding="utf-8").count("statuses")
    # Exact and deterministic: fake clock 0,1,2 -> 3 polls before "2 < 2" breaks the loop.
    assert polls == 3


@needs_tools
def test_publish_posts_success_for_the_exact_sha(tmp_path: Path) -> None:
    env = _fake_gh(
        tmp_path,
        [
            {"match": f"-X POST repos/owner/repo/statuses/{SHA}", "rc": 0},
            {"match": f"repos/owner/repo/commits/{SHA}", "rc": 0},
        ],
    )
    proc = _run(GATE_STATUS, "publish", SHA, "--description", "gate PASS in 176s", env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    post = [line for line in (tmp_path / "gh.log").read_text().splitlines() if "-X POST" in line]
    assert len(post) == 1
    assert "state=success" in post[0] and "context=secrag/gate-full" in post[0]
    assert "description=gate PASS in 176s" in post[0]


@needs_tools
def test_publish_reports_a_commit_not_on_github_yet(tmp_path: Path) -> None:
    env = _fake_gh(tmp_path, [{"match": f"commits/{SHA}", "rc": 1}])
    proc = _run(GATE_STATUS, "publish", SHA, env=env)
    assert proc.returncode == 3
    assert "-X POST" not in (tmp_path / "gh.log").read_text()


@needs_tools
@pytest.mark.parametrize("bad", ["abc", "A" * 40, "HEAD"])
def test_only_full_shas_are_accepted(tmp_path: Path, bad: str) -> None:
    proc = _run(GATE_STATUS, "verify", bad, env=_fake_gh(tmp_path, []))
    assert proc.returncode == 2
