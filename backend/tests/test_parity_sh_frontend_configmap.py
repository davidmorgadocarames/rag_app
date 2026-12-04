"""`scripts/gate/parity.sh` [2/3] (DA-X12-intro-1): the settings-matrix check's templates array
must include `deploy/k8s/base/frontend/configmap.yaml`, not just the backend/jobs ConfigMaps --
this file runs the REAL script as a subprocess (same pattern as `test_dormant_check_sh.py`)
against a throwaway temp `REPO_ROOT`, proving a settings-matrix row naming a frontend-only
setting is actually checked against that file: FOUND there -> no FAIL for it; absent
everywhere -> FAIL. (The old code -- the array without the frontend entry -- would report the
"not found" FAIL in BOTH cases; this is the regression this block fixes.)

Steps [1/3] (registry vs the real REGISTRY) and [3/3] (compose/kustomize render, since the temp
root has no real docker-compose.yml/overlay) are expected to report their own, unrelated FAILs
in this throwaway root -- only the [2/3] line about our synthetic setting is asserted on.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "gate" / "parity.sh"
SRC = REPO_ROOT / "backend" / "src"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

_SETTING = "SECRAG_TEST_FRONTEND_ONLY_SETTING"

_DOC = f"""# Deployment targets

## Justified exceptions

| Feature id | Target-only | Justification |
|---|---|---|

## Settings matrix

| Setting | Azure Container Apps | Docker single server | Kubernetes (local) | Why |
|---|---|---|---|---|
| `{_SETTING}` | n/a | n/a | n/a | DA-X12-intro-1 regression fixture: a frontend-only setting. |
"""

_NOT_FOUND_LINE = f"FAIL: settings matrix names '{_SETTING}', not found in any real env template"


def _run(tmp_path: Path, *, present_in_frontend_configmap: bool) -> str:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "DEPLOYMENT_TARGETS.md").write_text(_DOC, encoding="utf-8")
    frontend_dir = tmp_path / "deploy" / "k8s" / "base" / "frontend"
    frontend_dir.mkdir(parents=True)
    key = _SETTING if present_in_frontend_configmap else "OTHER_KEY"
    (frontend_dir / "configmap.yaml").write_text(f'data:\n  {key}: "x"\n', encoding="utf-8")

    env = {
        **os.environ,
        "PY": sys.executable,
        "PYTHONPATH": str(SRC),
        "REPO_ROOT": str(tmp_path),
        "GATE_MODE": "fast",
    }
    result = subprocess.run(
        ["bash", str(SCRIPT)], capture_output=True, text=True, env=env, check=False
    )
    return result.stdout + result.stderr


def test_a_setting_present_only_in_the_frontend_configmap_is_not_reported_missing(
    tmp_path: Path,
) -> None:
    combined = _run(tmp_path, present_in_frontend_configmap=True)
    assert _NOT_FOUND_LINE not in combined, combined


def test_the_same_setting_absent_everywhere_is_still_reported_missing(tmp_path: Path) -> None:
    """Not a vacuous check (mirrors test_parity_registry.py's own "not vacuous" pattern): the
    [2/3] step genuinely fails when the setting is nowhere, including not in the frontend
    ConfigMap -- so the pass above is because the file is read, not because the check never
    fails."""
    combined = _run(tmp_path, present_in_frontend_configmap=False)
    assert _NOT_FOUND_LINE in combined, combined
