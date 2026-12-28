"""backend/tests/test_attack_security_exam_guard.py -- the security-exam skill's own gate
("dry run + shellcheck"), plus its explicit RoE assertions: the skill refuses a target
outside ``secrag-attack``/the RoE Azure list, and refuses an "active" tool argument when the
target is Azure-shaped. Moved here (from scripts/attack/tests/) so it is actually picked up
by the pytest gate step, which only runs backend/tests (backend/pyproject.toml's testpaths).

Runs the real ``.claude/skills/security-exam/guard.sh`` (no tool, no network, no Docker -- it
only pattern-matches a URL string and never invokes anything else).
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

GUARD = Path(__file__).resolve().parents[2] / ".claude" / "skills" / "security-exam" / "guard.sh"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(GUARD), *args], capture_output=True, text=True, timeout=10)


def test_accepts_an_in_scope_target() -> None:
    result = _run("http://secrag-attack-backend:8000/")
    assert result.returncode == 0
    assert "target accepted" in result.stdout


def test_refuses_a_target_outside_secrag_attack_and_the_roe_azure_list() -> None:
    result = _run("https://example.com/")
    assert result.returncode != 0
    assert "docs/security/PENTEST_ROE.md" in result.stderr


@pytest.mark.parametrize("mode_args", [(), ("--active",)])
def test_refuses_an_azure_shaped_target_by_default_and_when_active(
    mode_args: tuple[str, ...],
) -> None:
    result = _run("https://secrag-cae.whatever.azurecontainerapps.io/", *mode_args)
    assert result.returncode != 0
    assert "Azure" in result.stderr


def test_active_azure_refusal_names_the_active_tool_explicitly() -> None:
    result = _run("https://secrag-cae.whatever.azurecontainerapps.io/", "--active")
    assert "refusing an active tool" in result.stderr
