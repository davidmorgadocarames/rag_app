"""Tests for the static-verification sandbox runner service (block 20-C1).

Light, no-docker/no-k8s unit tests: tool command construction and output parsing are exercised
against hand-written, realistic fixtures of each tool's documented JSON format (Bandit, ESLint,
Semgrep CE); the "timeout kills the child" and "missing tool fails closed" behaviours are
exercised with real subprocesses (``sleep``, a missing-binary check) rather than mocks, so they
would fail on a version of the old module that silently swallowed either case. Building/applying
the k8s manifests and the real analyser image are heavy runs deferred to the orchestrator
(``kubeconform``/``kube-linter`` cover the manifests statically in this same block instead).
"""

from __future__ import annotations

import inspect
import json
import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rag_app.codefix import sandbox_service as sbx

# --- output parsing -----------------------------------------------------------------------


def test_parse_bandit_output_maps_fields() -> None:
    raw = json.dumps(
        {
            "results": [
                {
                    "test_id": "B608",
                    "issue_severity": "HIGH",
                    "line_number": 12,
                    "issue_text": "Possible SQL injection",
                }
            ]
        }
    )
    findings = sbx._parse_bandit_output(raw)
    assert len(findings) == 1
    finding = findings[0]
    assert (finding.tool, finding.rule_id, finding.severity, finding.line) == (
        "bandit",
        "B608",
        "high",
        12,
    )


def test_parse_bandit_output_empty_results() -> None:
    assert sbx._parse_bandit_output(json.dumps({"results": []})) == []


def test_parse_eslint_output_maps_severity() -> None:
    raw = json.dumps(
        [
            {
                "filePath": "/tmp/x.js",
                "messages": [
                    {
                        "ruleId": "security/detect-eval-with-expression",
                        "severity": 2,
                        "line": 3,
                        "message": "eval",
                    },
                    {"ruleId": "no-unused-vars", "severity": 1, "line": 7, "message": "unused"},
                ],
            }
        ]
    )
    findings = sbx._parse_eslint_output(raw)
    assert [(f.rule_id, f.severity, f.line) for f in findings] == [
        ("security/detect-eval-with-expression", "high", 3),
        ("no-unused-vars", "medium", 7),
    ]


def test_parse_semgrep_output_maps_severity() -> None:
    raw = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.injection",
                    "start": {"line": 5},
                    "extra": {"severity": "ERROR", "message": "injection risk"},
                }
            ]
        }
    )
    findings = sbx._parse_semgrep_output(raw)
    assert findings[0].severity == "high"
    assert findings[0].rule_id == "python.lang.security.injection"
    assert findings[0].line == 5


# --- run_analysis guard clauses (fail-closed, no tool invoked) -----------------------------


def test_unsupported_language_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(sbx.UnsupportedLanguageError):
        sbx.run_analysis("ruby", "puts 1", workdir=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_empty_snippet_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(sbx.EmptySnippetError):
        sbx.run_analysis("python", "   ", workdir=tmp_path)


def test_oversized_snippet_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(sbx.SnippetTooLargeError):
        sbx.run_analysis("python", "x" * (sbx.MAX_CODE_CHARS + 1), workdir=tmp_path)


# --- subprocess execution: missing tool fails closed, timeout is killed --------------------


def test_missing_tool_fails_closed() -> None:
    spec = sbx.ToolSpec(
        name="definitely-not-a-real-tool",
        build_command=lambda path: ["definitely-not-a-real-tool", str(path)],
        parse_output=lambda stdout: [],
    )
    with pytest.raises(sbx.ToolMissingError):
        sbx._run_tool(spec, Path("/dev/null"))


def test_tool_timeout_overrun_is_killed() -> None:
    # A real subprocess that would otherwise sleep far longer than the timeout -- proves the
    # child is actually killed (fast failure), not merely abandoned (which would hang the test).
    spec = sbx.ToolSpec(
        name="sleepy",
        build_command=lambda path: ["sleep", "30"],
        parse_output=lambda stdout: [],
    )
    started = time.monotonic()
    with pytest.raises(sbx.ToolTimeoutError):
        sbx._run_tool(spec, Path("/dev/null"), timeout=0.3)
    elapsed = time.monotonic() - started
    assert elapsed < 10, f"child was not killed promptly (waited {elapsed:.1f}s)"


def test_tool_timeout_kills_the_whole_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # DA-20-C1 medium finding: a fake tool that backgrounds a grandchild ("sleep 30 &") and then
    # waits on it. A lone proc.kill() on the direct shell process would leave "sleep" running
    # (reparented, not killed) -- os.killpg must reach the whole group. The grandchild's own pid
    # is recorded to a file so the test can check it is actually gone afterwards.
    # RLIMIT_NPROC's headroom (TOOL_MAX_EXTRA_PROCESSES) is relative to this dev UID's existing
    # process count, which churns constantly in a real dev session (other tools/agents running);
    # this test needs one extra fork beyond the direct child (the backgrounded "sleep") on top of
    # whatever is already running, so it raises the headroom for itself rather than racing the
    # production default -- the RLIMIT_NPROC *value* is not what this test is proving, the
    # process-GROUP kill is (see test_tool_timeout_overrun_is_killed for the simple case, and
    # sandbox_service.py's own TOOL_MAX_EXTRA_PROCESSES docstring for why the ceiling is relative
    # at all).
    monkeypatch.setattr(sbx, "TOOL_MAX_EXTRA_PROCESSES", 4096)
    pid_file = tmp_path / "child.pid"
    script = tmp_path / "spawn_child.sh"
    script.write_text(f"#!/bin/sh\nsleep 30 &\necho $! > {pid_file}\nwait\n")
    script.chmod(0o755)
    spec = sbx.ToolSpec(
        name="spawns-a-child",
        build_command=lambda path: [str(script)],
        parse_output=lambda stdout: [],
    )
    with pytest.raises(sbx.ToolTimeoutError):
        sbx._run_tool(spec, Path("/dev/null"), timeout=0.3)
    deadline = time.monotonic() + 5
    child_pid = None
    while time.monotonic() < deadline:
        if pid_file.exists() and pid_file.read_text().strip():
            child_pid = int(pid_file.read_text().strip())
            break
        time.sleep(0.05)
    assert child_pid is not None, "the fake tool never recorded its grandchild's pid"
    # Poll instead of a single fixed-delay check: under machine load, os.killpg's SIGKILL still
    # lands immediately, but the grandchild becomes a ZOMBIE until its new parent (it is
    # reparented to init once the killed shell script exits) gets around to reaping it -- a
    # delay that grows with load and has nothing to do with whether the kill worked. A zombie's
    # pid is not yet freed, so `os.kill(pid, 0)` on it raises nothing (it is still a valid PID
    # until reaped) even though the process is already dead and doing nothing -- checking only
    # ProcessLookupError is what made this flaky. Treat "gone" OR "zombie" as the proof the kill
    # reached the grandchild (a live, still-running process is the only failure case this must
    # still catch); a short fixed wait would just move the flake to a different load level.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            break  # fully gone, possibly already reaped
        try:
            with open(f"/proc/{child_pid}/status", encoding="utf-8") as handle:
                status = handle.read()
        except OSError:
            break  # disappeared between the kill(0) and the /proc read
        if "State:\tZ" in status or "State: Z" in status:
            break  # dead, awaiting reaping by whichever process inherited it -- not running
        time.sleep(0.05)
    else:
        pytest.fail(f"grandchild pid {child_pid} was still running after the timeout+poll window")


def test_tool_nonzero_exit_with_empty_stdout_fails_closed() -> None:
    # DA-20-C1-1 (blocker): a tool that CRASHES (exits with a code outside {0, 1}) with no
    # stdout at all must never be read as "ran fine, zero findings".
    spec = sbx.ToolSpec(
        name="crashes",
        build_command=lambda path: ["python3", "-c", "import sys; sys.exit(2)"],
        parse_output=sbx._parse_bandit_output,
    )
    with pytest.raises(sbx.ToolCrashedError) as exc_info:
        sbx._run_tool(spec, Path("/dev/null"))
    assert exc_info.value.returncode == 2


def test_tool_accepted_nonzero_exit_with_empty_stdout_is_not_a_crash() -> None:
    # Exit code 1 (bandit/semgrep/eslint's "ran fine, findings present" convention) with stdout
    # that happens to be empty is still parsed normally, not treated as a crash.
    spec = sbx.ToolSpec(
        name="findings-only-exit",
        build_command=lambda path: ["python3", "-c", "import sys; sys.exit(1)"],
        parse_output=sbx._parse_bandit_output,
    )
    assert sbx._run_tool(spec, Path("/dev/null")) == []


def test_run_analysis_happy_path_with_a_fake_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_spec = sbx.ToolSpec(
        name="fake-analyser",
        build_command=lambda path: ["python3", "-c", "import sys; print('{\"results\": []}')"],
        parse_output=sbx._parse_bandit_output,
    )
    monkeypatch.setitem(sbx.TOOL_REGISTRY, "python", (fake_spec,))
    response = sbx.run_analysis("python", "print('hello')", workdir=tmp_path)
    assert response.findings == []
    assert response.tools_run == ["fake-analyser"]
    # The snippet file is written and then removed -- nothing left in the scratch dir.
    assert list(tmp_path.iterdir()) == []


def test_run_analysis_cleans_up_even_when_the_tool_errors(tmp_path: Path) -> None:
    # bandit/semgrep/eslint are not installed in this test environment (confirmed: shutil.which
    # returns None for all three) -- this exercises the real fail-closed path, not a mock.
    with pytest.raises(sbx.ToolMissingError):
        sbx.run_analysis("python", "print(1)", workdir=tmp_path)
    assert list(tmp_path.iterdir()) == []


# --- startup security control (never dormant, X13) ------------------------------------------


def test_refuse_root_raises_for_uid_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sbx.os, "getuid", lambda: 0)
    with pytest.raises(RuntimeError):
        sbx._refuse_root()


def test_refuse_root_allows_non_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sbx.os, "getuid", lambda: 10001)
    sbx._refuse_root()  # must not raise


# --- no-egress capability at the source level (defense in depth alongside the NetworkPolicy) ---


def test_module_has_no_egress_capable_imports() -> None:
    # DA-20-C1 low finding: widened past the original 5 tokens so a future edit adding any other
    # network/DB-capable stdlib or third-party import fails this test too, not just the ones the
    # module happened to lack at review time.
    source = inspect.getsource(sbx)
    forbidden = (
        "import httpx",
        "import requests",
        "psycopg",
        "sqlalchemy",
        "import socket",
        "urllib",
        "http.client",
        "ftplib",
        "smtplib",
        "aiohttp",
    )
    hits = [token for token in forbidden if token in source]
    assert hits == [], f"sandbox_service.py must never import a network/DB client: {hits}"


# --- HTTP surface -----------------------------------------------------------------------------


def test_health_endpoint() -> None:
    client = TestClient(sbx.create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_no_interactive_docs_exposed() -> None:
    client = TestClient(sbx.create_app())
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_analyse_endpoint_rejects_unsupported_language() -> None:
    client = TestClient(sbx.create_app())
    response = client.post("/v1/analyse", json={"language": "ruby", "code": "puts 1"})
    assert response.status_code == 422


def test_analyse_endpoint_rejects_oversized_code() -> None:
    client = TestClient(sbx.create_app())
    response = client.post(
        "/v1/analyse", json={"language": "python", "code": "x" * (sbx.MAX_CODE_CHARS + 1)}
    )
    assert response.status_code == 422


def test_analyse_endpoint_fails_closed_when_tool_missing() -> None:
    client = TestClient(sbx.create_app())
    response = client.post("/v1/analyse", json={"language": "python", "code": "print(1)"})
    assert response.status_code == 500
    # The internal error message (which tool, which path) is never echoed to the caller.
    assert "bandit" not in response.json()["detail"]


def test_analyse_endpoint_happy_path(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_spec = sbx.ToolSpec(
        name="fake-analyser",
        build_command=lambda path: ["python3", "-c", "print('{\"results\": []}')"],
        parse_output=sbx._parse_bandit_output,
    )
    monkeypatch.setitem(sbx.TOOL_REGISTRY, "javascript", (fake_spec,))
    client = TestClient(sbx.create_app())
    response = client.post("/v1/analyse", json={"language": "javascript", "code": "let x = 1;"})
    assert response.status_code == 200
    assert response.json() == {"findings": [], "tools_run": ["fake-analyser"]}
