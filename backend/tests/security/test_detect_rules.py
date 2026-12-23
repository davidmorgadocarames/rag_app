"""backend/tests/security/test_detect_rules.py — proves the literal done-when of the
detection baseline: one planted event per critical category is found by its own query
(see docs/security/DETECTION.md). Every event here is a fake/planted fixture line, never
real attack traffic (docs/security/PENTEST_ROE.md §1).

Lives under backend/tests/ (collected by the gate and CI's pytest run) rather than next to
the scripts it exercises, so a broken jq filter fails the normal test run instead of only a
manual, uncollected invocation.

Standalone (no rag_app import, no DB, no venv install needed): runs run_detect.sh as a
subprocess against a fixture JSON Lines file, same shape as scripts/attack/tests/
test_wrappers.py already uses for the other wrappers in this directory tree. The target
script is resolved from the repo root, not from this file's own location.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
DETECT_DIR = REPO_ROOT / "scripts" / "attack" / "detect"


def _event(
    event_type: str,
    user_id: str,
    target: str | None,
    result: str = "n/a",
    ip_hmac: str | None = None,
) -> dict:
    return {
        "event_type": event_type,
        "user_id": user_id,
        "target": target,
        "result": result,
        "ip_hmac": ip_hmac,
        "created_at": "2026-01-01T00:00:00Z",
    }


# One noise event plus one distinctly-targeted planted event per category -- a category's
# query must find its own planted target and nothing else's.
FIXTURE_LINES = [
    _event("login_success", "u0", None),
    _event("login_failure", "u1", "planted-auth-bypass", ip_hmac="h1"),
    _event("role_change", "u2", "planted-privilege-escalation"),
    _event("export_downloaded", "u3", "planted-data-exfiltration"),
    _event("rate_limit_block", "u4", "planted-tool-abuse", result="blocked", ip_hmac="h4"),
    _event("session_revoked", "u5", None),
]


@pytest.fixture()
def audit_log(tmp_path: Path) -> Path:
    log_file = tmp_path / "audit_events.jsonl"
    log_file.write_text("\n".join(json.dumps(line) for line in FIXTURE_LINES) + "\n")
    return log_file


def run_category(
    category: str, audit_log: Path, run_id: str, min_count: int | None = None
) -> subprocess.CompletedProcess[str]:
    args = ["./run_detect.sh", category, str(audit_log)]
    if min_count is not None:
        args.append(str(min_count))
    return subprocess.run(
        args,
        cwd=DETECT_DIR,
        env={**os.environ, "RUN_ID": run_id},
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("category", "planted_target"),
    [
        ("auth_bypass", "planted-auth-bypass"),
        ("privilege_escalation", "planted-privilege-escalation"),
        ("data_exfiltration", "planted-data-exfiltration"),
        ("tool_abuse", "planted-tool-abuse"),
    ],
)
def test_category_finds_its_own_planted_event_only(
    category: str, planted_target: str, audit_log: Path, tmp_path: Path
) -> None:
    result = run_category(category, audit_log, run_id=f"test-{tmp_path.name}-{category}")
    assert result.returncode == 0, result.stderr
    matches = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    targets = {m["target"] for m in matches}
    assert planted_target in targets
    other_planted = {
        line["target"]
        for line in FIXTURE_LINES
        if line["target"] is not None and line["target"] != planted_target
    }
    assert not (targets & other_planted)


def test_unknown_category_is_rejected(audit_log: Path, tmp_path: Path) -> None:
    result = run_category("not_a_real_category", audit_log, run_id=f"test-{tmp_path.name}")
    assert result.returncode != 0
    assert "unknown category" in result.stderr


THRESHOLD_FIXTURE_LINES = [
    _event("login_failure", "repeat-offender", "t1"),
    _event("login_failure", "repeat-offender", "t2"),
    _event("login_failure", "repeat-offender", "t3"),
    _event("login_failure", "one-off", "t4"),
]


@pytest.fixture()
def threshold_audit_log(tmp_path: Path) -> Path:
    log_file = tmp_path / "threshold_events.jsonl"
    log_file.write_text("\n".join(json.dumps(line) for line in THRESHOLD_FIXTURE_LINES) + "\n")
    return log_file


def test_min_count_one_keeps_every_match_unchanged(
    threshold_audit_log: Path, tmp_path: Path
) -> None:
    result = run_category(
        "auth_bypass", threshold_audit_log, run_id=f"test-{tmp_path.name}-min1", min_count=1
    )
    assert result.returncode == 0, result.stderr
    matches = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert len(matches) == len(THRESHOLD_FIXTURE_LINES)


def test_min_count_above_one_drops_users_below_the_threshold(
    threshold_audit_log: Path, tmp_path: Path
) -> None:
    result = run_category(
        "auth_bypass", threshold_audit_log, run_id=f"test-{tmp_path.name}-min2", min_count=2
    )
    assert result.returncode == 0, result.stderr
    matches = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    user_ids = {m["user_id"] for m in matches}
    assert user_ids == {"repeat-offender"}
    assert len(matches) == 3


# Three separate login failures with no user_id at all (e.g. an unknown account) -- grouping
# `null == null` together would wrongly treat them as one actor with 3 matches.
NULL_USER_FIXTURE_LINES = [
    _event("login_failure", None, "n1"),
    _event("login_failure", None, "n2"),
    _event("login_failure", None, "n3"),
]


@pytest.fixture()
def null_user_audit_log(tmp_path: Path) -> Path:
    log_file = tmp_path / "null_user_events.jsonl"
    log_file.write_text("\n".join(json.dumps(line) for line in NULL_USER_FIXTURE_LINES) + "\n")
    return log_file


def test_min_count_one_keeps_every_null_user_event_unchanged(
    null_user_audit_log: Path, tmp_path: Path
) -> None:
    result = run_category(
        "auth_bypass", null_user_audit_log, run_id=f"test-{tmp_path.name}-nullmin1", min_count=1
    )
    assert result.returncode == 0, result.stderr
    matches = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert len(matches) == len(NULL_USER_FIXTURE_LINES)


def test_min_count_above_one_never_groups_null_user_events_together(
    null_user_audit_log: Path, tmp_path: Path
) -> None:
    # Each null-user_id event is its own one-item group, so none reaches a threshold of 2 --
    # unlike grouping by the literal value of `.user_id`, which would put all three null
    # events in the same group (length 3 >= 2) and wrongly pass them all through as if they
    # were one actor's repeated attempts.
    result = run_category(
        "auth_bypass", null_user_audit_log, run_id=f"test-{tmp_path.name}-nullmin2", min_count=2
    )
    assert result.returncode == 0, result.stderr
    matches = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    assert matches == []
