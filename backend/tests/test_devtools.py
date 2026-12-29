"""Gate tooling: adr-links, dependency-audit, schema-check, gate-project isolation."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.fernet import Fernet

from rag_app.devtools import (
    adr_links,
    dependency_audit,
    gate_compose,
    private_names,
    schema_check,
    threat_catalogue,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


# --- adr-links ------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_github_slug_matches_github_rules() -> None:
    heading = "7. `containerapp update --set-env-vars` is not reliable for new variables"
    assert adr_links.github_slug(heading) == (
        "7-containerapp-update---set-env-vars-is-not-reliable-for-new-variables"
    )


def test_valid_links_and_anchors_pass(tmp_path: Path) -> None:
    _write(tmp_path / "docs/adr/adr_phase11_stability.md", "# ADR\n\n## Rollback plan\n")
    doc = _write(
        tmp_path / "README.md",
        "See [ADR](docs/adr/adr_phase11_stability.md#rollback-plan), [site](https://x.y),"
        " [self](#intro)\n\n## Intro\n\n`[code](nope.md)`\n\n```\n[fenced](nope.md)\n```\n",
    )
    assert adr_links.check_file(doc) == []


def test_a_broken_link_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _write(tmp_path / "README.md", "[old ADR](docs/adr/0004-azure.md)\n")
    broken = adr_links.check_file(doc)
    assert [b.target for b in broken] == ["docs/adr/0004-azure.md"]
    monkeypatch.delenv("RUNBOOK_PATH", raising=False)
    assert adr_links.main([str(doc)]) == 1


def test_a_missing_anchor_fails(tmp_path: Path) -> None:
    _write(tmp_path / "a.md", "# Title\n")
    doc = _write(tmp_path / "b.md", "[x](a.md#no-such-section)\n")
    assert [b.reason for b in adr_links.check_file(doc)] == ["no such heading anchor"]


def test_runbook_is_checked_when_runbook_path_is_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ok = _write(tmp_path / "ok.md", "# ok\n")
    runbook = _write(tmp_path / "private/RUNBOOK.md", "[env](../.env.example)\n")
    monkeypatch.delenv("RUNBOOK_PATH", raising=False)
    assert adr_links.main([str(ok)]) == 0
    assert "runbook SKIP (RUNBOOK_PATH not set)" in capsys.readouterr().out
    monkeypatch.setenv("RUNBOOK_PATH", str(runbook))
    assert adr_links.main([str(ok)]) == 1


def test_repository_links_resolve() -> None:
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    broken = [
        b for path in adr_links.tracked_markdown(REPO_ROOT) for b in adr_links.check_file(path)
    ]
    assert broken == []


# --- private-names (DEBT-026) ----------------------------------------------------------


def test_a_public_doc_naming_a_private_file_fails(tmp_path: Path) -> None:
    """Reproduces DEBT-026: the pre-fix ADR text would have failed exactly like this."""
    doc = _write(
        tmp_path / "docs/adr/example.md",
        'See PHASE_STATUS "Block D results" and RUNBOOK_AZURE.md §4 for the rest.\n',
    )
    hits = private_names.check_file(doc)
    assert [h.line for h in hits] == [1]
    assert private_names.main([str(doc)]) == 1


def test_a_status_archive_path_fails_even_without_the_bare_word(tmp_path: Path) -> None:
    doc = _write(
        tmp_path / "doc.md", "The verbatim history moved to status/phase-11a.md at phase close.\n"
    )
    assert private_names.check_file(doc) != []


def test_reworded_public_text_passes(tmp_path: Path) -> None:
    """Rewording keeps the reasoning, drops only the private file's literal name (the fix
    applied to docs/adr/adr_phase11_stability.md and docs/DEFINITION_OF_DONE.md)."""
    doc = _write(
        tmp_path / "doc.md",
        "See the internal block-D results notes and the internal Azure runbook §4.\n"
        "Our product roadmap is public; ROADMAP is just a word here.\n",
    )
    assert private_names.check_file(doc) == []


def test_repository_docs_never_name_a_private_file() -> None:
    """Same scan `private_names.main()` runs over every tracked public doc (DEBT-102: the
    38 pre-existing ADR citations of a private planning path were reworded to neutral prose
    and the exact-text grandfather list dropped, so this is now a plain, unconditional scan)."""
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    hits = [
        h
        for path in private_names.tracked_markdown(REPO_ROOT)
        for h in private_names.check_file(path)
    ]
    assert hits == []


def test_repository_source_files_never_use_denylisted_wording() -> None:
    """T15.10.4 fix round 1: the neutrality wording denylist (`private_names.check_wording`,
    see that module for the full word list and rationale) also scans every tracked source
    file, not only Markdown -- confirmed clean end to end over the real repo (own module/own
    test file exempt)."""
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    tracked = (*private_names.tracked_markdown(REPO_ROOT), *private_names.tracked_source(REPO_ROOT))
    hits = [h for path in tracked for h in private_names.check_wording(path)]
    assert hits == []


def test_repository_source_files_never_name_a_private_planning_file() -> None:
    """DEBT-105: the private-name check (`check_file`) also scans every tracked source file,
    not only Markdown -- confirmed clean end to end over the real repo (own module/own test
    files exempt, see `private_names._SOURCE_SELF_EXEMPT`)."""
    if shutil.which("git") is None or not (REPO_ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    tracked = private_names.tracked_source(REPO_ROOT)
    hits = [h for path in tracked for h in private_names.check_file(path)]
    assert hits == []


# --- threat-catalogue (T12.0.5) ---------------------------------------------------------

_CATALOGUE_HEADER = (
    "| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |\n"
    "|---|---|---|---|---|---|---|---|\n"
)


def _catalogue_doc(tmp_path: Path, *rows: str) -> Path:
    body = "# Threat model\n\n<!-- threat-catalogue:begin -->\n\n" + _CATALOGUE_HEADER
    body += "".join(rows)
    body += "\n<!-- threat-catalogue:end -->\n"
    return _write(tmp_path / "THREAT_MODEL.md", body)


def test_extract_rows_reads_a_table_between_the_markers(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low | 15.1 | T15.1.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert [r.entry_id for r in rows] == ["X-1"]
    assert rows[0].status == "planned"
    assert rows[0].phase == "15.1"
    assert rows[0].test_id == "T15.1.1"


def test_rows_outside_the_markers_are_ignored(tmp_path: Path) -> None:
    doc = _write(
        tmp_path / "doc.md",
        "| ID | Entry | Status | Defence difficulty | Attack level | Phase | Test ID | Notes |\n"
        "|---|---|---|---|---|---|---|---|\n"
        "| X-1 | Outside | planned | low | low | 1 | T1 | n/a |\n",
    )
    assert threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc) == []


def test_a_row_with_too_few_cells_is_a_catalogue_problem_not_a_silent_skip(
    tmp_path: Path,
) -> None:
    """DA-12aA-1: a short row used to be dropped with no trace — now it is a row (flagged
    'malformed') that main() fails on, red on the pre-fix code (which returned 0 rows and
    exit 0 for this file)."""
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert len(rows) == 1
    assert rows[0].status == "malformed"
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("malformed row" in str(p) for p in problems)
    assert threat_catalogue.main([str(doc)]) == 1


def test_a_row_with_an_unescaped_pipe_is_a_catalogue_problem(tmp_path: Path) -> None:
    """An un-escaped '|' inside a cell splits it into extra cells — also a column-count
    mismatch against the header, so it must fail rather than be silently absorbed."""
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low | 15.1 | T|15.1.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert len(rows) == 1
    assert rows[0].status == "malformed"
    assert threat_catalogue.main([str(doc)]) == 1


def test_a_row_missing_a_phase_fails(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low |  | T15.1.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("missing phase" in str(p) for p in problems)


def test_a_row_missing_a_test_id_fails(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low | 15.1 |  | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("missing test ID" in str(p) for p in problems)


def test_an_unknown_status_fails(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | someday | low | low | 15.1 | T15.1.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("not one of" in str(p) for p in problems)


def test_a_duplicate_entry_id_fails(tmp_path: Path) -> None:
    """DA-13-F1-1: two different rows both claiming the same ID used to pass silently —
    only phase/test-ID presence and a mitigated row's test were ever checked, never ID
    uniqueness. Reproduces the exact mistake found in THREAT_MODEL.md (a new row copy-
    pasted and renumbered wrong, landing on an ID an existing row already used)."""
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example one | planned | low | low | 15.1 | T15.1.1 | note |\n"
        "| X-1 | Example two, unrelated | planned | low | low | 15.2 | T15.2.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert len(rows) == 2
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("duplicate entry id" in str(p) for p in problems)
    assert threat_catalogue.main([str(doc)]) == 1


def test_two_distinct_entry_ids_never_report_a_duplicate(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example one | planned | low | low | 15.1 | T15.1.1 | note |\n"
        "| X-2 | Example two | planned | low | low | 15.2 | T15.2.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert threat_catalogue.check(tmp_path, rows) == []


def test_a_planned_entry_with_a_future_task_id_passes(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low | 15.1 | T15.1.1 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert threat_catalogue.check(tmp_path, rows) == []


def test_an_accepted_entry_with_a_debt_id_passes(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | accepted | n/a | n/a | accepted | DEBT-020 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert threat_catalogue.check(tmp_path, rows) == []


def test_a_mitigated_entry_pointing_at_a_real_test_passes(tmp_path: Path) -> None:
    _write(tmp_path / "backend/tests/test_example.py", "def test_real_one() -> None:\n    pass\n")
    test_id = "backend/tests/test_example.py::test_real_one"
    doc = _catalogue_doc(
        tmp_path,
        f"| X-1 | Example | mitigated | low | low | 1 | {test_id} | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    assert threat_catalogue.check(tmp_path, rows) == []


def test_a_mitigated_entry_pointing_at_a_missing_test_fails(tmp_path: Path) -> None:
    """A catalogue entry claiming 'mitigated' must point at a test that actually exists —
    this reproduces a catalogue that drifted from a renamed/deleted test (regression guard
    for T12.0.5's Done-when: an entry without a real test fails)."""
    _write(tmp_path / "backend/tests/test_example.py", "def test_real_one() -> None:\n    pass\n")
    test_id = "backend/tests/test_example.py::test_renamed_away"
    doc = _catalogue_doc(
        tmp_path,
        f"| X-1 | Example | mitigated | low | low | 1 | {test_id} | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("does not resolve" in str(p) for p in problems)


def test_a_mitigated_entry_pointing_at_a_non_test_id_fails(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | mitigated | low | low | 1 | T1.2.3 | note |\n",
    )
    rows = threat_catalogue.extract_rows(doc.read_text(encoding="utf-8"), doc)
    problems = threat_catalogue.check(tmp_path, rows)
    assert any("does not resolve" in str(p) for p in problems)


def test_main_fails_without_any_catalogue_rows(tmp_path: Path) -> None:
    doc = _write(tmp_path / "empty.md", "# nothing here\n")
    assert threat_catalogue.main([str(doc)]) == 1


def test_main_passes_on_a_well_formed_catalogue(tmp_path: Path) -> None:
    doc = _catalogue_doc(
        tmp_path,
        "| X-1 | Example | planned | low | low | 15.1 | T15.1.1 | note |\n",
    )
    assert threat_catalogue.main([str(doc)]) == 0


def test_the_repository_catalogue_is_valid() -> None:
    """The real docs/security/THREAT_MODEL.md: every entry well-formed, every mitigated
    entry's test ID resolving to a real test — this is the gate step's own regression test
    against the live catalogue, not just the parser."""
    target = REPO_ROOT / "docs" / "security" / "THREAT_MODEL.md"
    rows = threat_catalogue.extract_rows(target.read_text(encoding="utf-8"), target)
    assert rows, "expected at least one catalogue row in THREAT_MODEL.md"
    assert threat_catalogue.check(REPO_ROOT, rows) == []


# --- dependency-audit -----------------------------------------------------------------

PIP_REPORT = {
    "dependencies": [
        {
            "name": "PyJWT",
            "version": "2.10.1",
            "vulns": [{"id": "PYSEC-2026-120", "aliases": ["GHSA-752w-5fwx-jx9f"]}],
        },
        {"name": "torch", "version": "2.14.0+cpu", "skip_reason": "not on PyPI"},
    ]
}
NPM_REPORT = {
    "vulnerabilities": {
        "next": {"name": "next", "via": ["postcss"]},
        "postcss": {
            "name": "postcss",
            "via": [
                {
                    "source": 1117015,
                    "name": "postcss",
                    "url": "https://github.com/advisories/GHSA-qx2v-qp2m-jg93",
                    "range": "<8.5.10",
                }
            ],
        },
    }
}
EXCEPTIONS = """
[[exception]]
advisory = "GHSA-qx2v-qp2m-jg93"
package = "postcss"
ecosystem = "npm"
reason = "inside next"
severity = "low"
added = 2027-01-15
expires = 2027-06-30

[[exception]]
advisory = "GHSA-752w-5fwx-jx9f"  # alias of PYSEC-2026-120
package = "pyjwt"
ecosystem = "pypi"
reason = "interim"
severity = "medium"
added = 2026-09-01
expires = 2026-10-31
"""


OSV_CLEAN: dict[str, Any] = {"torch": {}}


def _audit(
    tmp_path: Path,
    exceptions: str,
    today: str = "2026-09-27",
    pip_report: dict[str, Any] | None = None,
    osv: dict[str, Any] | None = None,
) -> int:
    (tmp_path / "audit-exceptions.toml").write_text(exceptions, encoding="utf-8")
    pip_json = tmp_path / "pip.json"
    npm_json = tmp_path / "npm.json"
    osv_json = tmp_path / "osv.json"
    pip_json.write_text(json.dumps(pip_report or PIP_REPORT), encoding="utf-8")
    npm_json.write_text(json.dumps(NPM_REPORT), encoding="utf-8")
    osv_json.write_text(json.dumps(OSV_CLEAN if osv is None else osv), encoding="utf-8")
    return dependency_audit.main(
        [
            "--root",
            str(tmp_path),
            "--pip-json",
            str(pip_json),
            "--npm-json",
            str(npm_json),
            "--osv-json",
            str(osv_json),
            "--today",
            today,
        ]
    )


def test_npm_findings_are_advisories_not_dependents() -> None:
    findings = dependency_audit.parse_npm_audit(NPM_REPORT)
    assert [(f.package, f.advisory) for f in findings] == [("postcss", "GHSA-qx2v-qp2m-jg93")]


def test_audit_passes_when_every_finding_is_excepted(tmp_path: Path) -> None:
    assert _audit(tmp_path, EXCEPTIONS) == 0


def test_removing_an_entry_fails(tmp_path: Path) -> None:
    without_postcss = EXCEPTIONS.split("[[exception]]", 2)
    assert _audit(tmp_path, "[[exception]]" + without_postcss[2]) == 1


def test_a_past_expiry_fails(tmp_path: Path) -> None:
    assert _audit(tmp_path, EXCEPTIONS, today="2026-11-01") == 1


def test_an_invalid_entry_fails(tmp_path: Path) -> None:
    broken = EXCEPTIONS.replace('reason = "interim"\n', "")
    assert _audit(tmp_path, broken) == 1


# --- severity-based remediation SLA (ASVS V15.1.1/V15.2.1, DEC-156) -------------------

_CRITICAL_EXCEPTION = """
[[exception]]
advisory = "GHSA-qx2v-qp2m-jg93"
package = "postcss"
ecosystem = "npm"
reason = "critical, long leash"
severity = "critical"
added = {added}
expires = {expires}
"""


_EMPTY_PIP_REPORT: dict[str, Any] = {"dependencies": []}


def test_an_exception_exceeding_its_severity_sla_fails(tmp_path: Path) -> None:
    """DEC-156: critical exceptions may stay open at most 7 days (expires - added); a
    10-day-long critical exception fails the gate even though `expires` is not in the past."""
    too_long = _CRITICAL_EXCEPTION.format(added="2026-09-01", expires="2026-09-11")
    assert _audit(tmp_path, too_long, today="2026-09-05", pip_report=_EMPTY_PIP_REPORT) == 1


def test_an_exception_within_its_severity_sla_passes(tmp_path: Path) -> None:
    within_limit = _CRITICAL_EXCEPTION.format(added="2026-09-01", expires="2026-09-06")
    assert _audit(tmp_path, within_limit, today="2026-09-05", pip_report=_EMPTY_PIP_REPORT) == 0


def test_a_missing_severity_or_added_is_a_load_error(tmp_path: Path) -> None:
    missing_severity = EXCEPTIONS.replace('severity = "low"\n', "")
    assert _audit(tmp_path, missing_severity) == 1
    missing_added = EXCEPTIONS.replace("added = 2027-01-15\n", "")
    assert _audit(tmp_path, missing_added) == 1


def test_an_added_date_after_expires_is_a_load_error(tmp_path: Path) -> None:
    """DA-asvs-supply-sla-1: `added` after `expires` gives a negative (expires - added)
    lifetime, which the SLA check in evaluate() never flags (a negative number is never ">"
    a positive day limit) -- load_exceptions must reject it directly instead."""
    added_after_expires = EXCEPTIONS.replace("added = 2027-01-15\n", "added = 2030-01-01\n")
    entries, errors = dependency_audit.load_exceptions(
        _write(tmp_path / "audit-exceptions.toml", added_after_expires)
    )
    assert len(entries) == 1  # only the valid pyjwt entry parses
    assert errors and "added must not be after expires" in errors[0]
    assert _audit(tmp_path, added_after_expires) == 1


def test_an_invalid_severity_value_is_rejected(tmp_path: Path) -> None:
    bad_severity = EXCEPTIONS.replace('severity = "low"', 'severity = "urgent"')
    entries, errors = dependency_audit.load_exceptions(
        _write(tmp_path / "audit-exceptions.toml", bad_severity)
    )
    assert len(entries) == 1  # only the valid pyjwt entry parses
    assert errors and "severity must be one of" in errors[0]


def test_a_duplicated_entry_is_invalid(tmp_path: Path) -> None:
    duplicated = EXCEPTIONS + "[[exception]]" + EXCEPTIONS.split("[[exception]]", 2)[2]
    entries, errors = dependency_audit.load_exceptions(
        _write(tmp_path / "audit-exceptions.toml", duplicated)
    )
    assert len(entries) == 2
    assert errors and "duplicate" in errors[0]
    assert _audit(tmp_path, duplicated) == 1


def test_a_local_version_is_audited_by_its_base_version_via_osv(tmp_path: Path) -> None:
    vulnerable = {"torch": {"vulns": [{"id": "PYSEC-2099-1", "aliases": ["CVE-2099-1"]}]}}
    assert _audit(tmp_path, EXCEPTIONS, osv=vulnerable) == 1
    excepted = EXCEPTIONS + (
        '\n[[exception]]\nadvisory = "CVE-2099-1"\npackage = "torch"\necosystem = "pypi"\n'
        'reason = "test"\nseverity = "low"\nadded = 2026-12-01\nexpires = 2027-01-01\n'
    )
    assert _audit(tmp_path, excepted, osv=vulnerable) == 0


def test_osv_is_queried_with_the_base_version() -> None:
    calls: list[tuple[str, str]] = []

    def fake(package: str, version: str) -> dict[str, Any]:
        calls.append((package, version))
        return {}

    findings, notes, errors = dependency_audit.audit_skipped([("torch", "2.14.0+cpu")], fake)
    assert calls == [("torch", "2.14.0")]
    assert (findings, errors) == ([], [])
    assert "audited as torch==2.14.0 via OSV" in notes[0]


def test_an_unauditable_package_fails(tmp_path: Path) -> None:
    report = {"dependencies": [{"name": "private-pkg", "version": "1.0", "skip_reason": "x"}]}
    assert _audit(tmp_path, EXCEPTIONS.split("[[exception]]", 2)[0], pip_report=report) == 1


def test_an_osv_failure_fails_the_audit() -> None:
    def broken(package: str, version: str) -> dict[str, Any]:
        raise RuntimeError("OSV query failed")

    _, _, errors = dependency_audit.audit_skipped([("torch", "2.14.0+cpu")], broken)
    assert errors == ["OSV query failed"]


def test_the_jobs_image_lock_is_audited_as_its_own_pip_audit_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """DEBT-009/DEBT-037: the gate's dependency-audit must read BOTH hash-locked lock files
    (the dev venv's and the slim jobs image's) via pip-audit's requirement-file mode (``-r``),
    never the ambient venv -- a package only pinned in requirements-jobs.txt (e.g. the Azure
    Blob client) was previously invisible to the gate (only CI's separate jobs-image job
    audited it), and an orphan package the long-lived venv still has installed could
    previously produce a false-positive finding for something never actually shipped."""
    (tmp_path / "audit-exceptions.toml").write_text(EXCEPTIONS, encoding="utf-8")
    npm_json = _write(tmp_path / "npm.json", json.dumps(NPM_REPORT))
    osv_json = _write(tmp_path / "osv.json", json.dumps(OSV_CLEAN))
    calls: list[Path] = []

    def fake_run_json(cmd: list[str], cwd: Path) -> dict[str, Any]:
        path = Path(cmd[-1])
        calls.append(path)
        assert "--no-deps" in cmd and "--disable-pip" in cmd
        if path.name == "requirements-dev.lock.txt":
            return {"dependencies": [{"name": "alembic", "version": "1.14.0", "vulns": []}]}
        if path.name == "requirements-jobs.txt":
            return {
                "dependencies": [
                    {
                        "name": "azure-storage-blob",
                        "version": "1.0.0",
                        "vulns": [{"id": "GHSA-jobs-only-1", "aliases": []}],
                    }
                ]
            }
        raise AssertionError(f"unexpected pip-audit requirement file: {path}")

    monkeypatch.setattr(dependency_audit, "_run_json", fake_run_json)
    rc = dependency_audit.main(
        [
            "--root",
            str(tmp_path),
            "--npm-json",
            str(npm_json),
            "--osv-json",
            str(osv_json),
        ]
    )
    assert [p.name for p in calls] == ["requirements-dev.lock.txt", "requirements-jobs.txt"]
    assert rc == 1  # azure-storage-blob's finding has no matching exception
    captured = capsys.readouterr()
    assert "azure-storage-blob" in captured.err and "GHSA-jobs-only-1" in captured.err


def test_the_repository_exceptions_file_is_valid() -> None:
    entries, errors = dependency_audit.load_exceptions(REPO_ROOT / "audit-exceptions.toml")
    assert errors == []
    # T15.5.2 (Next 16 upgrade, DEBT-003, 2026-12-03): the postcss npm exceptions this test
    # used to require are gone -- next@16.5.0 bundles a patched postcss internally, closing
    # DEBT-003 (`npm audit` on the full tree now reports 0 vulnerabilities). Any npm entry
    # that shows up later (a future advisory) must still carry a valid ecosystem value.
    npm = [e for e in entries if e.ecosystem == "npm"]
    assert all(e.ecosystem == "npm" for e in npm)
    assert all(e.expires > dt.date(2026, 9, 27) for e in entries)
    # D-6 a1 + a2 (row 37d): these were bumped; no exception may come back for them silently.
    bumped = {"cryptography", "pyjwt", "pytest", "setuptools"}
    bumped |= {"fastapi", "starlette", "sentence-transformers", "transformers"}
    assert not [e for e in entries if e.package.lower() in bumped]
    # Row 37d: no INTERIM entry is left; only PERMANENT ones with a reachability reason.
    assert not [e for e in entries if e.reason.startswith("INTERIM")]
    # DA-B-7: every entry states its class and a reason longer than a boilerplate line.
    python = [e for e in entries if e.ecosystem == "pypi"]
    assert all(e.reason.startswith(("INTERIM", "PERMANENT")) for e in python)
    assert all("reachab" in e.reason.lower() for e in python)


# --- gitleaks custom rules (DEBT-028) --------------------------------------------------

GITLEAKS_CONFIG = tomllib.loads((REPO_ROOT / ".gitleaks.toml").read_text(encoding="utf-8"))


def _gitleaks_rule(rule_id: str) -> re.Pattern[str]:
    (rule,) = (r for r in GITLEAKS_CONFIG["rules"] if r["id"] == rule_id)
    return re.compile(rule["regex"])


def _find_allowlist_entry(regex_fragment: str) -> dict:
    """DEBT-086(1): `.gitleaks.toml` now has many `[[allowlists]]` tables (plural), each
    scoped to its own small set of paths, instead of one global `[allowlist]` table -- finds
    the one whose `regexes` contains `regex_fragment`."""
    for entry in GITLEAKS_CONFIG["allowlists"]:
        if any(regex_fragment in r for r in entry.get("regexes", [])):
            return entry
    raise AssertionError(f"no [[allowlists]] entry has a regex containing {regex_fragment!r}")


def test_no_custom_gitleaks_rule_uses_lookaround() -> None:
    """gitleaks' regexp engine is Go's RE2 (confirmed with a real `gitleaks detect` panic
    while writing the DEBT-028 rules below: "invalid or unsupported Perl syntax: `(?!`") --
    it has no lookahead/lookbehind support at all, unlike Python's `re`. A future edit that
    reaches for `(?!`/`(?=`/`(?<=`/`(?<!` here would pass this file's own tests (Python's
    `re` supports them) but break every real gitleaks run (pre-commit, CI, the pre-push
    hook) the next time anyone runs it -- this guard catches that before it ships."""
    for rule in GITLEAKS_CONFIG["rules"]:
        assert "(?!" not in rule["regex"] and "(?=" not in rule["regex"]
        assert "(?<" not in rule["regex"], rule["id"]


def test_postgres_url_rule_matches_a_real_password_not_the_dev_placeholder() -> None:
    rule = _gitleaks_rule("secrag-postgres-url-with-password")
    real = "postgresql://appuser:Sup3rSecretPW9!@db.example.com:5432/ragdb"
    placeholder = "postgresql://rag:rag@localhost:5432/ragdb"
    assert rule.search(real)
    # The rule itself still matches the dev placeholder (it looks like any other
    # user:pass@host URL) -- it is the allowlist regex "rag:rag@" that suppresses it.
    match = rule.search(placeholder)
    assert match and re.search(r"rag:rag@", match.group(0))
    assert not re.search(r"rag:rag@", real)


def test_data_master_key_rule_matches_a_real_fernet_key_not_the_empty_default() -> None:
    rule = _gitleaks_rule("secrag-data-master-key")
    real_key = Fernet.generate_key().decode()
    assert rule.search(f"DATA_MASTER_KEY={real_key}")
    assert not rule.search("DATA_MASTER_KEY=")  # .env.example's documented empty default


def test_jwt_secret_rule_matches_a_real_value_not_the_live_min_length_setting() -> None:
    rule = _gitleaks_rule("secrag-jwt-secret")
    assert rule.search("JWT_SECRET=aVeryLongRandomSecretValue1234567890")
    # JWT_SECRET itself was removed in T15.2.5; JWT_SECRET_MIN_LENGTH is the still-live
    # setting that must never false-positive just because it shares the "JWT_SECRET" prefix.
    assert not rule.search("JWT_SECRET_MIN_LENGTH=32")


def test_docker_compose_is_no_longer_path_allow_listed_whole() -> None:
    """DEBT-028 (1): only the two dev-placeholder regexes stay allow-listed; the path entry
    that used to exempt the whole file is gone -- docker-compose.yml is never listed in an
    allowlist entry that has no `regexes` (a bare path exemption)."""
    for entry in GITLEAKS_CONFIG["allowlists"]:
        if any("docker-compose" in p for p in entry.get("paths", [])):
            assert entry.get("regexes"), "docker-compose.yml must never be path-exempted whole"
    rag_entry = _find_allowlist_entry("rag:rag@")
    assert any("docker-compose" in p for p in rag_entry["paths"])
    pg_entry = _find_allowlist_entry("POSTGRES_PASSWORD")
    assert any("docker-compose" in p for p in pg_entry["paths"])


def test_fixture_allowlist_entries_are_scoped_per_path_not_global() -> None:
    """Every allowlist entry -- including the SealedSecret ciphertext rule and
    `.env.example`'s own placeholder, neither of which used to be scoped this way -- must
    use `condition = "and"` with a non-empty `paths` OR `commits` list -- the bug this
    guards against is a single global `[allowlist]` table (or a bare whole-file/whole-shape
    entry) whose default "OR" condition, or missing path check, let a `regexes` entry
    through at ANY path in the repo. A `commits`-scoped entry (one historical placeholder-
    credential commit in the key-recovery test file) is scoped even narrower than by path,
    on purpose: it never has to spell out that file's name in this allowlist at all
    (test_key_recovery.py's own `test_gitleaks_allowlist_is_not_widened_for_recovery`
    guards exactly that)."""
    checked = 0
    for entry in GITLEAKS_CONFIG["allowlists"]:
        regexes = entry.get("regexes", [])
        if not regexes:
            continue
        assert entry.get("condition") == "and", entry
        assert entry.get("paths") or entry.get("commits"), entry
        checked += 1
    assert checked >= 10  # sanity: the real fixture entries were actually iterated


# --- sealed-secrets allow-list: path AND value-shape scoped, never one without the other -----


def _pinned_gitleaks_rev() -> str | None:
    """The exact gitleaks version THIS repo pins (`.pre-commit-config.yaml`'s `rev:` for the
    gitleaks repo) -- used by `_find_gitleaks_binary` below to find the matching cached
    build, never a stale cache entry from an unrelated project/past revision."""
    config = (REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    match = re.search(r"repo:\s*https://github\.com/gitleaks/gitleaks\s*\n\s*rev:\s*(\S+)", config)
    return match.group(1) if match else None


def _find_gitleaks_binary() -> Path | None:
    """Locate the real `gitleaks` binary pre-commit already built from `.pre-commit-config.yaml`
    (the golang hook) for THIS machine -- it is never on PATH and never installed system-wide.
    DEBT-086(1) fix round: a developer machine can carry MULTIPLE pre-commit-built gitleaks
    caches from other projects/past revisions -- globbing and picking the alphabetically-first
    one is non-deterministic and can silently run the WRONG gitleaks version (confirmed live:
    one machine's cache held v8.21.2/v8.24.3/v8.30.1 side by side; the old glob picked v8.24.3
    even though this repo pins v8.30.1, and that older build's default ruleset flagged the
    real `encryptedData` ciphertext this project's own value-shape allow-list regex is
    supposed to suppress -- a false failure that had nothing to do with this repo's config).
    Queries pre-commit's own `db.db` (repo, rev) -> cache-path mapping for the EXACT pinned
    rev instead. CI's "Backend" job (this test file's own job) never builds it, only the
    separate gitleaks-action job does (see `.github/workflows/ci.yml`'s `gitleaks` job) -- same
    `needs_tools`/`_node_meets_floor` pattern as `test_gate_script.py`: skip cleanly where an
    optional heavy tool is absent, never weaken the assertion when it is present."""
    found = shutil.which("gitleaks")
    if found:
        return Path(found)
    rev = _pinned_gitleaks_rev()
    db_path = Path.home() / ".cache" / "pre-commit" / "db.db"
    if rev and db_path.is_file():
        row = None
        try:
            con = sqlite3.connect(str(db_path))
            try:
                row = con.execute(
                    "SELECT path FROM repos WHERE repo = ? AND ref = ?",
                    ("https://github.com/gitleaks/gitleaks", rev),
                ).fetchone()
            finally:
                con.close()
        except sqlite3.Error:
            row = None
        if row:
            candidate = Path(row[0]) / "golangenv-default" / "bin" / "gitleaks"
            if candidate.is_file():
                return candidate
    # Fallback (pre-commit's db schema changed, or the exact pin was never built locally):
    # the most RECENTLY built cache entry is a better guess than an alphabetically-sorted one.
    candidates = [
        c
        for c in Path.home().glob(".cache/pre-commit/repo*/golangenv-default/bin/gitleaks")
        if c.is_file()
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda c: c.stat().st_mtime)


needs_gitleaks_binary = pytest.mark.skipif(
    _find_gitleaks_binary() is None,
    reason="real gitleaks binary not built locally (pre-commit golang cache) in this job",
)


@needs_gitleaks_binary
def test_find_gitleaks_binary_picks_the_rev_this_repo_actually_pins() -> None:
    """DEBT-086(1) fix round: with several pre-commit-built gitleaks caches on the SAME
    machine (confirmed live: v8.21.2/v8.24.3/v8.30.1 side by side), the chosen binary's own
    `--version`-independent fingerprint (its cache path) must come from pre-commit's `db.db`
    lookup for the exact pinned rev -- never an alphabetically-first glob match, which this
    machine's real cache layout proves picks the WRONG one."""
    rev = _pinned_gitleaks_rev()
    assert rev, "could not read the pinned gitleaks rev from .pre-commit-config.yaml"
    db_path = Path.home() / ".cache" / "pre-commit" / "db.db"
    if not db_path.is_file():
        pytest.skip("pre-commit's db.db does not exist in this job")
    con = sqlite3.connect(str(db_path))
    try:
        row = con.execute(
            "SELECT path FROM repos WHERE repo = ? AND ref = ?",
            ("https://github.com/gitleaks/gitleaks", rev),
        ).fetchone()
    finally:
        con.close()
    if row is None:
        pytest.skip(f"gitleaks {rev} was never built locally by pre-commit in this job")
    expected = Path(row[0]) / "golangenv-default" / "bin" / "gitleaks"
    assert _find_gitleaks_binary() == expected


def _ci_gitleaks_pinned_version() -> str | None:
    """The gitleaks release CI's own `gitleaks` job (`.github/workflows/ci.yml`) downloads
    and runs -- F109: gitleaks/gitleaks-action@v3 is a self-contained compiled bundle with
    no input to pin its OWN internal gitleaks binary (confirmed: its action.yml has no
    version input), so it silently ran whatever version ships inside it (v8.24.3) while
    this repo's `.gitleaks.toml` uses a TOML schema (global `[[allowlists]]`, plural,
    DEBT-086(1)) that version's config parser drops entirely -- every allow-listed fixture
    literal was flagged as a leak (CI run 49725259838). The job now downloads+verifies the
    SAME release `.pre-commit-config.yaml` pins instead of trusting the action's bundled
    binary; this reads the `GITLEAKS_VERSION` env var it pins."""
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job_match = re.search(r"\n  gitleaks:\n(.*?)(?=\n  \S)", workflow, re.DOTALL)
    if not job_match:
        return None
    version_match = re.search(r'GITLEAKS_VERSION:\s*"([^"]+)"', job_match.group(1))
    return version_match.group(1) if version_match else None


def test_ci_gitleaks_job_pins_the_same_gitleaks_version_as_pre_commit() -> None:
    """F109 (recurrence count 2, escalated): local pre-commit's gitleaks hook and CI's
    `gitleaks` job must run the IDENTICAL gitleaks release, or a config feature the newer
    one understands (here: global `[[allowlists]]`, DEBT-086(1)) can silently no-op on the
    older one and flag an allow-listed dev placeholder as a real leak -- passing locally,
    failing only in CI. Fails on the pre-fix CI workflow (gitleaks-action@v3 pins nothing
    at all, so `_ci_gitleaks_pinned_version()` returns None here) and would also fail the
    moment someone bumps one pin without the other."""
    pinned_rev = _pinned_gitleaks_rev()
    assert pinned_rev, "could not read the pinned gitleaks rev from .pre-commit-config.yaml"
    ci_version = _ci_gitleaks_pinned_version()
    assert (
        ci_version
    ), "could not read GITLEAKS_VERSION from .github/workflows/ci.yml's gitleaks job"
    assert f"v{ci_version}" == pinned_rev, (
        f"CI pins gitleaks v{ci_version} but .pre-commit-config.yaml pins {pinned_rev} -- "
        "bump both together (F109)"
    )


SEALED_SECRETS_MANIFEST = (
    REPO_ROOT / "deploy" / "k8s" / "overlays" / "local" / "sealed-secrets.yaml"
)


def _sealed_secrets_line_shape_regex() -> re.Pattern[str]:
    entry = _find_allowlist_entry("{300,}")
    (pattern,) = (r for r in entry["regexes"] if "{300,}" in r)
    return re.compile(pattern)


def test_sealed_secrets_allowlist_is_scoped_to_the_real_manifest_paths() -> None:
    """The SealedSecret ciphertext allow-list is scoped by BOTH path (only the two real
    manifests -- `local` and `local-live`, never any other file) AND line shape (an
    `Ag`-prefixed 300+ char base64 run) -- a long base64 run anywhere else in the repo, or a
    non-`Ag`-prefixed value in either of these two files, is never exempted. Fails on a config
    that allow-lists the shape at any path (the previous design here), the whole file
    regardless of content, or a wildcard that would broaden the scope beyond these two exact
    manifests."""
    entry = _find_allowlist_entry("{300,}")
    assert entry.get("condition") == "and", entry
    assert entry.get("paths"), entry
    assert all("sealed-secret" in p for p in entry["paths"])
    assert any("local-live" in p for p in entry["paths"]), entry
    assert any("local-live" not in p and "local" in p for p in entry["paths"]), entry
    assert len(entry["paths"]) == 2, entry
    rule = _sealed_secrets_line_shape_regex()
    assert not rule.search("not_a_key: " + "A" * 400)  # no Ag prefix -> never allowed
    assert rule.search("some_key: Ag" + "A" * 400)


def test_sealed_secrets_allowlist_regex_matches_every_real_ciphertext_value() -> None:
    """The line-shape regex allow-lists exactly what the manifest actually carries: every
    live `encryptedData` ciphertext value, each rendered as gitleaks would see it on its own
    source line (`key: value`)."""
    rule = _sealed_secrets_line_shape_regex()
    manifest = SEALED_SECRETS_MANIFEST.read_text(encoding="utf-8")
    pairs = [
        (k, v)
        for doc in yaml.safe_load_all(manifest)
        if doc
        for k, v in doc.get("spec", {}).get("encryptedData", {}).items()
    ]
    assert len(pairs) >= 10  # sanity: the manifest's SealedSecrets were actually parsed
    assert all(rule.search(f"{k}: {v}") for k, v in pairs)


def test_sealed_secrets_allowlist_regex_does_not_match_a_real_secret_shape() -> None:
    """The line-shape regex must never accidentally allow-list a real secret this repo's
    own rules/fixtures produce -- all far shorter than the 300-char floor, and none
    `Ag`-prefixed."""
    rule = _sealed_secrets_line_shape_regex()
    assert not rule.search("DB_PASSWORD: Sup3rSecretPW9!@db.example.com")
    assert not rule.search("JWT_SECRET: aVeryLongRandomSecretValue1234567890")
    assert not rule.search(f"DATA_MASTER_KEY: {Fernet.generate_key().decode()}")


def _run_gitleaks_git(repo_dir: Path, report_path: Path) -> list[dict[str, Any]]:
    """Commits whatever is already written under `repo_dir` into a throwaway git repo and
    scans it with the REAL gitleaks binary's `git` subcommand -- the same subcommand
    `.pre-commit-config.yaml`'s `gitleaks`/`gitleaks-history` hooks run (`gitleaks git
    --pre-commit --staged` / `gitleaks git ... .`), never `gitleaks dir`: path-scoped
    allowlist entries are matched against the path git itself reports for each change,
    which only the `git` subcommand reproduces faithfully."""
    gitleaks = _find_gitleaks_binary()
    assert gitleaks is not None
    git_env = ["-c", "user.email=gitleaks-test@example.com", "-c", "user.name=gitleaks-test"]
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True, capture_output=True, text=True)
    subprocess.run(
        ["git", *git_env, "add", "-A"], cwd=repo_dir, check=True, capture_output=True, text=True
    )
    subprocess.run(
        ["git", *git_env, "commit", "-q", "-m", "test fixture"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            str(gitleaks),
            "git",
            "--no-banner",
            ".",
            "--config",
            str(REPO_ROOT / ".gitleaks.toml"),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
        ],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []


def _deterministic_high_entropy_blob(label: str, nbytes: int) -> str:
    """A fixed (never random) base64 value, long/high-entropy enough to represent a pasted
    secret, built from a hash of `label` rather than `os.urandom` -- a random draw made these
    detection tests genuinely flaky: gitleaks' own default `generic-api-key` rule suppresses a
    match whose captured value happens to CONTAIN one of ~1450 common-word "stopwords" (noise
    reduction against English text that merely looks key-like), and a long enough random base64
    string has a real, measured chance (about 10% at 320 chars, about 40% at 2000 chars -- the
    longer the blob, the more chances for a coincidental hit) of containing one by pure luck.
    `label` was chosen, once, by checking the derived value offline against that same stopword
    list; it is not itself secret-shaped so it never trips gitleaks scanning this source file."""
    raw = b""
    counter = 1
    while len(raw) < nbytes:
        raw += hashlib.sha256(f"{label}{counter}".encode()).digest()
        counter += 1
    return base64.b64encode(raw[:nbytes]).decode()


def _deterministic_fernet_key(label: str) -> str:
    """A fixed, structurally valid Fernet key (32 raw bytes, urlsafe-base64, same shape
    `Fernet.generate_key()` produces) derived from a hash of `label` instead of `os.urandom` --
    `Fernet.generate_key()` is as flaky here as the base64 blobs above, for the same reason
    (see `_deterministic_high_entropy_blob`). `label` was checked offline the same way."""
    raw = hashlib.sha256(label.encode()).digest()
    return base64.urlsafe_b64encode(raw).decode()


@needs_gitleaks_binary
def test_gitleaks_still_catches_a_real_secret_pasted_outside_encrypted_data(
    tmp_path: Path,
) -> None:
    """A real-looking secret placed in a sealed-secret file OUTSIDE `encryptedData` is still
    detected -- run the REAL gitleaks binary against the project's real `.gitleaks.toml`,
    the way `scripts/gate.sh`'s `step_gitleaks` does. Also proves the real ciphertext values
    already in the manifest are never flagged alongside it."""
    manifest = SEALED_SECRETS_MANIFEST.read_text(encoding="utf-8")
    fresh_key = _deterministic_fernet_key("secrag-fresh-secret-fixture-v1")
    injected = manifest + (
        "\n# test fixture: a real-looking secret that was never run through kubeseal.\n"
        f"DATA_MASTER_KEY={fresh_key}\n"
    )
    repo_dir = tmp_path / "repo"
    manifest_path = repo_dir / "deploy" / "k8s" / "overlays" / "local" / "sealed-secrets.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(injected, encoding="utf-8")
    findings = _run_gitleaks_git(repo_dir, tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert any(fresh_key in s for s in secrets_found), secrets_found
    # None of the real ciphertext values (712-936 chars each, see the ADR) were ever flagged
    # -- only our short injected secret was.
    assert all(len(s) < 300 for s in secrets_found)


@needs_gitleaks_binary
def test_gitleaks_catches_a_base64_blob_in_a_plain_secret_outside_sealed_secrets_yaml(
    tmp_path: Path,
) -> None:
    """A 2 KB base64 TLS key pasted into a plain `kind: Secret` manifest that is NOT the
    one allow-listed sealed-secrets path is still detected -- the allow-list's path scoping
    never reaches an unrelated file."""
    blob = _deterministic_high_entropy_blob("secrag-tls-cert-fixture-v1", 1500)
    target = tmp_path / "repo" / "deploy" / "k8s" / "overlays" / "local" / "tls-cert.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(
        f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls-cert\ndata:\n  tls.key: {blob}\n",
        encoding="utf-8",
    )
    findings = _run_gitleaks_git(target.parents[4], tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert any(blob in s for s in secrets_found), secrets_found


@needs_gitleaks_binary
def test_gitleaks_catches_a_base64_blob_without_the_ag_prefix_inside_sealed_secrets_yaml(
    tmp_path: Path,
) -> None:
    """The SAME 300+ char base64 shape, at the SAME allow-listed path, is still detected
    when it does NOT start with the SealedSecret v2 ciphertext prefix `Ag` -- proving the
    allow-list checks the value shape, not just the file path. Fails on a config that
    allow-lists the whole file by path alone."""
    raw = _deterministic_high_entropy_blob("secrag-sealed-secrets-non-ag-fixture-v1", 240)
    blob = "Zz" + raw[2:]  # force a non-"Ag" prefix, same length/shape otherwise
    assert not blob.startswith("Ag")
    repo_dir = tmp_path / "repo"
    manifest_path = repo_dir / "deploy" / "k8s" / "overlays" / "local" / "sealed-secrets.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(f"spec:\n  encryptedData:\n    FAKE_KEY: {blob}\n", encoding="utf-8")
    findings = _run_gitleaks_git(repo_dir, tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert any(blob in s for s in secrets_found), secrets_found


@needs_gitleaks_binary
def test_gitleaks_allows_an_ag_prefixed_ciphertext_line_inside_local_live_sealed_secrets_yaml(
    tmp_path: Path,
) -> None:
    """The `local-live` overlay's own sealed-secrets manifest (a second, non-ephemeral
    deployment target, sealed for the `secrag-live` namespace) gets the SAME allow-list
    treatment as the `local` overlay's: an `Ag`-prefixed 300+ char base64 line is suppressed.
    Fails on a config that only widens the path with a wildcard or still names `local`
    alone -- this writes the fixture at the real `local-live` path, never `local`."""
    raw = _deterministic_high_entropy_blob("secrag-local-live-ag-fixture-v1", 240)
    blob = "Ag" + raw[2:]  # force the real SealedSecret v2 ciphertext prefix
    assert blob.startswith("Ag")
    repo_dir = tmp_path / "repo"
    manifest_path = repo_dir / "deploy" / "k8s" / "overlays" / "local-live" / "sealed-secrets.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(f"spec:\n  encryptedData:\n    FAKE_KEY: {blob}\n", encoding="utf-8")
    findings = _run_gitleaks_git(repo_dir, tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert not any(blob in s for s in secrets_found), secrets_found


@needs_gitleaks_binary
def test_gitleaks_catches_a_base64_blob_without_the_ag_prefix_inside_local_live_sealed_secrets_yaml(
    tmp_path: Path,
) -> None:
    """The SAME 300+ char base64 shape, at the `local-live` overlay's sealed-secrets path, is
    still detected when it does NOT start with the SealedSecret v2 ciphertext prefix `Ag` --
    proving the widened allow-list still checks the value shape there too, not just the path."""
    raw = _deterministic_high_entropy_blob("secrag-local-live-non-ag-fixture-v1", 240)
    blob = "Zz" + raw[2:]  # force a non-"Ag" prefix, same length/shape otherwise
    assert not blob.startswith("Ag")
    repo_dir = tmp_path / "repo"
    manifest_path = repo_dir / "deploy" / "k8s" / "overlays" / "local-live" / "sealed-secrets.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(f"spec:\n  encryptedData:\n    FAKE_KEY: {blob}\n", encoding="utf-8")
    findings = _run_gitleaks_git(repo_dir, tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert any(blob in s for s in secrets_found), secrets_found


@needs_gitleaks_binary
def test_gitleaks_catches_a_plain_secret_shape_inside_local_live_sealed_secrets_yaml(
    tmp_path: Path,
) -> None:
    """A plain `kind: Secret` value (never `Ag`-prefixed ciphertext) placed at the `local-live`
    overlay's own allow-listed path is still reported -- the widened path scope never exempts a
    real secret shape just because it landed in one of the two allow-listed manifests."""
    fresh_key = _deterministic_fernet_key("secrag-local-live-plain-secret-fixture-v1")
    repo_dir = tmp_path / "repo"
    manifest_path = repo_dir / "deploy" / "k8s" / "overlays" / "local-live" / "sealed-secrets.yaml"
    manifest_path.parent.mkdir(parents=True)
    manifest_path.write_text(
        "kind: Secret\n"
        "metadata:\n  name: fixture\n"
        f"stringData:\n  DATA_MASTER_KEY: {fresh_key}\n",
        encoding="utf-8",
    )
    findings = _run_gitleaks_git(repo_dir, tmp_path / "report.json")
    secrets_found = [f["Secret"] for f in findings]
    assert any(fresh_key in s for s in secrets_found), secrets_found


@needs_gitleaks_binary
def test_gitleaks_still_catches_the_dev_placeholder_shape_outside_its_allowlisted_paths(
    tmp_path: Path,
) -> None:
    """DEBT-086(1): the SAME 'rag:rag@'-shaped dev placeholder that is allow-listed in
    docker-compose.yml etc. must still be caught as a real secret-shaped match when it
    appears in an UNRELATED file -- proving the allowlist is scoped by path (condition="and"),
    not global. Runs the REAL gitleaks binary against the project's real `.gitleaks.toml`,
    the way `scripts/gate.sh`'s `step_gitleaks` does. Fails on the pre-fix config: the old
    single `[allowlist]` table's `regexes` list applied with the default "OR" condition, so
    `rag:rag@` was allowed at ANY path in the repo, including this one."""
    target_dir = tmp_path / "scan"
    (target_dir / "some_other_module").mkdir(parents=True)
    (target_dir / "some_other_module" / "settings.py").write_text(
        'DATABASE_URL = "postgresql://rag:rag@unexpected-host/db"\n', encoding="utf-8"
    )
    report_path = tmp_path / "report.json"
    gitleaks = _find_gitleaks_binary()
    assert gitleaks is not None
    subprocess.run(
        [
            str(gitleaks),
            "dir",
            str(target_dir),
            "--config",
            str(REPO_ROOT / ".gitleaks.toml"),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
            "--no-banner",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    findings = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []
    secrets_found = [f["Secret"] for f in findings]
    assert any("rag:rag@" in s for s in secrets_found), secrets_found


# --- DEBT-042: mailbox-leak rule actually fires -----------------------------------------


def _mailbox_fixture() -> str:
    """A real-shaped free-mail address, built from parts at CALL time so no commit of this
    file ever contains the contiguous literal gitleaks' own `secrag-real-sender-mailbox`
    rule looks for (F107, 2026-12-16): worktrees share one git object store, so even an
    unpushed commit's objects are reachable from every OTHER worktree's own gitleaks run
    (its pre-push hook scans history with ITS OWN `.gitleaks.toml`, which would not have any
    allowlist entry this branch might add) -- breaking other blocks' pushes before this
    branch ever reaches origin. Never give this value its own top-level literal; only build
    it inside a function body, and never write it to a path git tracks."""
    return "leaked.sender" + "@" + "gmail.com"


def test_real_sender_mailbox_rule_matches_a_real_address_not_the_documented_placeholders() -> None:
    rule = _gitleaks_rule("secrag-real-sender-mailbox")
    assert rule.search(f"SMTP_FROM={_mailbox_fixture()}")
    # .env.example's own documented placeholder and GitHub's noreply format must never fire.
    assert not rule.search("SMTP_FROM=no-reply@example.com")
    assert not rule.search("123456+user@users.noreply.github.com")


@needs_gitleaks_binary
def test_real_sender_mailbox_rule_fires_under_the_real_gitleaks_binary(tmp_path: Path) -> None:
    """DEBT-042 end-to-end: the real `gitleaks` binary + the project's real `.gitleaks.toml`
    actually flag a realistic sender address -- written only to a throwaway `tmp_path` file
    that is never part of this (or any) git history, so this test needs no allowlist entry
    at all (see `_mailbox_fixture`'s docstring for why embedding the literal in a tracked
    file instead would be unsafe here). Fails on the old rule-less config."""
    leaked = tmp_path / "leaked.py"
    leaked.write_text(f'FIXTURE = "{_mailbox_fixture()}"\n', encoding="utf-8")
    report_path = tmp_path / "report.json"
    gitleaks = _find_gitleaks_binary()
    assert gitleaks is not None
    subprocess.run(
        [
            str(gitleaks),
            "dir",
            ".",
            "--config",
            str(REPO_ROOT / ".gitleaks.toml"),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "0",
            "--no-banner",
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    findings = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else []
    assert any(f["RuleID"] == "secrag-real-sender-mailbox" for f in findings), findings


# --- schema-check ---------------------------------------------------------------------


def test_repository_eval_files_pass_schema_check() -> None:
    assert schema_check.main(["--root", str(REPO_ROOT)]) == 0


def test_schema_check_rejects_a_bad_golden_item(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["expected_doc"] = None  # answerable without a document
    rows.append(dict(rows[1]))  # duplicate id
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_an_unknown_corpus_document(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    chunks = tmp_path / "chunks.jsonl"
    chunks.write_text(json.dumps({"doc_slug": "only-this-doc"}) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path), "--chunks", str(chunks)]) == 1


# --- T15.17.7: `required_facts` is an OPTIONAL golden-set key ------------------------------


def test_schema_check_accepts_a_row_with_required_facts(tmp_path: Path) -> None:
    """Fails on pre-exam-v2-facts code: GOLDEN_KEYS required an exact key-set match, so a row
    naming `required_facts` (even a valid one) was rejected as an 'extra' key."""
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["required_facts"] = ["A01"]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 0


def test_schema_check_rejects_a_non_list_required_facts(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["required_facts"] = "A01"  # a string, not a list
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_an_empty_string_fact(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["required_facts"] = [""]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


# --- T-corpus-eval-process (DEC-151 Q4): `expected_docs` is an OPTIONAL golden-set key -----


def test_schema_check_accepts_a_row_with_expected_docs(tmp_path: Path) -> None:
    """Fails on pre-corpus-eval-process code: GOLDEN_KEYS required an exact key-set match,
    so a row naming `expected_docs` (even a valid one) was rejected as an 'extra' key --
    exactly the real `sqli-prevent` row this block adds it to."""
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["expected_docs"] = [rows[0]["expected_doc"], "cs-query-parameterization"]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 0


def test_schema_check_rejects_a_non_list_expected_docs(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    rows[0]["expected_docs"] = "cs-sql-injection-prevention"  # a string, not a list
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_expected_docs_on_a_negative_item(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    negative = next(r for r in rows if r["answerable"] is False)
    negative["expected_docs"] = ["some-doc"]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_accepts_expected_docs_when_any_one_resolves(tmp_path: Path) -> None:
    """Same "ANY, not ALL" rule as rag_app.eval.metrics._recall_hit: expected_docs can span
    several corpus versions on purpose (sqli-prevent's own real row lists a v2-only Cheat
    Sheet alongside its v1 one) -- a doc THIS corpus does not have yet is not an error."""
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    real_docs = {r["expected_doc"] for r in rows if r.get("expected_doc")}
    chunks = tmp_path / "chunks.jsonl"
    chunks.write_text(
        "\n".join(json.dumps({"doc_slug": d}) for d in real_docs) + "\n", encoding="utf-8"
    )
    rows[0]["expected_docs"] = [rows[0]["expected_doc"], "not-indexed-in-this-corpus-yet"]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    assert schema_check.main(["--root", str(tmp_path), "--chunks", str(chunks)]) == 0


def test_schema_check_rejects_expected_docs_when_none_resolve(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    golden = tmp_path / "eval" / "golden_set.jsonl"
    rows = [json.loads(line) for line in golden.read_text().splitlines() if line.strip()]
    real_docs = {r["expected_doc"] for r in rows if r.get("expected_doc")}
    chunks = tmp_path / "chunks.jsonl"
    chunks.write_text(
        "\n".join(json.dumps({"doc_slug": d}) for d in real_docs) + "\n", encoding="utf-8"
    )
    rows[0]["expected_docs"] = ["not-a-real-doc-1", "not-a-real-doc-2"]
    golden.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    result = schema_check.main(["--root", str(tmp_path), "--chunks", str(chunks)])
    assert result == 1


# --- T20.0.2/T20.0.3 (block 20-A): backend/eval/code_golden_set.json ------------------------


def _code_golden_item(**overrides: Any) -> dict[str, Any]:
    item = {
        "id": "sqli-py-01",
        "language": "python",
        "dialect": None,
        "category": "sql_injection",
        "cwe": "CWE-89",
        "vulnerable_snippet": "cur.execute('SELECT * FROM t WHERE x = %s' % x)",
        "reference_fix": "cur.execute('SELECT * FROM t WHERE x = ?', (x,))",
        "explanation": "String formatting lets an attacker change the query.",
        "source": "original",
        "licence": "MIT",
    }
    item.update(overrides)
    return item


def test_repository_code_golden_set_has_at_least_5_per_category_per_language() -> None:
    """Fails on pre-20-A code: the file does not exist yet."""
    data = json.loads(
        (REPO_ROOT / "backend" / "eval" / "code_golden_set.json").read_text(encoding="utf-8")
    )
    counts: dict[tuple[str, str], int] = {}
    for row in data["items"]:
        key = (row["category"], row["language"])
        counts[key] = counts.get(key, 0) + 1
    for category in schema_check.CODE_GOLDEN_CATEGORIES:
        for language in schema_check.CODE_GOLDEN_LANGUAGES:
            assert counts.get((category, language), 0) >= 5, (category, language)


def test_schema_check_accepts_a_minimal_code_golden_set(tmp_path: Path) -> None:
    """Fails on pre-20-A code: `check_code_golden` does not exist."""
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "code_golden_set.json").write_text(
        json.dumps({"items": [_code_golden_item()]}), encoding="utf-8"
    )
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 0


def test_schema_check_rejects_a_code_golden_item_with_unknown_category(tmp_path: Path) -> None:
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "code_golden_set.json").write_text(
        json.dumps({"items": [_code_golden_item(category="not_a_real_category")]}),
        encoding="utf-8",
    )
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_a_duplicate_code_golden_id(tmp_path: Path) -> None:
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "code_golden_set.json").write_text(
        json.dumps({"items": [_code_golden_item(), _code_golden_item()]}), encoding="utf-8"
    )
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_a_javascript_item_without_a_dialect(tmp_path: Path) -> None:
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "code_golden_set.json").write_text(
        json.dumps(
            {"items": [_code_golden_item(id="xss-js-01", language="javascript", dialect=None)]}
        ),
        encoding="utf-8",
    )
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_a_code_golden_item_with_an_unknown_language(
    tmp_path: Path,
) -> None:
    """DA-20-A-3: "rust" is not in `CODE_GOLDEN_LANGUAGES` ({"python", "javascript"})."""
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    (eval_dir / "code_golden_set.json").write_text(
        json.dumps({"items": [_code_golden_item(language="rust", dialect=None)]}),
        encoding="utf-8",
    )
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_rejects_a_code_golden_item_missing_a_key(tmp_path: Path) -> None:
    """DA-20-A-3: a required key (``cwe``) absent entirely, not just empty."""
    eval_dir = tmp_path / "backend" / "eval"
    eval_dir.mkdir(parents=True)
    item = _code_golden_item()
    del item["cwe"]
    (eval_dir / "code_golden_set.json").write_text(json.dumps({"items": [item]}), encoding="utf-8")
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 1


def test_schema_check_skips_code_golden_set_when_file_absent(tmp_path: Path) -> None:
    """No backend/eval/ at all (the other schema-check tmp_path fixtures): not an error."""
    shutil.copytree(REPO_ROOT / "eval", tmp_path / "eval")
    assert schema_check.main(["--root", str(tmp_path)]) == 0


def _typescript_module_path() -> Path | None:
    """The frontend's own `typescript` package (never installed for backend tests) -- the
    same parser a downstream sandbox (T20.3) would use on these snippets."""
    candidate = REPO_ROOT / "frontend" / "node_modules" / "typescript"
    return candidate if (candidate / "package.json").is_file() else None


needs_node_and_typescript = pytest.mark.skipif(
    shutil.which("node") is None or _typescript_module_path() is None,
    reason="needs node + the frontend's typescript package (npm ci) to parse js/ts snippets",
)

# Parses every javascript golden-set snippet/fix under its own declared `dialect` with the
# TypeScript compiler API, the same way a downstream sandbox (T20.3) would. Reports JSON on
# stdout instead of a process exit code so the Python test can assert on the full failure list.
_DIALECT_PARSE_SCRIPT = r"""
const ts = require(process.argv[2]);
const fs = require("fs");
const data = JSON.parse(fs.readFileSync(process.argv[3], "utf-8"));
const kindFor = {
  js: ts.ScriptKind.JS,
  ts: ts.ScriptKind.TS,
  tsx: ts.ScriptKind.TSX,
  jsx: ts.ScriptKind.JSX,
};
const failures = [];
let checked = 0;
for (const item of data.items) {
  if (item.language !== "javascript") continue;
  const kind = kindFor[item.dialect];
  for (const key of ["vulnerable_snippet", "reference_fix"]) {
    checked += 1;
    const sourceFile = ts.createSourceFile(
      `${item.id}-${key}.${item.dialect}`,
      item[key],
      ts.ScriptTarget.Latest,
      false,
      kind
    );
    const diagnostics = sourceFile.parseDiagnostics || [];
    if (diagnostics.length) {
      failures.push(
        `${item.id} ${key} (dialect ${item.dialect}): ` +
          diagnostics.map((d) => d.messageText).join("; ")
      );
    }
  }
}
process.stdout.write(JSON.stringify({ checked, failures }));
"""


@needs_node_and_typescript
def test_repository_code_golden_set_js_items_parse_under_their_declared_dialect(
    tmp_path: Path,
) -> None:
    """Fails on pre-fix-round-1 code: `xss-js-02`/`bac-js-05` were tagged `dialect: "ts"` but
    contain real JSX (`<div dangerouslySetInnerHTML …/>`, `<AdminPanel />`); the frontend's own
    `typescript` package rejects both under `ScriptKind.TS` (DA-20-A-1). Every javascript golden
    item's snippet and fix must parse clean under the dialect it declares."""
    data = json.loads(
        (REPO_ROOT / "backend" / "eval" / "code_golden_set.json").read_text(encoding="utf-8")
    )
    expected_checked = 2 * sum(1 for row in data["items"] if row["language"] == "javascript")
    script = tmp_path / "parse_check.js"
    script.write_text(_DIALECT_PARSE_SCRIPT, encoding="utf-8")
    ts_module = _typescript_module_path()
    assert ts_module is not None
    result = subprocess.run(
        [
            "node",
            str(script),
            str(ts_module),
            str(REPO_ROOT / "backend" / "eval" / "code_golden_set.json"),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    report = json.loads(result.stdout)
    assert report["failures"] == [], report["failures"]
    assert report["checked"] == expected_checked
    assert report["checked"] > 0


# --- gate project isolation -----------------------------------------------------------


def _resolved_gate_config() -> dict[str, Any]:
    """compose.gate.yml in the shape ``docker compose config --format json`` prints."""
    raw = yaml.safe_load((REPO_ROOT / "compose.gate.yml").read_text(encoding="utf-8"))
    for svc in raw["services"].values():
        ports = []
        for spec in svc.get("ports", []):
            spec = re.sub(r"\$\{[A-Z_]+:-(\d+)\}", r"\1", spec)  # the compose default value
            host_ip, published, target = spec.split(":")
            ports.append({"host_ip": host_ip, "published": published, "target": int(target)})
        svc["ports"] = ports
        svc["volumes"] = [
            {"type": "volume", "source": v.split(":")[0], "target": v.split(":")[1]}
            for v in svc.get("volumes", [])
        ]
    return raw


def test_gate_project_is_isolated_from_the_dev_stack() -> None:
    config = _resolved_gate_config()
    assert gate_compose.problems(config) == []
    text = (REPO_ROOT / "compose.gate.yml").read_text(encoding="utf-8")
    for dev in ("rag_ia_pgdata", "rag_app_pgdata", " pgdata:/", '"5432:5432"'):
        assert dev not in text


def test_gate_guard_rejects_dev_volumes_and_ports() -> None:
    config = _resolved_gate_config()
    config["name"] = "rag_ia"
    config["volumes"]["gate_pgdata"] = {"name": "rag_ia_pgdata", "external": True}
    config["services"]["db"]["ports"] = [{"host_ip": "", "published": "5432", "target": 5432}]
    config["services"]["db"]["volumes"].append(
        {"type": "bind", "source": "/var/lib/docker/volumes", "target": "/x"}
    )
    found = gate_compose.problems(config)
    assert len(found) == 6, found
