"""``dependency-audit`` gate step: known vulnerabilities fail unless explicitly excepted.

Sources:

- Python: ``pip-audit`` in **requirement-file mode** (``-r``, ``--no-deps --disable-pip``)
  over ``backend/requirements-dev.lock.txt`` (dev venv: torch + runtime + dev tooling) AND
  ``backend/requirements-jobs.txt`` (the slim jobs image's own pins — DEBT-009, previously
  only audited in CI's ``jobs-image`` job). DEBT-037: auditing the hash-locked LOCK FILES
  instead of the ambient venv's installed packages means a stale/orphan package the shared
  venv happens to still have installed (``venv_sync`` only checks the pins are present, it
  never prunes extras) can no longer produce a false-positive finding for something that was
  never actually shipped — the audit always reflects what the lock files say is shipped, not
  whatever else is lying around in that Python environment.
- Frontend: ``npm audit --omit=dev`` (production dependency tree of ``frontend/``).

Every finding must match an entry of ``audit-exceptions.toml`` (repo root) by package and
advisory id (the id or any alias, e.g. ``GHSA-…`` / ``CVE-…`` / ``PYSEC-…``). An entry has an
``advisory``, ``package``, ``ecosystem`` (``pypi`` | ``npm``), ``reason``, an ``expires`` date,
a ``severity`` (``critical`` | ``high`` | ``medium`` | ``low``, the advisory's own reported
severity) and an ``added`` date (the day the exception was opened); a **past expiry fails**
even if the advisory is no longer reported, so exceptions cannot be forgotten. ASVS
V15.1.1/V15.2.1 (DEC-156, ``docs/security/DEPENDENCY_POLICY.md``): an exception also fails if
``expires - added`` exceeds its severity's maximum lifetime (critical 7 d / high 30 d /
medium 90 d / low 180 d) — a dated exception cannot outlive its own severity's SLA. Entries
that match nothing are listed as stale (not a failure: the CI and local environments can
differ). A duplicated (ecosystem, package, advisory) entry is invalid (DA-B-8).

Packages pip-audit cannot look up on PyPI (DA-B-6): a version with a local label, such as
``torch 2.14.0+cpu`` from the PyTorch CPU wheel index, is audited by its public base version
(``2.14.0``) through the OSV API. Any other package pip-audit skips is a failure, so an
unaudited dependency can never pass as a note.

    python -m rag_app.devtools.dependency_audit [--root REPO]
        [--pip-json FILE] [--npm-json FILE] [--osv-json FILE] [--today YYYY-MM-DD]

``--pip-json`` / ``--npm-json`` read saved reports instead of running the tools, and
``--osv-json`` a saved ``{"<package>": <OSV response>}`` map instead of querying OSV (tests).
Exit code: 0 clean, 1 unexcepted finding / expired or invalid exception / tool failure.
"""

from __future__ import annotations

import argparse
import datetime as dt
import importlib.metadata
import json
import subprocess
import sys
import tomllib
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

EXCEPTIONS_FILE = "audit-exceptions.toml"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
# DEBT-008/DEBT-009/DEBT-037: audit the hash-locked lock files (what is actually resolved
# and shipped), not the ambient venv -- covers the dev venv (gate.sh build_venv) and the
# slim jobs image (backend/Dockerfile.jobs), previously only audited in CI's jobs-image job.
PIP_LOCK_FILES = ("backend/requirements-dev.lock.txt", "backend/requirements-jobs.txt")
_ECOSYSTEMS = ("pypi", "npm")
_SEVERITIES = ("critical", "high", "medium", "low")
# ASVS V15.1.1/V15.2.1 (DEC-156): docs/security/DEPENDENCY_POLICY.md -- max days an exception may
# stay open (expires - added) per severity. Keep in sync with that doc.
_SEVERITY_SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
_REQUIRED = ("advisory", "package", "ecosystem", "reason", "expires", "severity", "added")

OsvLookup = Callable[[str, str], dict[str, Any]]


@dataclass(frozen=True)
class Finding:
    ecosystem: str
    package: str
    version: str
    advisory: str
    aliases: frozenset[str] = field(default_factory=frozenset)

    @property
    def ids(self) -> frozenset[str]:
        return frozenset({self.advisory, *self.aliases})


@dataclass(frozen=True)
class AuditException:
    advisory: str
    package: str
    ecosystem: str
    reason: str
    expires: dt.date
    severity: str
    added: dt.date

    def matches(self, finding: Finding) -> bool:
        return (
            finding.ecosystem == self.ecosystem
            and _norm(finding.package) == _norm(self.package)
            and self.advisory in finding.ids
        )


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def load_exceptions(path: Path) -> tuple[list[AuditException], list[str]]:
    """Parse the exceptions file; returns (entries, validation errors)."""
    if not path.exists():
        return [], []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    entries: list[AuditException] = []
    errors: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for index, raw in enumerate(data.get("exception", []), start=1):
        missing = [key for key in _REQUIRED if not raw.get(key)]
        if missing:
            errors.append(f"exception #{index}: missing {', '.join(missing)}")
            continue
        expires = raw["expires"]
        if not isinstance(expires, dt.date) or isinstance(expires, dt.datetime):
            errors.append(f"exception #{index}: expires must be a TOML date (YYYY-MM-DD)")
            continue
        added = raw["added"]
        if not isinstance(added, dt.date) or isinstance(added, dt.datetime):
            errors.append(f"exception #{index}: added must be a TOML date (YYYY-MM-DD)")
            continue
        if added > expires:
            # DA-asvs-supply-sla-1: an added date after expires gives a negative
            # (expires - added) lifetime, which silently bypasses the severity SLA check
            # in evaluate() (a negative number is never ">" a positive day limit).
            errors.append(f"exception #{index}: added must not be after expires")
            continue
        if raw["ecosystem"] not in _ECOSYSTEMS:
            errors.append(f"exception #{index}: ecosystem must be one of {_ECOSYSTEMS}")
            continue
        if raw["severity"] not in _SEVERITIES:
            errors.append(f"exception #{index}: severity must be one of {_SEVERITIES}")
            continue
        key = (str(raw["ecosystem"]), _norm(str(raw["package"])), str(raw["advisory"]))
        if key in seen:
            errors.append(f"exception #{index}: duplicate entry for {key[1]} {key[2]}")
            continue
        seen.add(key)
        entries.append(
            AuditException(
                advisory=str(raw["advisory"]),
                package=str(raw["package"]),
                ecosystem=str(raw["ecosystem"]),
                reason=str(raw["reason"]),
                expires=expires,
                severity=str(raw["severity"]),
                added=added,
            )
        )
    return entries, errors


def parse_pip_audit(report: dict[str, Any]) -> list[Finding]:
    """Findings from ``pip-audit -f json``."""
    findings: set[Finding] = set()
    for dep in report.get("dependencies", []):
        for vuln in dep.get("vulns", []):
            findings.add(
                Finding(
                    ecosystem="pypi",
                    package=dep["name"],
                    version=dep.get("version", "?"),
                    advisory=vuln["id"],
                    aliases=frozenset(vuln.get("aliases", [])),
                )
            )
    return sorted(findings, key=lambda f: (f.package, f.advisory))


def _installed_version(name: str) -> str:
    # This module runs with the audited venv's interpreter (gate.sh uses "$PY").
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return ""


def skipped_packages(report: dict[str, Any]) -> list[tuple[str, str]]:
    """(name, version) of every dependency pip-audit skipped (its JSON omits the version
    of a skipped dependency, so the installed one is used)."""
    return [
        (str(dep["name"]), str(dep.get("version") or _installed_version(str(dep["name"]))))
        for dep in report.get("dependencies", [])
        if "skip_reason" in dep
    ]


def query_osv(package: str, version: str) -> dict[str, Any]:
    """OSV lookup of a PyPI package version (network)."""
    body = json.dumps({"package": {"name": package, "ecosystem": "PyPI"}, "version": version})
    request = urllib.request.Request(
        OSV_QUERY_URL, data=body.encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            data: dict[str, Any] = json.loads(response.read())
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"OSV query for {package} {version} failed: {exc}") from exc
    return data


def audit_skipped(
    skipped: list[tuple[str, str]], osv: OsvLookup
) -> tuple[list[Finding], list[str], list[str]]:
    """Audit what pip-audit skipped; returns (findings, notes, errors).

    A local version label (``2.14.0+cpu``) is audited by its base version through OSV;
    anything else pip-audit could not audit is an error.
    """
    findings: list[Finding] = []
    notes: list[str] = []
    errors: list[str] = []
    for name, version in skipped:
        base, sep, local = version.partition("+")
        if not sep or not base:
            errors.append(
                f"pypi {name} {version or '?'}: pip-audit could not audit it (not on PyPI)"
                " — install it from PyPI or extend the audit"
            )
            continue
        try:
            report = osv(name, base)
        except RuntimeError as exc:
            errors.append(str(exc))
            continue
        vulns = report.get("vulns", [])
        for vuln in vulns:
            findings.append(
                Finding(
                    ecosystem="pypi",
                    package=name,
                    version=version,
                    advisory=str(vuln["id"]),
                    aliases=frozenset(vuln.get("aliases", [])),
                )
            )
        notes.append(
            f"{name} {version}: not on PyPI (local label +{local}); audited as"
            f" {name}=={base} via OSV: {len(vulns)} advisories"
        )
    return findings, notes, errors


def parse_npm_audit(report: dict[str, Any]) -> list[Finding]:
    """Findings from ``npm audit --json`` (v2 report): advisories, not the packages that
    only depend on a vulnerable one (those ``via`` entries are plain strings)."""
    findings: set[Finding] = set()
    for vuln in report.get("vulnerabilities", {}).values():
        for via in vuln.get("via", []):
            if not isinstance(via, dict):
                continue
            url = str(via.get("url", ""))
            ghsa = url.rstrip("/").rsplit("/", 1)[-1] if url else ""
            advisory = ghsa or f"npm-{via.get('source')}"
            aliases = {f"npm-{via.get('source')}"} - {advisory}
            findings.add(
                Finding(
                    ecosystem="npm",
                    package=str(via.get("name", vuln.get("name", "?"))),
                    version=str(via.get("range", "?")),
                    advisory=advisory,
                    aliases=frozenset(aliases),
                )
            )
    return sorted(findings, key=lambda f: (f.package, f.advisory))


def _run_json(cmd: list[str], cwd: Path) -> dict[str, Any]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    # Both tools exit non-zero when they find something; only unparsable output is an error.
    try:
        data: dict[str, Any] = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        tail = (proc.stderr or proc.stdout).strip()[-500:]
        raise RuntimeError(f"{' '.join(cmd[:3])} failed (exit {proc.returncode}): {tail}") from exc
    return data


def evaluate(
    findings: list[Finding], exceptions: list[AuditException], today: dt.date
) -> tuple[list[str], list[str]]:
    """Return (failures, notes)."""
    failures: list[str] = []
    notes: list[str] = []
    for exc in exceptions:
        if exc.expires < today:
            failures.append(
                f"exception expired {exc.expires}: {exc.ecosystem} {exc.package} {exc.advisory}"
                f" ({exc.reason})"
            )
        lifetime_days = (exc.expires - exc.added).days
        limit_days = _SEVERITY_SLA_DAYS[exc.severity]
        if lifetime_days > limit_days:
            failures.append(
                f"exception exceeds the {exc.severity} SLA ({lifetime_days}d > {limit_days}d,"
                f" docs/security/DEPENDENCY_POLICY.md): {exc.ecosystem} {exc.package}"
                f" {exc.advisory} ({exc.reason})"
            )
    used: set[AuditException] = set()
    for finding in findings:
        matched = [exc for exc in exceptions if exc.matches(finding)]
        if matched:
            used.update(matched)
            continue
        alias = f" (aliases {', '.join(sorted(finding.aliases))})" if finding.aliases else ""
        failures.append(
            f"{finding.ecosystem} {finding.package} {finding.version}: {finding.advisory}{alias}"
            " — fix it or add a dated entry to audit-exceptions.toml"
        )
    for exc in exceptions:
        if exc not in used:
            notes.append(f"stale exception (not reported here): {exc.package} {exc.advisory}")
    return failures, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dependency audit with dated exceptions.")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--pip-json", type=Path)
    parser.add_argument("--npm-json", type=Path)
    parser.add_argument("--osv-json", type=Path)
    parser.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    args = parser.parse_args(argv)
    root: Path = args.root.resolve()

    osv: OsvLookup = query_osv
    if args.osv_json:
        saved: dict[str, dict[str, Any]] = json.loads(args.osv_json.read_text(encoding="utf-8"))

        def _saved_osv(package: str, _version: str) -> dict[str, Any]:
            return saved.get(package, {})

        osv = _saved_osv

    exceptions, errors = load_exceptions(root / EXCEPTIONS_FILE)
    findings: list[Finding] = []
    audit_notes: list[str] = []
    try:
        if args.pip_json:
            pip_report = json.loads(args.pip_json.read_text(encoding="utf-8"))
        else:
            # One pip-audit call PER lock file, merged here, not one call with two "-r"
            # flags: pip-audit's requirement-file parser errors on a package pinned in both
            # files (e.g. certifi, cryptography — shared by the dev and the jobs closures),
            # even at the identical version (found while writing this audit).
            dependencies: list[dict[str, Any]] = []
            for rel in PIP_LOCK_FILES:
                report = _run_json(
                    [
                        sys.executable,
                        "-m",
                        "pip_audit",
                        "-f",
                        "json",
                        "--progress-spinner",
                        "off",
                        "--no-deps",
                        "--disable-pip",
                        "-r",
                        str(root / rel),
                    ],
                    root,
                )
                dependencies += report.get("dependencies", [])
            pip_report = {"dependencies": dependencies}
        findings += parse_pip_audit(pip_report)
        extra, audit_notes, skip_errors = audit_skipped(skipped_packages(pip_report), osv)
        findings += extra
        errors += skip_errors
        if args.npm_json:
            npm_report = json.loads(args.npm_json.read_text(encoding="utf-8"))
        else:
            npm_report = _run_json(["npm", "audit", "--omit=dev", "--json"], root / "frontend")
        findings += parse_npm_audit(npm_report)
    except RuntimeError as exc:
        errors.append(str(exc))

    failures, notes = evaluate(findings, exceptions, args.today)
    failures = errors + failures
    print(
        f"dependency-audit: {len(findings)} advisories found, {len(exceptions)} exceptions,"
        f" {len(failures)} failures"
    )
    for note in audit_notes + notes:
        print(f"  {note}")
    for failure in failures:
        print(f"  FAIL {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
