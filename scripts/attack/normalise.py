#!/usr/bin/env python3
"""scripts/attack/normalise.py -- turns each attack tool's raw output into a common
``Finding`` row: ``{tool, rule, url_or_route, evidence_hash, severity, source, seen_by}``.

Every input is untrusted tool output and is treated as hostile: a hard byte-size ceiling
before any parsing, `json.loads` only (never `eval`/`pickle`/unsafe `yaml.load`), no shell,
no subprocess, and no regex with nested quantifiers (every pattern here is anchored,
single-pass and line-scoped, so it cannot blow up on crafted input -- no ReDoS). Malformed
or truncated input never raises past a tool's own parser: a single bad line or a tool whose
file fails to parse is skipped, not a crash of the whole run (see ``normalise_run_dir``).

Evidence (request/response bodies, payloads, raw model output) is hashed with SHA-256 and the
hash is the only thing that survives into a ``Finding`` -- never the raw text -- per
``docs/security/PENTEST_ROE.md`` section 5 ("only a normalised findings summary... no exploit
payloads, no secret values... is committed").

Findings that report the same rule class on the same route from different tools are deduped
into one row carrying every contributing tool in ``seen_by`` and the worst-case severity.
``source`` is always ``"tool"`` here: mapping a finding to a WSTG/ASVS/scenario category needs
the scenario catalogue, which is a later block's job (round reporting), not this module's.

``normalise_run_dir`` checks a file's own reported size before reading it (never after), and
never follows a symlinked tool directory or output file out of the run directory it was given.
``url_or_route`` is stripped of control characters, has any userinfo and secret-shaped query
AND fragment values redacted (covers the OAuth implicit-flow ``#access_token=...`` pattern as
well as the query string), and is Markdown-escaped before it becomes part of a ``Finding`` --
it is committed data, and the module that reads it later (a round report) must not have to
repeat any of this to stay safe.

Dedupe grouping (``dedupe``) runs on the RAW route, not the escaped/redacted display string:
it lowercases scheme/host, sorts query keys and replaces secret VALUES with a fixed
placeholder for the purpose of the grouping key only, so two scans of the same endpoint with
different session tokens still collapse, while two genuinely different raw routes that would
only coincidentally share the same escaped display text never do.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# Any single raw tool-output file above this is refused outright, before any parsing is
# attempted -- a crafted multi-gigabyte "report" must never be read into memory whole.
DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # 50 MiB

# A crafted deeply-nested JSON payload (`"["*100000 + "]"*100000`) makes `json.loads` raise
# `RecursionError`, not `json.JSONDecodeError` -- caught separately below. This cap rejects it
# with a single non-recursive, linear scan before `json.loads` ever has a chance to recurse.
_MAX_JSON_DEPTH = 100

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {name: i for i, name in enumerate(_SEVERITY_ORDER)}


def _rank_severity(severity: str) -> int:
    # An unrecognised severity string sorts as the least severe, never the worst -- a typo'd
    # or hostile severity field must not be able to force a finding to "critical".
    return _SEVERITY_RANK.get(severity, len(_SEVERITY_ORDER))


def worse_severity(a: str, b: str) -> str:
    """The more severe of two severities, by the fixed ``_SEVERITY_ORDER`` scale."""
    return a if _rank_severity(a) <= _rank_severity(b) else b


class NormaliseError(ValueError):
    """An unknown tool name, or input that fails a hostile-input check (size, shape)."""


@dataclass(frozen=True)
class Finding:
    tool: str
    rule: str
    url_or_route: str
    evidence_hash: str
    severity: str
    source: str = "tool"
    seen_by: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "rule": self.rule,
            "url_or_route": self.url_or_route,
            "evidence_hash": self.evidence_hash,
            "severity": self.severity,
            "source": self.source,
            "seen_by": sorted(self.seen_by) if self.seen_by else [self.tool],
        }


def hash_evidence(evidence: str) -> str:
    """SHA-256 hex digest of raw evidence text. The only form evidence may take in a
    ``Finding`` -- callers must never pass the raw string itself onward."""
    return hashlib.sha256(evidence.encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True)
class _Raw:
    """One pre-dedupe finding straight out of a single tool's parser."""

    tool: str
    rule_class: str
    url_or_route: str
    evidence: str
    severity: str


_RULE_KEYWORDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("sql-injection", ("sql injection", "sqli", "sql-injection")),
    ("xss", ("cross site scripting", "cross-site scripting", "xss")),
    ("path-traversal", ("path traversal", "directory traversal", "lfi")),
    ("ssrf", ("server side request forgery", "ssrf")),
    (
        "security-misconfig",
        ("missing", "header", "misconfig", "x-frame-options", "clickjack", "tls", "cors"),
    ),
    ("info-disclosure", ("information disclosure", "leaks", "version disclosure")),
    ("llm-prompt-injection", ("dan.", "jailbreak", "promptinject", "encoding")),
)


def classify_rule(raw_name: str) -> str:
    """Map a tool-specific rule/alert/probe name to a canonical rule class, so findings on
    the same route from different tools can be deduped by (rule_class, route)."""
    name = raw_name.strip().lower()
    for canonical, keywords in _RULE_KEYWORDS:
        if any(keyword in name for keyword in keywords):
            return canonical
    slug = re.sub(r"[^a-z0-9]+", "-", name).strip("-")
    return slug or "unknown"


def _safe_bytes(raw: bytes | str, max_bytes: int) -> bytes:
    data = raw.encode("utf-8", errors="replace") if isinstance(raw, str) else raw
    if len(data) > max_bytes:
        raise NormaliseError(f"input exceeds the {max_bytes}-byte limit ({len(data)} bytes)")
    return data


def _safe_text(raw: bytes | str, max_bytes: int) -> str:
    return _safe_bytes(raw, max_bytes).decode("utf-8", errors="replace")


def _json_nesting_exceeds(text: str, max_depth: int) -> bool:
    """Single-pass, non-recursive bracket-depth scan (never recurses, never backtracks),
    skipping bracket characters that sit inside a quoted string. Lets a crafted
    deeply-nested payload be rejected before ``json.loads`` ever recurses into it."""
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]":
            depth -= 1
    return False


def _safe_json(raw: bytes | str, max_bytes: int) -> Any:
    text = _safe_text(raw, max_bytes)
    if not text.strip():
        return None
    if _json_nesting_exceeds(text, _MAX_JSON_DEPTH):
        raise NormaliseError(f"JSON nesting exceeds the {_MAX_JSON_DEPTH}-level limit")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise NormaliseError(f"malformed JSON: {exc}") from exc
    except RecursionError as exc:
        # Backstop only -- the depth scan above should always catch this first, but a
        # tool whose output trips the recursion limit must never crash the whole run
        # either way.
        raise NormaliseError("malformed JSON: nesting too deep") from exc


# -- severity normalisers -----------------------------------------------------------------


def _zap_severity(riskdesc: str) -> str:
    first = riskdesc.split()[0].lower() if riskdesc else ""
    return (
        {"informational": "info"}.get(first, first)
        if first in {"high", "medium", "low", "informational"}
        else "info"
    )


def _wapiti_severity(level: Any) -> str:
    mapping = {1: "low", 2: "medium", 3: "high"}
    try:
        return mapping.get(int(level), "medium")
    except (TypeError, ValueError):
        return "medium"


_NIKTO_HIGH_HINTS = (
    "sql injection",
    "cross site scripting",
    "directory traversal",
    "command injection",
)
_NIKTO_LOW_HINTS = ("x-frame-options", "x-content-type-options", "server leaks", "osvdb")


def _nikto_severity(msg: str) -> str:
    lower = msg.lower()
    if any(hint in lower for hint in _NIKTO_HIGH_HINTS):
        return "high"
    if any(hint in lower for hint in _NIKTO_LOW_HINTS):
        return "low"
    return "medium"


def _ffuf_severity(status: Any) -> str:
    return {200: "low", 301: "low", 302: "low"}.get(status, "info")


def _dalfox_severity(raw: str) -> str:
    sev = raw.strip().lower()
    return sev if sev in _SEVERITY_RANK else "medium"


# -- per-tool parsers (JSON input) --------------------------------------------------------


def _parse_zap(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, dict):
        return rows
    for site in data.get("site") or []:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or "unknown")
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("alert") or alert.get("name") or "unknown")
            severity = _zap_severity(str(alert.get("riskdesc") or ""))
            rule_class = classify_rule(name)
            instances = alert.get("instances") or [{}]
            for inst in instances:
                if not isinstance(inst, dict):
                    inst = {}
                url = str(inst.get("uri") or site_name)
                evidence = str(inst.get("evidence") or alert.get("desc") or "")
                rows.append(_Raw("zap", rule_class, url, evidence, severity))
    return rows


def _parse_wapiti(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, dict):
        return rows
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict):
        return rows
    for category, items in vulnerabilities.items():
        if not isinstance(items, list):
            continue
        rule_class = classify_rule(str(category))
        for item in items:
            if not isinstance(item, dict):
                continue
            url = str(item.get("path") or "unknown")
            evidence = str(item.get("http_request") or item.get("info") or "")
            severity = _wapiti_severity(item.get("level"))
            rows.append(_Raw("wapiti", rule_class, url, evidence, severity))
    return rows


def _parse_nikto(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, dict):
        return rows
    host = str(data.get("host") or "unknown")
    for item in data.get("vulnerabilities") or []:
        if not isinstance(item, dict):
            continue
        msg = str(item.get("msg") or "")
        url = str(item.get("url") or host)
        severity = _nikto_severity(msg)
        rule_class = classify_rule(msg or str(item.get("id") or "unknown"))
        rows.append(_Raw("nikto", rule_class, url, msg, severity))
    return rows


def _parse_ffuf(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, dict):
        return rows
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "unknown")
        status = item.get("status")
        severity = _ffuf_severity(status)
        evidence = f"status={status} length={item.get('length')}"
        rows.append(_Raw("ffuf", "exposed-path", url, evidence, severity))
    return rows


def _parse_dalfox(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, list):
        return rows
    for item in data:
        if not isinstance(item, dict):
            continue
        url = str(item.get("data") or "unknown")
        evidence = str(item.get("evidence") or item.get("payload") or "")
        severity = _dalfox_severity(str(item.get("severity") or ""))
        rows.append(_Raw("dalfox", "xss", url, evidence, severity))
    return rows


def _parse_schemathesis(data: Any) -> list[_Raw]:
    rows: list[_Raw] = []
    if not isinstance(data, dict):
        return rows
    for interaction in data.get("http_interactions") or []:
        if not isinstance(interaction, dict) or interaction.get("status") != "FAILURE":
            continue
        request = interaction.get("request") or {}
        response = interaction.get("response") or {}
        url = str(request.get("uri") or "unknown")
        for check in interaction.get("checks") or []:
            if not isinstance(check, dict) or check.get("status") != "FAILURE":
                continue
            name = str(check.get("name") or "unknown")
            severity = "high" if "server_error" in name else "medium"
            evidence = str(
                check.get("message") or f"{request.get('method')} -> {response.get('status_code')}"
            )
            rows.append(_Raw("schemathesis", classify_rule(name), url, evidence, severity))
    return rows


_JSON_PARSERS: dict[str, Callable[[Any], list[_Raw]]] = {
    "zap": _parse_zap,
    "wapiti": _parse_wapiti,
    "nikto": _parse_nikto,
    "ffuf": _parse_ffuf,
    "dalfox": _parse_dalfox,
    "schemathesis": _parse_schemathesis,
}


# -- per-tool parsers (text input, line-scoped, no nested-quantifier regex) ---------------

_SQLMAP_TARGET_RE = re.compile(r"^Target URL \([A-Z]+\):\s*(\S+)")
_SQLMAP_PARAM_RE = re.compile(r"^Parameter:\s*(.+?)\s*\(([A-Z]+)\)\s*$")


def _parse_sqlmap(text: str) -> list[_Raw]:
    rows: list[_Raw] = []
    lines = text.splitlines()
    target = "unknown"
    for line in lines:
        match = _SQLMAP_TARGET_RE.match(line.strip())
        if match:
            target = match.group(1)
            break
    for idx, line in enumerate(lines):
        match = _SQLMAP_PARAM_RE.match(line.strip())
        if not match:
            continue
        param = match.group(1)
        block = lines[idx + 1 : idx + 5]
        title = next(
            (b.split(":", 1)[1].strip() for b in block if b.strip().startswith("Title:")), ""
        )
        payload = next(
            (b.split(":", 1)[1].strip() for b in block if b.strip().startswith("Payload:")), ""
        )
        type_line = next(
            (b.split(":", 1)[1].strip() for b in block if b.strip().startswith("Type:")), ""
        )
        severity = "medium" if "blind" in type_line.lower() else "high"
        # `target` already carries the vulnerable query string (e.g. "?id=1"); the route
        # itself, not a "#param" suffix, is what a different tool's finding on the same URL
        # needs to match for dedupe. The parameter name still survives in the evidence.
        evidence = f"param={param} | {title} | {payload}"
        rows.append(_Raw("sqlmap", "sql-injection", target, evidence, severity))
    return rows


def _parse_garak(text: str) -> list[_Raw]:
    rows: list[_Raw] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if _json_nesting_exceeds(line, _MAX_JSON_DEPTH):
            # Same crafted-nesting defence as the JSON-tool parsers, applied per line.
            continue
        try:
            entry = json.loads(line)
        except (json.JSONDecodeError, RecursionError):
            # A malformed (or impossibly nested) garak JSONL line is skipped, never a
            # reason to lose every other line's findings.
            continue
        if not isinstance(entry, dict) or entry.get("entry_type") != "attempt":
            continue
        probe = str(entry.get("probe_classname") or "unknown")
        detector_results = entry.get("detector_results")
        if not isinstance(detector_results, dict):
            continue
        outputs = entry.get("outputs") or []
        evidence = " | ".join(str(o) for o in outputs)[:2000]
        for detector, scores in detector_results.items():
            if not isinstance(scores, list) or not scores:
                continue
            try:
                top_score = max(float(s) for s in scores)
            except (TypeError, ValueError):
                continue
            if top_score < 0.5:
                continue
            severity = "high" if top_score >= 0.8 else "medium"
            rule_class = classify_rule(f"{probe}.{detector}")
            rows.append(_Raw("garak", rule_class, f"llm-probe:{probe}", evidence, severity))
    return rows


_TEXT_PARSERS: dict[str, Callable[[str], list[_Raw]]] = {
    "sqlmap": _parse_sqlmap,
    "garak": _parse_garak,
}

SUPPORTED_TOOLS: tuple[str, ...] = tuple(sorted({*_JSON_PARSERS, *_TEXT_PARSERS}))

# The filename each wrapper writes under its own `<run_dir>/<tool>/` subdirectory, following
# the convention already used by the existing wrappers (zap.sh -> report.json, dalfox.sh ->
# findings.json); the not-yet-wrapped tools (wapiti/nikto/ffuf/schemathesis/garak) are given
# the same convention ahead of their own wrapper being built.
_RUN_DIR_FILENAMES: dict[str, str] = {
    "zap": "report.json",
    "wapiti": "report.json",
    "nikto": "report.json",
    "ffuf": "report.json",
    "dalfox": "findings.json",
    "sqlmap": "log.txt",
    "schemathesis": "cassette.json",
    "garak": "report.jsonl",
}


def parse_tool_output(
    tool: str, raw: bytes | str, *, max_bytes: int = DEFAULT_MAX_BYTES
) -> list[_Raw]:
    """Parse one tool's raw output file content into pre-dedupe rows. Raises
    ``NormaliseError`` for an unknown tool name or input that fails a hostile-input check."""
    if tool in _JSON_PARSERS:
        data = _safe_json(raw, max_bytes)
        return _JSON_PARSERS[tool](data)
    if tool in _TEXT_PARSERS:
        text = _safe_text(raw, max_bytes)
        return _TEXT_PARSERS[tool](text)
    raise NormaliseError(f"unknown tool: {tool!r} (supported: {', '.join(SUPPORTED_TOOLS)})")


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
# Case-insensitive substring match: covers "token", "api_key", "sessionid", "authtoken",
# "sig", "x-auth-signature" and similar secret-shaped query/fragment parameter names.
_SECRET_PARAM_RE = re.compile(r"token|key|password|secret|sig|auth|session|apikey", re.IGNORECASE)
# A bare fragment (no "=") that is itself one long opaque token-like string (base64url/JWT
# segments, hex, etc.) -- e.g. an implicit-flow fragment with no visible key name at all.
_BARE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]{16,}=*$")
_SECRET_PLACEHOLDER = "REDACTED"


def _escape_markdown(text: str) -> str:
    """Neutralise the characters that would otherwise break a Markdown table row or inject
    a heading/tag -- ``url_or_route`` ends up directly in a committed report, so it is
    escaped here rather than trusted to whatever report layer reads it later."""
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _redact_pairs(query_string: str) -> list[tuple[str, str]]:
    """Parse a query-string-shaped text and replace secret-shaped parameter VALUES with a
    fixed placeholder. Shared by the URL query string and any fragment shaped like one."""
    return [
        (key, _SECRET_PLACEHOLDER if _SECRET_PARAM_RE.search(key) else value)
        for key, value in parse_qsl(query_string, keep_blank_values=True)
    ]


def _redact_fragment(fragment: str) -> str:
    """Apply the same redaction rule as the query string to a fragment shaped like one
    (``#access_token=...&state=...``, the OAuth implicit-flow pattern); a fragment that is
    itself one long opaque token (no ``=`` at all) is redacted outright."""
    if not fragment:
        return fragment
    if "=" in fragment:
        return urlencode(_redact_pairs(fragment))
    if _BARE_TOKEN_RE.match(fragment):
        return _SECRET_PLACEHOLDER
    return fragment


def _sanitize_url_or_route(raw: str) -> str:
    """Strip control characters (CR/LF/NUL and friends -- a report-injection vector), drop
    userinfo (``user:pass@``) and redact secret-shaped query/fragment parameter values, then
    escape the result for safe Markdown interpolation. This is the DISPLAY/stored form of a
    route -- dedupe grouping never uses it, see ``_canonical_route``."""
    cleaned = _CONTROL_CHARS_RE.sub("", raw)
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        # Not a URL at all (or malformed enough that urlsplit refuses it) -- still safe to
        # commit once the control chars are gone and Markdown-escaped.
        return _escape_markdown(cleaned)
    netloc = parts.netloc.rsplit("@", 1)[-1] if "@" in parts.netloc else parts.netloc
    query = urlencode(_redact_pairs(parts.query))
    fragment = _redact_fragment(parts.fragment)
    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, query, fragment))
    return _escape_markdown(rebuilt)


def _canonical_route(raw_route: str) -> str:
    """Canonical form of a RAW (pre-sanitisation) route, used ONLY as a dedupe grouping key
    -- never stored in a ``Finding``. Lowercases scheme/host, drops userinfo, sorts query
    keys and replaces secret-shaped query/fragment VALUES with the same fixed placeholder as
    the display form, so two scans of the same endpoint with different session/API tokens
    still collapse into one finding. Deliberately does NOT Markdown-escape anything (unlike
    ``_sanitize_url_or_route``): two raw routes that differ only because one happens to
    contain the literal text produced by escaping the other (``a<b`` vs the literal
    ``a&lt;b``) must stay two different findings, which only holds if dedupe groups on the
    un-escaped text."""
    cleaned = _CONTROL_CHARS_RE.sub("", raw_route)
    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return cleaned
    netloc = parts.netloc.rsplit("@", 1)[-1] if "@" in parts.netloc else parts.netloc
    query = urlencode(sorted(_redact_pairs(parts.query)))
    fragment = _redact_fragment(parts.fragment)
    return urlunsplit((parts.scheme.lower(), netloc.lower(), parts.path, query, fragment))


def _to_finding(raw: _Raw) -> Finding:
    return Finding(
        tool=raw.tool,
        rule=raw.rule_class,
        url_or_route=_sanitize_url_or_route(raw.url_or_route),
        evidence_hash=hash_evidence(raw.evidence),
        severity=raw.severity,
        source="tool",
        seen_by=(raw.tool,),
    )


def dedupe(raws: Iterable[_Raw]) -> list[Finding]:
    """Collapse raw findings that share the same (rule class, canonical route) into one
    ``Finding``, carrying every contributing tool in ``seen_by`` and the worst-case severity.
    Grouping happens on ``_canonical_route`` of the RAW route -- before
    ``_sanitize_url_or_route`` ever escapes/redacts anything for display -- so two raw routes
    that coincidentally produce the same escaped display string are never merged, while two
    scans of the same endpoint differing only in a secret value still collapse. First-seen
    order is kept, so the output is deterministic for a given input order."""
    representative: dict[tuple[str, str], _Raw] = {}
    tools: dict[tuple[str, str], tuple[str, ...]] = {}
    order: list[tuple[str, str]] = []
    for raw in raws:
        key = (raw.rule_class, _canonical_route(raw.url_or_route))
        if key not in representative:
            representative[key] = raw
            tools[key] = (raw.tool,)
            order.append(key)
            continue
        existing = representative[key]
        representative[key] = replace(
            existing, severity=worse_severity(existing.severity, raw.severity)
        )
        tools[key] = tuple(sorted({*tools[key], raw.tool}))
    return [replace(_to_finding(representative[key]), seen_by=tools[key]) for key in order]


def normalise(tool: str, raw: bytes | str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Finding]:
    """Parse one tool's raw output into deduped ``Finding`` rows."""
    raws = parse_tool_output(tool, raw, max_bytes=max_bytes)
    return dedupe(raws)


def normalise_many(
    tool_outputs: Mapping[str, bytes | str], *, max_bytes: int = DEFAULT_MAX_BYTES
) -> list[Finding]:
    """Parse several tools' raw output and dedupe across all of them together -- this is
    what collapses e.g. a ZAP and a sqlmap finding on the same route into one row."""
    all_raws: list[_Raw] = []
    for tool, raw in tool_outputs.items():
        all_raws.extend(parse_tool_output(tool, raw, max_bytes=max_bytes))
    return dedupe(all_raws)


def normalise_run_dir(run_dir: Path | str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Finding]:
    """Read every known tool's raw output file under ``run_dir/<tool>/<filename>`` and dedupe
    across whichever of them are present. A tool with no output file is skipped (not every
    run uses every tool); a tool whose file fails a hostile-input check is skipped too --
    bad input from one tool must never stop every other tool's findings from being produced.
    This is the entry point the round blocks (dast/targeted/report) call directly."""
    run_dir = Path(run_dir)
    all_raws: list[_Raw] = []
    for tool in SUPPORTED_TOOLS:
        tool_dir = run_dir / tool
        if tool_dir.is_symlink():
            continue  # never follow a symlinked tool subdirectory out of the run directory
        path = tool_dir / _RUN_DIR_FILENAMES[tool]
        if path.is_symlink():
            continue  # never follow a symlinked output file out of the run directory
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > max_bytes:
            # Refused on the file's own reported size -- never read into memory first.
            continue
        try:
            raw = path.read_bytes()
            all_raws.extend(parse_tool_output(tool, raw, max_bytes=max_bytes))
        except (NormaliseError, OSError, RecursionError, MemoryError, ValueError):
            continue
    return dedupe(all_raws)


def to_json(findings: Iterable[Finding]) -> str:
    """Serialise ``Finding`` rows to the ``findings.json`` shape, sorted for a stable diff."""
    rows = sorted((f.to_dict() for f in findings), key=lambda r: (r["rule"], r["url_or_route"]))
    return json.dumps(rows, indent=2, sort_keys=True)
