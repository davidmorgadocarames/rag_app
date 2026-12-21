"""T20.1.3 -- secret detection + redaction (P20-D2).

Two detectors run and every finding of EITHER one is redacted (union):

1. Named-shape regex rules in this module (AWS key IDs, PEM private-key blocks, JWTs,
   GitHub/Slack/Google tokens, credentials in a connection string, keyword-plus-assignment such
   as ``API_KEY = "..."``). They run first because a PEM block spans several lines and must be
   removed as one unit -- detect-secrets is line-based and would only flag its header line.
2. The ``detect-secrets`` library (P20-D2, the primary detector) on what is left, line by line,
   in-process on the text through its ad-hoc ``scan_line`` API -- no temporary file with the
   user's code is ever written. It adds what the shape rules cannot see: high-entropy strings
   (base64/hex) with no recognisable name or prefix, plus its own vendor-token plugins.

``scan_line`` is meant for ad-hoc reporting and, unlike a file scan, also surfaces high-entropy
candidates BELOW the plugin's limit (it shows why they were not flagged); those are dropped here
with the plugin's own ``entropy_limit`` -- the same cut-off a normal file scan applies --
otherwise every ordinary identifier would be redacted. detect-secrets' optional online
"verify" step (it calls vendor APIs) is explicitly disabled for every scan, so redaction never
makes a network call, and its settings are process-global, so scans are serialised by a lock.
Its "pragma: allowlist secret" line filter is disabled too: that comment would come from the
pasted, untrusted text and must never suppress redaction.

Nothing in this module logs or returns the raw, unredacted snippet -- only the redacted text
and a list of category names (never the matched value itself) leave :func:`redact_secrets`.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass

from detect_secrets.core.scan import scan_line
from detect_secrets.plugins.high_entropy_strings import HighEntropyStringsPlugin
from detect_secrets.settings import default_settings, get_plugins, get_settings

# detect-secrets runs this filter only when it is configured; it calls each plugin's verify(),
# i.e. the vendor's API. Disabled for every scan below (no network, no secret sent anywhere).
_VERIFY_FILTER = "detect_secrets.filters.common.is_ignored_due_to_verification_policies"
# Default filter that drops every finding on a line carrying "pragma: allowlist secret". That
# comment is part of the pasted (untrusted) text, so it must never suppress redaction.
_ALLOWLIST_FILTER = "detect_secrets.filters.allowlist.is_line_allowlisted"
_DETECT_SECRETS_LOCK = threading.Lock()
_PLACEHOLDER_RE = re.compile(r"(\[REDACTED:[a-z0-9_]+\])")


def _placeholder(category: str) -> str:
    return f"[REDACTED:{category}]"


@dataclass(frozen=True)
class _NamedRule:
    category: str
    pattern: re.Pattern[str]


# High-confidence, shape-based patterns -- each one is specific enough that a false positive
# on ordinary code is very unlikely.
_NAMED_RULES: tuple[_NamedRule, ...] = (
    _NamedRule("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    _NamedRule(
        "private_key_block",
        re.compile(
            # Any "<WORDS> PRIVATE KEY" label (RSA, EC, OPENSSH, ENCRYPTED, "PGP ... BLOCK").
            # A BEGIN line with no END line (a truncated paste) is redacted to the end of the
            # snippet; otherwise the key body would rely on line-by-line entropy detection.
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*)"
        ),
    ),
    _NamedRule(
        "jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
    ),
    _NamedRule("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    _NamedRule("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    _NamedRule("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    _NamedRule(
        "connection_string_credentials",
        re.compile(r"\b[A-Za-z][\w+.-]*://[^\s/@'\"]+:[^\s/@'\"]+@[^\s'\"]+"),
    ),
)

# Keyword-plus-assignment detection: ``NAME = "value"``, ``NAME: type = "value"`` (TS) or
# ``"NAME": "value"`` (a dict/JSON-style key), where ``NAME`` itself reads as a credential
# name. Identifiers are compound (``AWS_SECRET_ACCESS_KEY``, ``jwtSigningKey``) so the keyword
# check below is a substring match on the lower-cased, underscore-stripped name, not a
# word-boundary regex (``\bsecret\b`` would never match inside ``AWS_SECRET_ACCESS_KEY`` --
# the underscores are word characters, so there is no boundary there).
_ASSIGNMENT_RE = re.compile(
    r"""['"]?(?P<name>[A-Za-z_][A-Za-z0-9_]*)['"]?"""
    r"""\s*(?::\s*[A-Za-z_][\w<>\[\].,\s]*)?"""  # optional ": Type" (TS) -- not the value
    r"""\s*[:=]\s*"""
    r"""['"](?P<value>[^'"\n]{6,})['"]"""
)

_SECRET_NAME_SUBSTRINGS = (
    "secret",
    "password",
    "passwd",
    "pwd",
    "token",
    "apikey",
    "accesskey",
    "signingkey",
    "privatekey",
    "encryptionkey",
)


def redact_secrets(snippet: str) -> tuple[str, list[str]]:
    """Redact anything secret-shaped in ``snippet`` before it is stored, logged, sent to the
    LLM or the sandbox. Returns ``(redacted_snippet, categories)`` -- ``categories`` lists
    which rule(s) fired (for the user-facing warning), never the matched text itself."""
    categories: list[str] = []
    redacted = snippet

    for rule in _NAMED_RULES:

        def _sub(match: re.Match[str], category: str = rule.category) -> str:
            categories.append(category)
            return _placeholder(category)

        redacted = rule.pattern.sub(_sub, redacted)

    def _sub_assignment(match: re.Match[str]) -> str:
        name = match.group("name").lower().replace("_", "")
        if not any(keyword in name for keyword in _SECRET_NAME_SUBSTRINGS):
            return match.group(0)
        categories.append("assigned_secret")
        full = match.group(0)
        value_start = match.start("value") - match.start(0)
        value_end = match.end("value") - match.start(0)
        return f"{full[:value_start]}{_placeholder('assigned_secret')}{full[value_end:]}"

    redacted = _ASSIGNMENT_RE.sub(_sub_assignment, redacted)
    redacted = _redact_with_detect_secrets(redacted, categories)
    return redacted, categories


def _category_from_secret_type(secret_type: str) -> str:
    # "Hex High Entropy String" -> "hex_high_entropy_string"
    return re.sub(r"[^a-z0-9]+", "_", secret_type.lower()).strip("_")


def _redact_value(value: str, category: str) -> str:
    """Replacement for a flagged value. A value that overlaps a placeholder left by a shape rule
    keeps that placeholder and has every other part redacted (never skipped whole)."""
    pieces = _PLACEHOLDER_RE.split(value)  # odd indices are the placeholders themselves
    return "".join(
        piece if index % 2 or not piece else _placeholder(category)
        for index, piece in enumerate(pieces)
    )


def _redact_with_detect_secrets(text: str, categories: list[str]) -> str:
    lines = text.splitlines(keepends=True)
    with _DETECT_SECRETS_LOCK, default_settings():
        get_settings().disable_filters(_VERIFY_FILTER, _ALLOWLIST_FILTER)
        entropy_plugins = {
            plugin.secret_type: plugin
            for plugin in get_plugins()
            if isinstance(plugin, HighEntropyStringsPlugin)
        }
        for index, line in enumerate(lines):
            body = line.rstrip("\r\n")
            found: dict[str, str] = {}  # value -> category (the value never leaves this loop)

            def _keep(value: str | None, secret_type: str, found: dict[str, str] = found) -> None:
                if not value or _PLACEHOLDER_RE.fullmatch(value):
                    return  # empty, or exactly a placeholder left by a shape rule above
                category = _category_from_secret_type(secret_type)
                found.setdefault(value, category)
                categories.append(category)

            for finding in scan_line(body):
                entropy_plugin = entropy_plugins.get(finding.type)
                if (
                    entropy_plugin is not None
                    and finding.secret_value
                    and entropy_plugin.calculate_shannon_entropy(finding.secret_value)
                    <= entropy_plugin.entropy_limit
                ):
                    continue  # ad-hoc below-limit candidate, not a finding (module docstring)
                _keep(finding.secret_value, finding.type)
            # The ad-hoc scan runs an entropy plugin's UNQUOTED search only when its quoted
            # search returned nothing (before the entropy cut-off), so one low-entropy quoted
            # token such as call("prod") hides an unquoted secret later on the same line. Run
            # the unquoted search on every line ourselves; analyze_line without eager mode keeps
            # only values above the plugin's own entropy_limit.
            for plugin in entropy_plugins.values():
                with plugin.non_quoted_string_regex(is_exact_match=False):
                    unquoted = plugin.analyze_line(filename="adhoc-string-scan", line=body)
                for finding in unquoted:
                    _keep(finding.secret_value, finding.type)
            # Longest first, so a value that contains another one is replaced whole. Scoped to
            # this line: a short flagged value never rewrites unrelated text elsewhere.
            for value in sorted(found, key=len, reverse=True):
                body = body.replace(value, _redact_value(value, found[value]))
            lines[index] = body + line[len(line.rstrip("\r\n")) :]
    return "".join(lines)
