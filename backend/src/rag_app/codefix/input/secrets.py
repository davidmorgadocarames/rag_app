"""T20.1.3 -- secret detection + redaction (P20-D2).

PHASE_PLANNING.md names ``detect-secrets`` (the PyPI package) for this row. It is not an
installed dependency of this backend (checked: ``pip show detect-secrets`` -- not found) and
adding it means touching ``backend/requirements*.txt``/``requirements*.lock.txt``, which are
outside this block's ``touches`` (``backend/src/rag_app/codefix/__init__.py``,
``codefix/input/**``, ``backend/tests/test_codefix_input*.py``) -- per the block brief, a
file outside ``touches`` means STOP and ask the orchestrator to widen it BEFORE creating it,
not add it unilaterally. Per DEC-100 (smallest complete solution), the ladder also runs
"standard library" before "a new dependency": this module is a dependency-free, in-process
redactor covering the same two detect-secrets plugin families that matter here -- named
high-confidence patterns (AWS key IDs, PEM private key blocks, JWTs, GitHub/Slack/Google
tokens, credentials embedded in a connection string) and keyword-plus-assignment detection
(``API_KEY = "..."``, ``"PASSWORD": "..."``) for the hard-coded-secret shape the golden set
(20-A) also uses. Flagged to the orchestrator as a deviation pending the user's OK to either
accept this as satisfying P20-D2 or widen ``touches`` for the real dependency in a follow-up
(see ``status/blocks/20-A2.md``).

Nothing in this module logs or returns the raw, unredacted snippet -- only the redacted text
and a list of category names (never the matched value itself) leave :func:`redact_secrets`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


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
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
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
    return redacted, categories
