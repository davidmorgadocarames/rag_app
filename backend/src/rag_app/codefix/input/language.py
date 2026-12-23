"""T20.1.2 -- language selector pre-filled by a heuristic (P20-D3).

The golden set (20-A, ``backend/eval/code_golden_set.json``) only uses two language values,
``"python"`` and ``"javascript"`` (TypeScript snippets are tagged ``"javascript"`` there
too), so the heuristic only ever has to choose between those two. This never raises and is
never the final answer: the UI shows the guess pre-filled in a selector the user can always
override, and an explicit ``hint`` (the user's own choice) always wins.
"""

from __future__ import annotations

import re

SUPPORTED_LANGUAGES = ("python", "javascript")

_PYTHON_SIGNALS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*def\s+\w+\s*\(", re.MULTILINE),
    re.compile(r"^\s*(import|from)\s+\w", re.MULTILINE),
    re.compile(r"^\s*elif\b", re.MULTILINE),
    re.compile(r"\bself\."),
    re.compile(r":\s*$", re.MULTILINE),  # Python block-header trailing colon
    re.compile(r"^\s*#", re.MULTILINE),  # '#' comment
    re.compile(r"\b(None|True|False)\b"),
)

_JS_SIGNALS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bfunction\s*\w*\s*\("),
    re.compile(r"=>"),
    re.compile(r"\b(const|let|var)\s+\w+\s*[:=]"),
    re.compile(r";\s*$", re.MULTILINE),
    re.compile(r"\bimport\b.*\bfrom\s+['\"]"),
    re.compile(r"\bexport\s+(default\s+)?(function|class|const)\b"),
    re.compile(r"\b(null|undefined)\b"),
)


def detect_language(snippet: str, hint: str | None = None) -> str:
    """Return the pre-fill guess for the language selector. ``hint`` (e.g. the user's
    previously chosen value) short-circuits the heuristic when it is already one of
    :data:`SUPPORTED_LANGUAGES`. An ambiguous or signal-free snippet falls back to
    ``"python"`` so the selector always has a valid value to show."""
    if hint in SUPPORTED_LANGUAGES:
        return hint
    py_score = sum(1 for pattern in _PYTHON_SIGNALS if pattern.search(snippet))
    js_score = sum(1 for pattern in _JS_SIGNALS if pattern.search(snippet))
    if js_score > py_score:
        return "javascript"
    return "python"
