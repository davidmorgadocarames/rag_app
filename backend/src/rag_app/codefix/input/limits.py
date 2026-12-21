"""T20.1.1 -- size limits on a pasted code snippet.

20,000 characters (~5k tokens) leaves headroom inside ``num_ctx_answer`` (8192, config.py)
once the system prompt, CWE citations and the research tool results (20.2 fix agent) share
the same context window; 1,000 lines rejects a whole-repo/whole-file dump that the
single-snippet CWE/fix flow was never designed to analyse (and that a before/after sandbox
run, 20.3, could not usefully diff anyway).

The limits apply to the snippet as pasted, before redaction. A ``[REDACTED:<category>]``
placeholder can be longer than the value it replaces, so the redacted text may slightly exceed
20,000 characters; whatever builds the model prompt from it must budget for that.
"""

from __future__ import annotations

from .errors import CodeInputError

MAX_SNIPPET_CHARS = 20_000
MAX_SNIPPET_LINES = 1_000


def validate_snippet_size(snippet: str) -> None:
    """Raise :class:`CodeInputError` if ``snippet`` is empty or oversized. Called first, before
    anything else (redaction, language detection, storage) touches the text."""
    if not snippet or not snippet.strip():
        raise CodeInputError("empty_snippet", "Paste a code snippet first.")
    if len(snippet) > MAX_SNIPPET_CHARS:
        raise CodeInputError(
            "snippet_too_large",
            f"The snippet is too large ({len(snippet)} characters, max {MAX_SNIPPET_CHARS}).",
        )
    line_count = len(snippet.splitlines())  # a trailing newline is not an extra line
    if line_count > MAX_SNIPPET_LINES:
        raise CodeInputError(
            "snippet_too_large",
            f"The snippet has too many lines ({line_count}, max {MAX_SNIPPET_LINES}).",
        )
