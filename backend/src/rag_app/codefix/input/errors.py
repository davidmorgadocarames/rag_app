"""Errors for the code-fix input pipeline (20.1, block 20-A2)."""

from __future__ import annotations


class CodeInputError(ValueError):
    """A pasted snippet was rejected before it reaches redaction, storage, the LLM or the
    sandbox. ``reason`` is a short machine-readable code (e.g. ``"snippet_too_large"``) so a
    later UI layer (20.4) can map it to a user-facing message without parsing free text."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
