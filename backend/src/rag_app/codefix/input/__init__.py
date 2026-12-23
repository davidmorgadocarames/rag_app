"""Safe code input handling (20.1, block 20-A2): size limits, a language-selector heuristic,
secret redaction, untrusted-data wrapping and encrypted-storage helpers for a user-pasted
snippet. :func:`prepare_code_input` is the single entry point later blocks (20.2-20.4) call.
"""

from __future__ import annotations

from .errors import CodeInputError
from .language import SUPPORTED_LANGUAGES, detect_language
from .limits import MAX_SNIPPET_CHARS, MAX_SNIPPET_LINES, validate_snippet_size
from .pipeline import SECRET_WARNING, UNTRUSTED_LABEL, CodeInputResult, prepare_code_input
from .secrets import redact_secrets
from .storage import decrypt_redacted_snippet, encrypt_redacted_snippet

__all__ = [
    "MAX_SNIPPET_CHARS",
    "MAX_SNIPPET_LINES",
    "SECRET_WARNING",
    "SUPPORTED_LANGUAGES",
    "UNTRUSTED_LABEL",
    "CodeInputError",
    "CodeInputResult",
    "decrypt_redacted_snippet",
    "detect_language",
    "encrypt_redacted_snippet",
    "prepare_code_input",
    "redact_secrets",
    "validate_snippet_size",
]
