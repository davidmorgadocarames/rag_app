"""T20.1.1-T20.1.4 -- validate, redact and wrap a user-pasted code snippet.

:func:`prepare_code_input` is the single entry point 20.2 (fix agent), 20.3 (sandbox) and
20.4 (storage/UI) are meant to call: it is the only place that ever holds the raw snippet in
a local variable. Its return value, :class:`CodeInputResult`, never carries the raw text --
only the redacted snippet, the detected language, which secret categories (if any) were
redacted, a user-facing warning, and the already-wrapped-as-untrusted-data prompt text.
"""

from __future__ import annotations

from dataclasses import dataclass

from rag_app.guardrails import wrap_untrusted

from .language import detect_language
from .limits import validate_snippet_size
from .secrets import redact_secrets

SECRET_WARNING = (
    "We removed what looked like a password, API key or other credential from your snippet "
    "before storing or analysing it. Only the redacted version is kept or sent anywhere."
)

#: T20.1.4 -- the label the pasted snippet is wrapped under (same delimited-block pattern,
#: same instruction-hierarchy rule, as every other untrusted input; see guardrails.py).
UNTRUSTED_LABEL = "PASTED CODE SNIPPET"


@dataclass(frozen=True)
class CodeInputResult:
    redacted_snippet: str
    language: str
    secret_categories: tuple[str, ...]
    warning: str | None
    wrapped_for_prompt: str


def prepare_code_input(raw_snippet: str, language_hint: str | None = None) -> CodeInputResult:
    """Raise :class:`rag_app.codefix.input.errors.CodeInputError` for empty/oversized input
    (T20.1.1); otherwise detect the language (T20.1.2), redact any secret-shaped text
    (T20.1.3) and wrap the result as untrusted data (T20.1.4). ``raw_snippet`` itself is never
    returned, logged or stored -- callers only ever see the fields on the result below."""
    validate_snippet_size(raw_snippet)
    language = detect_language(raw_snippet, hint=language_hint)
    redacted_snippet, categories = redact_secrets(raw_snippet)
    warning = SECRET_WARNING if categories else None
    wrapped_for_prompt = wrap_untrusted(UNTRUSTED_LABEL, redacted_snippet)
    return CodeInputResult(
        redacted_snippet=redacted_snippet,
        language=language,
        secret_categories=tuple(categories),
        warning=warning,
        wrapped_for_prompt=wrapped_for_prompt,
    )
