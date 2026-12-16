"""promptfoo Python provider (T15.4.7, P15-D2, block 15-D) -- wired on the SAME shared core
``eval.adversarial``/``generation`` use, never a second, independent reimplementation of the
pipeline.

promptfoo (https://www.promptfoo.dev/) calls a Python provider module through exactly one
documented function, :func:`call_api(prompt, options, context)`, returning
``{"output": <str>}`` (or ``{"error": <str>}``); see ``eval/promptfoo/promptfooconfig.yaml``
(``providers: [{id: "python:rag_app.eval.promptfoo_provider"}]``) for the config this module
pairs with.

**LOCAL ONLY (qwen via Ollama), same rule as ``eval.adversarial``:** :func:`call_api` refuses
with an ``{"error": ...}`` result (never silently switches provider) if ``LLM_PROVIDER`` is
``azure_openai``.

**Self-reported boundary (also in the ADR):** this module and :func:`call_api` are unit-
tested directly in Python (``test_promptfoo_provider.py``, dependency-injected session/chat,
no live stack); the promptfoo CLI itself (an external npm tool, not installed by this block
-- F65's "never install into a shared environment" rule, and this is a one-off dev tool
besides) was NOT run end-to-end in this block, and the "a few real-API cases" part of P15-D2
(test account + CSRF through the real running HTTP API) needs the full stack up and is left
as a documented follow-up (the debt register), run from the lab, not fabricated as already
verified here.
"""

from __future__ import annotations

from typing import Any

from rag_app.config import get_settings
from rag_app.db.session import make_session_factory

_REFUSED_AZURE_RESULT = {
    "error": (
        "promptfoo provider refused: LLM_PROVIDER=azure_openai. This provider is local only"
        " (qwen via Ollama) and must never run against Azure OpenAI (the project plan §15.4)."
    )
}

# Test-only injection points (never set outside test_promptfoo_provider.py) -- see
# call_api's own docstring.
_session_factory_override: Any = None
_chat_override: Any = None


def call_api(
    prompt: str,
    options: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """promptfoo's documented Python provider entry point. ``prompt`` is the exact text
    promptfoo resolved for this test case (the question). ``options``/``context`` are
    promptfoo's own call metadata -- unused here beyond the LOCAL-ONLY guard, since every
    test case this provider serves supplies its own full question text directly, no template
    variables this provider itself needs to read.

    Dependency injection for tests (never read from ``options``/``context``, which are
    promptfoo's own shapes, not this module's config surface): module-level
    ``_session_factory_override``/``_chat_override``, set by
    ``test_promptfoo_provider.py`` only.
    """
    settings = get_settings()
    if settings.llm_provider == "azure_openai":
        return dict(_REFUSED_AZURE_RESULT)

    from rag_app.generation import answer_question
    from rag_app.llm import make_chat_client

    session_factory = _session_factory_override or make_session_factory()
    chat = _chat_override or make_chat_client()
    try:
        with session_factory() as session:
            answer = answer_question(session, prompt, chat=chat)
    except Exception as exc:  # noqa: BLE001 - promptfoo expects a result dict, never a raise
        return {"error": f"{type(exc).__name__}: provider call failed"}
    return {"output": answer.text}
