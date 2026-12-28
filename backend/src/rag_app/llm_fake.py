"""Deterministic, test-only chat provider (``LLM_PROVIDER=fake``; T16.3.3, DEC-170).

Selected only by :func:`rag_app.llm.make_chat_client` and refused with ``ENV=prod`` twice
(fail closed): :func:`rag_app.config.validate_api_settings` stops the API from starting, and
``make_chat_client`` itself refuses to build it, so a Job/CLI that never runs the API
start-up checks cannot reach it either. Only the CHAT tier is faked -- embeddings
(``rag_app.embeddings``) and therefore retrieval/rerank stay real.

The gate's e2e backend uses it so a browser walk no longer waits on a real model under
load (F94/F95/F103/F117); real-model behaviour is covered by the eval/latency/exam steps
and by the single ``@real-llm`` Playwright spec (docs/adr/adr_e2e_fake_llm.md).

Replies honour the contract the pipeline expects from a real model, keyed on
``call_type`` (provider-agnostic: it implements :class:`rag_app.llm.ChatClient`, never an
Ollama/vLLM wire format, so it survives the Ollama -> vLLM switch):

* ``answer``: one sentence citing every numbered context block the prompt carries
  (``[1]``, ``[2]`` ...), or ``INSUFFICIENT_CONTEXT`` when the prompt has none.
* ``groundedness``: ``GROUNDED`` + ``SUFFICIENT`` (the answer above only cites real blocks).
* ``rewrite``: the user's query unchanged.
* every ``chat_json`` call (router, memory): the caller's own ``fallback``, validated
  against ``schema`` through the same parse/validate path the real providers use -- the
  fallback is, by each caller's own contract, the safe schema-valid reply.
* anything else (chitchat, judge, ...): a fixed short sentence.

The answer text carries :data:`FAKE_ANSWER_MARKER` so a test can tell a fake reply from a
real one (the ``@real-llm`` spec asserts its absence).
"""

from __future__ import annotations

import re
import time
from collections.abc import Iterator

from rag_app.llm import (
    Message,
    SchemaT,
    Usage,
    _chat_json_with_retry,
    _estimate_prompt_tokens,
)

FAKE_ANSWER_MARKER = "(fake LLM provider)"
INSUFFICIENT_REPLY = "INSUFFICIENT_CONTEXT"
# A single space, not a newline: the verdict grammar now requires the exact two-word shape
# the prompt asks for ("GROUNDED SUFFICIENT"), fullmatched with a literal space between the
# two words -- a newline-separated reply no longer counts as well-formed and fails closed by
# design. The fake must emit the well-formed shape to still represent a compliant model.
GROUNDEDNESS_REPLY = "GROUNDED SUFFICIENT"
OTHER_REPLY = f"Deterministic test reply {FAKE_ANSWER_MARKER}."

# `rag_app.generation.build_context` wraps context block n as `<<<CONTEXT_n>>>` (via
# `guardrails.wrap_untrusted`); counting those labels is how the fake knows which citation
# markers are real. Escaping inside a block (`escape_delimiter_markers`) means a chunk's own
# text can never forge an extra label.
_CONTEXT_LABEL_RE = re.compile(r"<<<CONTEXT_(\d+)>>>")

# A small, fixed pause between streamed words: the UI's stage labels and token-by-token
# rendering stay observable in a browser test, while a whole answer still takes well under
# a second (a real model under gate load took up to 60 s).
_STREAM_DELAY_SECONDS = 0.01


def _context_markers(messages: list[Message]) -> list[int]:
    found = {int(n) for m in messages for n in _CONTEXT_LABEL_RE.findall(m.get("content", ""))}
    return sorted(found)


def _answer(messages: list[Message]) -> str:
    markers = _context_markers(messages)
    if not markers:
        return INSUFFICIENT_REPLY
    cites = " ".join(f"[{n}]" for n in markers)
    return f"Deterministic test answer {FAKE_ANSWER_MARKER} based on the retrieved sources {cites}."


def _last_user_content(messages: list[Message]) -> str:
    for message in reversed(messages):
        if message.get("role") == "user":
            return message.get("content", "")
    return ""


def _reply(messages: list[Message], call_type: str) -> str:
    if call_type == "answer":
        return _answer(messages)
    if call_type == "groundedness":
        return GROUNDEDNESS_REPLY
    if call_type == "rewrite":
        return _last_user_content(messages) or OTHER_REPLY
    return OTHER_REPLY


class FakeChat:
    """Deterministic :class:`rag_app.llm.ChatClient` (no network, no randomness)."""

    def chat(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str:
        return _reply(messages, call_type)

    def chat_stream(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        usage: Usage | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> Iterator[str]:
        words = _reply(messages, call_type).split(" ")
        for i, word in enumerate(words):
            if i:
                time.sleep(_STREAM_DELAY_SECONDS)
            yield word if i == len(words) - 1 else word + " "
        if usage is not None:
            # Same accounting shape as a real provider, so the per-user token budget and
            # cost paths see non-zero, deterministic counts.
            usage.add(
                Usage(
                    prompt_tokens=_estimate_prompt_tokens(messages),
                    completion_tokens=len(words),
                )
            )

    def chat_json(
        self,
        messages: list[Message],
        schema: type[SchemaT],
        *,
        fallback: SchemaT,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> SchemaT:
        return _chat_json_with_retry(
            fallback.model_dump_json, schema, fallback, call_type=call_type
        )
