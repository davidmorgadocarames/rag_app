"""Chat clients for the LLM tier.

Two interchangeable providers implement the same ``ChatClient`` interface:
``OllamaChat`` (local qwen, the free/dev default) and ``AzureOpenAIChat`` (the hosted
cloud provider). ``make_chat_client`` picks one from ``LLM_PROVIDER`` (plus the test-only
``fake``, ``rag_app.llm_fake``, refused unless ``ENV=dev``). The HTTP call is
isolated from message building so callers/tests can construct prompts without a live
server.

``chat_json`` (T14.1.1/T14.1.2) is the structured-output variant both providers also
implement: Ollama via its ``format`` field pinned to the Pydantic model's JSON schema,
Azure OpenAI via ``response_format: {type: json_schema, strict: true}``. Both route
through the shared ``_chat_json_with_retry`` helper -- parse, validate against the
Pydantic model, one bounded retry, then the caller's safe ``fallback`` -- so a malformed
router/summary reply degrades gracefully instead of breaking the chat flow.
"""

from __future__ import annotations

import copy
import json
import logging
import re
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, NoReturn, Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from rag_app.config import Settings, get_settings

_TIMEOUT_SECONDS = 180

Message = dict[str, str]

# T14.1.1: the Pydantic model type a ``chat_json`` caller validates its reply against
# (router output, conversation summary, ...). Bound to ``BaseModel`` so both providers'
# ``chat_json`` can call ``.model_json_schema()`` / ``.model_validate()`` generically.
SchemaT = TypeVar("SchemaT", bound=BaseModel)

# T11.3.4: an early warning for a prompt that may not fit the explicit `num_ctx` passed for
# its call type (answer/groundedness, config.py). Ollama truncates a request that does not
# fit `num_ctx` SILENTLY (no error, no HTTP status) instead of failing, so without this the
# bug would be invisible. This logger is never configured with its own handler: a
# `.warning()` call is at/above `logging.lastResort`'s threshold (WARNING), so it reaches
# stderr even though this app never calls `logging.basicConfig` (unlike `rag_app.timing`'s
# INFO-level records, which needed `install_timing_log()` — T11.3.1 finding DA-11bA, block A).
logger = logging.getLogger("rag_app.llm")

# Deliberately crude (chars / 4): good enough to catch an order-of-magnitude misconfiguration
# (an oversized context silently truncated by Ollama) as an early warning, without adding a
# real tokenizer dependency just to log one.
_CHARS_PER_TOKEN_ESTIMATE = 4


def _estimate_prompt_tokens(messages: list[Message]) -> int:
    return sum(len(m.get("content", "")) for m in messages) // _CHARS_PER_TOKEN_ESTIMATE


def _warn_if_may_overflow(
    messages: list[Message], *, max_tokens: int | None, num_ctx: int | None, call_type: str
) -> None:
    """Log (never raise — Ollama itself does not) when a prompt may not fit ``num_ctx``.

    No PII (same discipline as ``rag_app.timing``): only the call type and token counts,
    never the message content.
    """
    if num_ctx is None:
        return
    estimated = _estimate_prompt_tokens(messages) + (max_tokens or 0)
    if estimated > num_ctx:
        logger.warning(
            "llm context may overflow num_ctx: call_type=%s estimated_tokens~%d num_ctx=%d"
            " (Ollama truncates context silently instead of failing — raise num_ctx or"
            " shrink the prompt)",
            call_type,
            estimated,
            num_ctx,
        )


@dataclass
class Usage:
    """Token accounting for one or more LLM calls (from Ollama's *_count fields).

    ``estimated``: set by a caller that filled this object with an
    approximation (prompt length + the interrupted call's ``max_tokens`` bound) instead of a
    real provider-reported count, because the stream was cut short before the final chunk
    (both providers report ``usage`` only there — see ``chat_stream``'s own callers). Never
    set by ``add()`` itself, which only ever combines real provider counts."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated: bool = False

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def add(self, other: Usage) -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens


class ChatClient(Protocol):
    """Structural interface shared by every LLM provider.

    Both ``OllamaChat`` and ``AzureOpenAIChat`` satisfy this; callers depend on the
    protocol, so swapping providers only changes ``make_chat_client``.
    """

    def chat(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str: ...

    def chat_stream(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        usage: Usage | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> Iterator[str]: ...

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
    ) -> SchemaT: ...


def _strict_json_schema(schema: type[BaseModel]) -> dict[str, Any]:
    """``schema.model_json_schema()`` tightened for Azure OpenAI's ``strict: true``
    structured-output mode, on every object sub-schema (top level, nested ``properties``,
    ``$defs`` and array ``items``):

    - ``additionalProperties: false`` (Pydantic does not set this on its own).
    - ``required`` listing **every** key in ``properties`` (DA-14-B1-1 fix). Azure's
      strict mode rejects a schema where any property is missing from ``required`` --
      optionality must instead be expressed via a nullable type, not by omission from
      ``required``. Pydantic's own ``model_json_schema()`` only ever puts a field with no
      default in ``required`` (e.g. ``Optional[str] = None`` is simply absent), so this
      must be patched in here rather than on the caller's model. This changes nothing
      about runtime validation: a field typed ``Optional[X] = None`` still accepts (and
      ``model_validate`` still produces) a ``null``/missing value for it -- Azure just
      requires the key to be *listed*, not that it always be non-null.

    Operates on a deep copy, never the dict ``model_json_schema()`` returns -- that dict
    must not be mutated in place (it may be a caller- or Pydantic-held reference)."""
    raw = copy.deepcopy(schema.model_json_schema())

    def _tighten(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                node["additionalProperties"] = False
                node["required"] = list(node["properties"].keys())
            for value in node.values():
                _tighten(value)
        elif isinstance(node, list):
            for item in node:
                _tighten(item)

    _tighten(raw)
    return raw


def _tag_call_type(exc: BaseException, call_type: str) -> None:
    """Attach ``call_type`` onto ``exc`` (part 2g, B.3's "record per-failure call_type"): a
    caller several layers up (``eval.azure_side_by_side``'s per-dialogue failure recording)
    can then report WHICH call type (router/answer/groundedness/memory/judge/...) was in
    flight when an Azure HTTP or parse error happened, without this module needing to know
    anything about that caller. ``exc.__dict__`` (never a typed attribute -- ``BaseException``
    has no ``call_type`` field, and mypy would reject assigning one) keeps this a plain,
    best-effort diagnostic tag, never a contract any exception type promises. Never overwrites
    an existing tag -- an exception re-raised through a nested call keeps the INNERMOST
    ``call_type``."""
    if "call_type" not in exc.__dict__:
        exc.__dict__["call_type"] = call_type


_URL_IN_HTTP_ERROR_MESSAGE_RE = re.compile(r"for url '[^']*'")


def _scrub_request_url(exc: httpx.HTTPStatusError) -> httpx.HTTPStatusError:
    """T15.4.8 (DEBT-070): ``httpx.HTTPStatusError``'s own auto-generated message
    (``Response.raise_for_status()``) embeds the FULL request URL -- for
    :class:`AzureOpenAIChat` that is ``{endpoint}/openai/deployments/{deployment}/...``, i.e.
    the Azure endpoint HOST and the DEPLOYMENT NAME, both sensitive (a deployment name can be
    specific enough to identify the environment). Returns a NEW ``HTTPStatusError`` with the
    SAME ``request``/``response`` objects (so a caller's ``exc.response.status_code`` check,
    e.g. :func:`_call_with_bounded_retries`, keeps working unchanged) but a message with the
    URL replaced -- so ``str(exc)``/an unhandled traceback never shows it, even for a future
    caller that does not follow this codebase's own established discipline of logging only
    ``type(exc).__name__`` for a caught exception, never its text (see e.g.
    ``eval.azure_side_by_side._diagnostic_info``'s identical reasoning)."""
    scrubbed_message = _URL_IN_HTTP_ERROR_MESSAGE_RE.sub("for url [redacted]", str(exc))
    return httpx.HTTPStatusError(scrubbed_message, request=exc.request, response=exc.response)


def _reraise_scrubbed(exc: Exception, call_type: str) -> NoReturn:
    """Shared by ``chat``/``chat_json``'s ``except`` blocks: tags ``call_type`` (part 2g) and
    re-raises -- an ``httpx.HTTPStatusError`` is first replaced with a URL-scrubbed copy
    (:func:`_scrub_request_url`), raised with ``from None`` so the ORIGINAL (URL-bearing)
    exception never appears in the traceback's ``__cause__`` chain either. Any other
    exception type is re-raised completely unchanged (never scrubbed -- only this one type is
    known to embed the URL, see :func:`_scrub_request_url`'s own docstring)."""
    if isinstance(exc, httpx.HTTPStatusError):
        scrubbed = _scrub_request_url(exc)
        _tag_call_type(scrubbed, call_type)
        raise scrubbed from None
    _tag_call_type(exc, call_type)
    raise exc


def _validate_json_content(content: str, schema: type[SchemaT]) -> SchemaT:
    """Parse ``content`` as JSON and validate it against ``schema``; raises
    ``json.JSONDecodeError``/``pydantic.ValidationError`` on failure (caught by
    ``_chat_json_with_retry``)."""
    data = json.loads(content)
    return schema.model_validate(data)


def _chat_json_with_retry(
    perform_call: Callable[[], str],
    schema: type[SchemaT],
    fallback: SchemaT,
    *,
    call_type: str,
) -> SchemaT:
    """T14.1.2: validate the structured reply, one bounded retry, then ``fallback``.

    Invalid JSON or a schema violation on the first attempt is retried once (two
    attempts total); a second failure returns the caller's safe ``fallback`` rather
    than raising -- a malformed router/summary reply must never break the chat flow.
    No prompt/response content is logged (same discipline as the rest of this module),
    only the call type, schema name and error class.

    DEBT-069 (2) fix (14.7-migration-live part 2g): a reasoning deployment's hidden tokens
    exhausting the whole bound before any visible content (:class:`AzureReasoningBudgetExhausted`,
    only ever raised when the client is ``reasoning_model=True`` -- see
    ``parse_azure_chat_response``) is now PART of this same validate/retry/fallback contract,
    logged with its own distinct reason rather than the generic "invalid output" message, instead
    of escaping this function and relying on every caller's own ``except Exception`` to catch it
    (which happened to be true for ``router.route``/``memory.summarize_turn`` today, but was never
    this function's own documented guarantee -- a future ``chat_json`` caller without that
    blanket catch would have broken on it)."""
    attempts = 2
    for attempt in range(1, attempts + 1):
        try:
            content = perform_call()
            return _validate_json_content(content, schema)
        except AzureReasoningBudgetExhausted:
            logger.warning(
                "chat_json reasoning budget exhausted (attempt %d/%d): call_type=%s schema=%s",
                attempt,
                attempts,
                call_type,
                schema.__name__,
            )
        except (json.JSONDecodeError, ValidationError) as exc:
            logger.warning(
                "chat_json invalid output (attempt %d/%d): call_type=%s schema=%s error=%s",
                attempt,
                attempts,
                call_type,
                schema.__name__,
                type(exc).__name__,
            )
    logger.warning(
        "chat_json falling back to the caller's default: call_type=%s schema=%s",
        call_type,
        schema.__name__,
    )
    return fallback


class OllamaChat:
    """Minimal client for the Ollama chat endpoint."""

    def __init__(self, host: str | None = None, model: str | None = None) -> None:
        settings = get_settings()
        self.host = (host or settings.ollama_host).rstrip("/")
        self.model = model or settings.llm_model
        self.keep_alive = settings.ollama_keep_alive
        # DEC-064: see config.py's own comment on `ollama_seed` -- always read from
        # settings (no constructor override; a fixed seed is a correctness property, not
        # a per-call choice).
        self.seed = settings.ollama_seed

    def _options(
        self, temperature: float, max_tokens: int | None, num_ctx: int | None
    ) -> dict[str, float | int]:
        options: dict[str, float | int] = {"temperature": temperature}
        if max_tokens is not None:
            options["num_predict"] = max_tokens
        if num_ctx is not None:
            options["num_ctx"] = num_ctx
        if self.seed is not None:
            options["seed"] = self.seed
        return options

    def chat(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str:
        """Send a chat request and return the assistant message content.

        ``num_ctx`` (T11.3.4) is explicit per call type; a request without it falls back to
        Ollama's own default (2048) rather than the currently loaded model's context —
        callers that need to stay on the same loaded context (config.py's note on
        ``num_ctx_answer``/``num_ctx_groundedness``) must always pass the same value.
        """
        _warn_if_may_overflow(messages, max_tokens=max_tokens, num_ctx=num_ctx, call_type=call_type)
        response = httpx.post(
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "messages": messages,
                "stream": False,
                "keep_alive": self.keep_alive,
                "options": self._options(temperature, max_tokens, num_ctx),
            },
            timeout=_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        content = response.json()["message"]["content"]
        if not isinstance(content, str):
            raise ValueError(f"unexpected chat response: {content!r}")
        return content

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
        """Stream the assistant response token-by-token.

        Yields content deltas as they arrive. If a ``usage`` accumulator is passed,
        the final token counts (``prompt_eval_count`` / ``eval_count``) are added to
        it once the stream completes. See ``chat`` for ``num_ctx``/``call_type``.
        """
        _warn_if_may_overflow(messages, max_tokens=max_tokens, num_ctx=num_ctx, call_type=call_type)
        with httpx.stream(
            "POST",
            f"{self.host}/api/chat",
            json={
                "model": self.model,
                "messages": messages,
                "stream": True,
                "keep_alive": self.keep_alive,
                "options": self._options(temperature, max_tokens, num_ctx),
            },
            timeout=_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if not line:
                    continue
                chunk = json.loads(line)
                delta = chunk.get("message", {}).get("content", "")
                if delta:
                    yield delta
                if chunk.get("done") and usage is not None:
                    usage.add(
                        Usage(
                            prompt_tokens=int(chunk.get("prompt_eval_count", 0)),
                            completion_tokens=int(chunk.get("eval_count", 0)),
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
        """Structured-output chat call (T14.1.1): Ollama's ``format`` field pinned to
        ``schema``'s JSON schema. ``num_ctx``/overflow-warning semantics match ``chat``
        (future router/summary callers that share the answer/groundedness keep-alive
        window must pin ``num_ctx`` the same way ``agentic.reformulate`` and
        ``eval.judge.judge_correctness`` already do -- see ``test_llm_bounds.py``). See
        module-level ``_chat_json_with_retry`` for the validate/retry/fallback contract
        (T14.1.2)."""
        _warn_if_may_overflow(messages, max_tokens=max_tokens, num_ctx=num_ctx, call_type=call_type)
        json_schema = schema.model_json_schema()

        def _call() -> str:
            response = httpx.post(
                f"{self.host}/api/chat",
                json={
                    "model": self.model,
                    "messages": messages,
                    "stream": False,
                    "keep_alive": self.keep_alive,
                    "format": json_schema,
                    "options": self._options(temperature, max_tokens, num_ctx),
                },
                timeout=_TIMEOUT_SECONDS,
            )
            response.raise_for_status()
            content = response.json()["message"]["content"]
            if not isinstance(content, str):
                raise ValueError(f"unexpected chat response: {content!r}")
            return content

        return _chat_json_with_retry(_call, schema, fallback, call_type=call_type)


class AzureReasoningBudgetExhausted(ValueError):
    """Raised by :func:`parse_azure_chat_response` when a REASONING-family deployment's
    hidden reasoning tokens consumed the entire ``max_completion_tokens`` bound, leaving no
    visible content at all (``finish_reason == "length"`` and ``content == ""``) --
    14.7-migration-live part 2e. Deliberately distinct from the generic ``ValueError`` this
    function raises for a genuinely malformed body: this is a well-understood, nameable
    outcome (the bound was too small for this call), not a parsing failure, so callers can
    report "reasoning budget exhausted" instead of masking it as a JSON/schema error. The
    message is a fixed, hard-coded literal -- never interpolates the response body, the
    endpoint or the key, so it is always safe to surface in a diagnostic (DA-14.7-migration-
    live-2a-2's "our own exception messages only, never str() of a third-party exception"
    rule).

    DEBT-069 (2) fix (part 2g): only ever raised when ``reasoning_model=True`` was passed to
    :func:`parse_azure_chat_response` -- see that function's own docstring. On the NON-reasoning
    path (today's gpt-4.1-mini), the exact same wire shape (empty ``content``,
    ``finish_reason=="length"``) is a plain output-bound truncation, not a "reasoning budget"
    anything, so it is no longer mislabeled with this reasoning-specific exception."""


def _record_provider_cache_usage(usage_payload: object) -> None:
    """T15.7.4 (cache-A follow-up, option 7): measures Azure's own prompt-caching usage
    (``usage.prompt_tokens_details.cached_tokens``) on the REAL response payload via
    ``rag_app.cache.extract_provider_cache_usage`` -- telemetry only, best effort: a
    missing/malformed ``usage`` field (Ollama never has this field at all; an older Azure
    OpenAI API version) or any failure inside the metric call itself must never break a
    chat response that otherwise succeeded."""
    if not isinstance(usage_payload, dict):
        return
    from rag_app.cache import extract_provider_cache_usage

    try:
        extract_provider_cache_usage(usage_payload)
    except Exception:  # noqa: BLE001 - telemetry only, see this function's own docstring
        logger.warning("provider cache usage not recorded (malformed usage payload)")


def parse_azure_chat_response(data: dict[str, Any], *, reasoning_model: bool = False) -> str:
    """Extract the assistant message content from an Azure OpenAI chat response.

    ``reasoning_model`` (DEBT-069 (2) fix, part 2g) gates :class:`AzureReasoningBudgetExhausted`:
    when the response is well-formed but hidden reasoning tokens consumed the whole output bound
    before any visible content was produced, this raises that exception ONLY when the CALLER is
    a reasoning deployment (``reasoning_model=True``) -- otherwise it is the non-reasoning path's
    own plain output-bound truncation and this simply returns the (empty) ``content`` string like
    any other short/empty reply, exactly as it always did before this exception existed. Still
    raises the generic ``ValueError`` below for a genuinely malformed body either way.
    """
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ValueError(f"unexpected azure chat response: {data!r}")
    choice = choices[0]
    content = choice.get("message", {}).get("content")
    if not isinstance(content, str):
        raise ValueError(f"unexpected azure chat response: {data!r}")
    if reasoning_model and content == "" and choice.get("finish_reason") == "length":
        raise AzureReasoningBudgetExhausted(
            "reasoning deployment exhausted its token budget before producing any visible "
            "content (finish_reason=length, content empty) -- raise max_completion_tokens"
        )
    return content


# --- T15.4.9 (block 15-D, DEBT-071): per-deployment pacing + bounded 429 retry -------------
#
# Reuses the SHAPE of ``eval.azure_side_by_side``'s own ``_DeploymentPacer``/
# ``_call_with_bounded_retries`` (part 2g) -- that module is eval-only tooling, never
# imported FROM production code (the dependency must only ever point eval -> production,
# never the reverse), so this is an independent, production copy rather than a shared
# import; both are intentionally kept parallel, not merged, until a real third caller would
# justify extracting a shared module (not done here, see the debt register for the dedup
# follow-up). Unlike the eval tool's version, there is no cost-guard reservation here -- just
# pacing and retry, around the SAME ``httpx.post``/``httpx.stream`` calls ``chat``/
# ``chat_json``/``chat_stream`` already made.

_AZURE_TOKENS_PER_MINUTE_DEFAULT = 10_000.0
_AZURE_RATE_WINDOW_SECONDS = 60.0
_AZURE_MAX_RETRIES_ON_429 = 3
_AZURE_DEFAULT_RETRY_BACKOFF_SECONDS = 2.0
# A defensive fallback only -- every real call site in this codebase always passes an
# explicit `max_tokens`/`max_completion_tokens` bound (DA-31b-3).
_AZURE_DEFAULT_WORST_CASE_TOKENS = 2048.0

_RATELIMIT_REMAINING_REQUESTS_HEADER = "x-ratelimit-remaining-requests"
_RATELIMIT_REMAINING_TOKENS_HEADER = "x-ratelimit-remaining-tokens"
_RETRY_AFTER_HEADER = "retry-after"
_RETRY_AFTER_MS_HEADER = "retry-after-ms"
# L6 fix: a quota-exhausted deployment can answer a 429 with an arbitrarily large
# `retry-after`/`retry-after-ms` value -- sleeping it uncapped would hold the request's
# worker thread (and, for a request kept alive by SSE keep-alives, the whole stream) for
# however long the server says. Capped here instead of removing the header-driven wait
# entirely: honouring a SHORT real `retry-after` is still the better-behaved choice, only an
# unreasonably long one is refused.
_MAX_RETRY_AFTER_SECONDS = 10.0


def _header_float(response: httpx.Response, header: str) -> float | None:
    """Never raises -- a lightweight test double (or any response-like object with no
    ``.headers`` at all) is treated the same as a real response carrying neither rate-limit
    header."""
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    value = headers.get(header)
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _retry_after_seconds(response: httpx.Response, *, default: float) -> float:
    """``retry-after-ms`` (higher precision) wins over ``retry-after`` (whole seconds);
    falls back to ``default`` when the response carries neither. Never negative, and never
    more than :data:`_MAX_RETRY_AFTER_SECONDS` (L6 fix -- the server-supplied value is NOT
    trusted to be reasonable)."""
    ms = _header_float(response, _RETRY_AFTER_MS_HEADER)
    if ms is not None:
        return min(max(0.0, ms / 1000.0), _MAX_RETRY_AFTER_SECONDS)
    seconds = _header_float(response, _RETRY_AFTER_HEADER)
    if seconds is not None:
        return min(max(0.0, seconds), _MAX_RETRY_AFTER_SECONDS)
    return min(default, _MAX_RETRY_AFTER_SECONDS)


@dataclass
class _AzureDeploymentPacer:
    """Per-deployment token-bucket pacing: BEFORE a call, if this deployment's estimated
    remaining per-minute token budget would not cover this call's own worst-case bound,
    sleep until the next minute window instead of firing and hoping. Budget defaults to
    :data:`_AZURE_TOKENS_PER_MINUTE_DEFAULT` until a REAL response reports
    ``x-ratelimit-remaining-tokens``/``x-ratelimit-remaining-requests``, which then replaces
    the estimate with Azure's own number for the rest of that window."""

    tokens_per_minute: float = _AZURE_TOKENS_PER_MINUTE_DEFAULT
    _window_start: float = field(default_factory=time.monotonic, repr=False)
    _tokens_used: float = field(default=0.0, repr=False)
    _last_remaining_tokens: float | None = field(default=None, repr=False)
    _last_remaining_requests: float | None = field(default=None, repr=False)

    def wait_before_call(self, worst_case_tokens: float, *, sleep: Callable[[float], None]) -> None:
        now = time.monotonic()
        elapsed = now - self._window_start
        if elapsed >= _AZURE_RATE_WINDOW_SECONDS:
            self._reset_window(now)
            elapsed = 0.0
        tokens_budget_left = (
            self._last_remaining_tokens
            if self._last_remaining_tokens is not None
            else self.tokens_per_minute - self._tokens_used
        )
        out_of_requests = (
            self._last_remaining_requests is not None and self._last_remaining_requests <= 0
        )
        if worst_case_tokens > tokens_budget_left or out_of_requests:
            wait_s = _AZURE_RATE_WINDOW_SECONDS - elapsed
            if wait_s > 0:
                sleep(wait_s)
            self._reset_window(time.monotonic())
        self._tokens_used += worst_case_tokens

    def observe_response(self, response: httpx.Response) -> None:
        remaining_tokens = _header_float(response, _RATELIMIT_REMAINING_TOKENS_HEADER)
        if remaining_tokens is not None:
            self._last_remaining_tokens = remaining_tokens
        remaining_requests = _header_float(response, _RATELIMIT_REMAINING_REQUESTS_HEADER)
        if remaining_requests is not None:
            self._last_remaining_requests = remaining_requests

    def _reset_window(self, now: float) -> None:
        self._window_start = now
        self._tokens_used = 0.0
        self._last_remaining_tokens = None
        self._last_remaining_requests = None


_AZURE_PACERS: dict[str, _AzureDeploymentPacer] = {}


def _pacer_for_deployment(deployment: str) -> _AzureDeploymentPacer:
    return _AZURE_PACERS.setdefault(deployment, _AzureDeploymentPacer())


def reset_azure_pacers_for_tests() -> None:
    """Clears the module-level pacer registry -- tests only (a real process keeps one pacer
    per deployment for its whole life; a test that asserts pacing behaviour needs a FRESH
    window, same reasoning as any other module-level-state reset helper in this codebase)."""
    _AZURE_PACERS.clear()


def _call_with_bounded_retries(
    fn: Callable[[], httpx.Response], *, max_retries: int = _AZURE_MAX_RETRIES_ON_429
) -> httpx.Response:
    """Up to ``max_retries`` retries, only on HTTP 429. Waits the time Azure's own
    ``retry-after``/``retry-after-ms`` header indicates before each retry, falling back to a
    short growing backoff when neither header is present. A 429 past ``max_retries`` (or any
    other error) propagates -- never a silent infinite loop (T15.4.9's "the router/answer
    degrade gracefully when retries run out": the caller sees the SAME ``httpx.HTTPStatusError``
    it always would have, now only after genuinely exhausting the bounded retry budget)."""
    attempt = 0
    while True:
        try:
            response = fn()
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 429 or attempt >= max_retries:
                raise
            wait_s = _retry_after_seconds(
                exc.response, default=_AZURE_DEFAULT_RETRY_BACKOFF_SECONDS * (attempt + 1)
            )
            time.sleep(wait_s)
            attempt += 1


class AzureOpenAIChat:
    """Client for Azure OpenAI chat completions (the hosted cloud provider).

    Hand-rolled on httpx to mirror ``OllamaChat`` exactly — same synchronous
    signatures, same delta-streaming with optional token accounting — so the two
    providers stay visibly parallel and no extra dependency is needed.
    """

    def __init__(
        self,
        endpoint: str | None = None,
        api_key: str | None = None,
        deployment: str | None = None,
        api_version: str | None = None,
        reasoning_model: bool | None = None,
    ) -> None:
        settings = get_settings()
        self.endpoint = (endpoint or settings.azure_openai_endpoint).rstrip("/")
        self.api_key = api_key or settings.azure_openai_api_key
        self.deployment = deployment or settings.azure_openai_deployment
        self.reasoning_model = (
            settings.azure_openai_reasoning_model if reasoning_model is None else reasoning_model
        )
        # DA-14.7-migration-1: a reasoning-family deployment may need its OWN api-version
        # (`azure_openai_reasoning_api_version`, config.py) -- read only when this client is
        # actually in reasoning-model mode, so the non-reasoning gpt-4.1-mini path's
        # `azure_openai_api_version` is completely unaffected either way.
        self.api_version = api_version or (
            settings.azure_openai_reasoning_api_version
            if self.reasoning_model
            else settings.azure_openai_api_version
        )

    def _url(self) -> str:
        return (
            f"{self.endpoint}/openai/deployments/{self.deployment}"
            f"/chat/completions?api-version={self.api_version}"
        )

    def _paced_post(self, body: dict[str, Any], max_tokens: int | None) -> httpx.Response:
        """T15.4.9 (DEBT-071): paces this deployment's calls (proactive, before firing) and
        retries a 429 up to :data:`_AZURE_MAX_RETRIES_ON_429` times honouring
        ``retry-after``/``retry-after-ms``. ``max_tokens`` (``None`` falls back to
        :data:`_AZURE_DEFAULT_WORST_CASE_TOKENS`, a defensive default -- every real call site
        in this codebase always passes an explicit bound) is the worst-case output size the
        pacer reserves against; the real usage, once known, has no bearing on THIS call's own
        pacing (the NEXT call on this deployment benefits from Azure's own
        ``x-ratelimit-remaining-*`` headers via :meth:`_AzureDeploymentPacer.observe_response`
        instead)."""
        pacer = _pacer_for_deployment(self.deployment)
        worst_case = (
            float(max_tokens) if max_tokens is not None else _AZURE_DEFAULT_WORST_CASE_TOKENS
        )
        pacer.wait_before_call(worst_case, sleep=time.sleep)

        def _attempt() -> httpx.Response:
            return httpx.post(
                self._url(), headers=self._headers(), json=body, timeout=_TIMEOUT_SECONDS
            )

        response = _call_with_bounded_retries(_attempt)
        pacer.observe_response(response)
        return response

    def _headers(self) -> dict[str, str]:
        return {"api-key": self.api_key, "Content-Type": "application/json"}

    def _body(
        self,
        messages: list[Message],
        temperature: float,
        max_tokens: int | None,
        *,
        stream: bool,
    ) -> dict[str, Any]:
        """Build the Chat Completions request body.

        ``self.reasoning_model`` (DEBT-036 migration prep, off by default — see
        ``config.py``'s ``azure_openai_reasoning_model``) switches to the shape the Azure
        OpenAI reasoning-model family (o-series, gpt-5) requires: ``max_completion_tokens``
        instead of ``max_tokens``, and no ``temperature`` field at all (these models reject
        any custom sampling temperature, including resending the default). The non-reasoning
        family (today's gpt-4.1-mini) keeps the original ``max_tokens``/``temperature`` shape
        unchanged.
        """
        body: dict[str, Any] = {"messages": messages, "stream": stream}
        if self.reasoning_model:
            if max_tokens is not None:
                body["max_completion_tokens"] = max_tokens
        else:
            body["temperature"] = temperature
            if max_tokens is not None:
                body["max_tokens"] = max_tokens
        if stream:
            body["stream_options"] = {"include_usage": True}
        return body

    def _json_body(
        self,
        messages: list[Message],
        temperature: float,
        max_tokens: int | None,
        schema: type[BaseModel],
    ) -> dict[str, Any]:
        body = self._body(messages, temperature, max_tokens, stream=False)
        body["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": schema.__name__,
                "schema": _strict_json_schema(schema),
                "strict": True,
            },
        }
        return body

    def chat(
        self,
        messages: list[Message],
        *,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        num_ctx: int | None = None,
        call_type: str = "unknown",
    ) -> str:
        """Send a chat request and return the assistant message content.

        ``num_ctx`` is accepted (the same ``ChatClient`` shape as ``OllamaChat``) but unused:
        Azure OpenAI's context window is fixed by the deployment, not by a per-request option
        (T11.3.4 — see config.py's ``num_ctx_answer`` note). ``call_type`` is used to tag any
        exception this call raises (part 2g, :func:`_tag_call_type`) for a caller several
        layers up to report which call type failed.

        T15.4.9 (DEBT-071): paced per deployment and 429-retried (bounded) via
        :meth:`_paced_post` -- see that method's own docstring.
        """
        try:
            response = self._paced_post(
                self._body(messages, temperature, max_tokens, stream=False), max_tokens
            )
            body = response.json()
            _record_provider_cache_usage(body.get("usage"))
            return parse_azure_chat_response(body, reasoning_model=self.reasoning_model)
        except Exception as exc:
            _reraise_scrubbed(exc, call_type)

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
        """Stream the assistant response token-by-token (Server-Sent Events).

        Yields content deltas as they arrive. If a ``usage`` accumulator is passed,
        the token counts from the final ``usage`` chunk are added to it (Azure emits
        them because ``stream_options.include_usage`` is set). ``num_ctx``/``call_type``:
        see ``chat``.

        T15.4.9 (DEBT-071): proactively PACED per deployment (same
        :class:`_AzureDeploymentPacer` ``chat``/``chat_json`` use), but **not bounded-429-
        retried** here -- a self-reported boundary (also in the ADR): retrying a
        Server-Sent-Events stream safely would need buffering/re-emitting whatever partial
        content a failed attempt already yielded, or guaranteeing the caller never saw any
        of it, which this generator's current shape (``yield`` straight from the open
        connection) does not support without a larger refactor. A 429 here propagates
        immediately as ``httpx.HTTPStatusError``, same as before this block, and the pacing
        this call DOES get still reduces how often that happens in the first place. ``chat``/
        ``chat_json`` (never user-facing mid-stream) get the full bounded retry.
        """
        pacer = _pacer_for_deployment(self.deployment)
        worst_case = (
            float(max_tokens) if max_tokens is not None else _AZURE_DEFAULT_WORST_CASE_TOKENS
        )
        pacer.wait_before_call(worst_case, sleep=time.sleep)
        with httpx.stream(
            "POST",
            self._url(),
            headers=self._headers(),
            json=self._body(messages, temperature, max_tokens, stream=True),
            timeout=_TIMEOUT_SECONDS,
        ) as response:
            response.raise_for_status()
            pacer.observe_response(response)
            for line in response.iter_lines():
                if not line or not line.startswith("data:"):
                    continue
                payload = line[len("data:") :].strip()
                if payload == "[DONE]":
                    break
                chunk = json.loads(payload)
                choices = chunk.get("choices", [])
                if choices:
                    delta = choices[0].get("delta", {}).get("content", "")
                    if delta:
                        yield delta
                chunk_usage = chunk.get("usage")
                if chunk_usage and usage is not None:
                    usage.add(
                        Usage(
                            prompt_tokens=int(chunk_usage.get("prompt_tokens", 0)),
                            completion_tokens=int(chunk_usage.get("completion_tokens", 0)),
                        )
                    )
                if chunk_usage:
                    _record_provider_cache_usage(chunk_usage)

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
        """Structured-output chat call (T14.1.1): Azure OpenAI's
        ``response_format: {type: json_schema, strict: true}``, with
        ``additionalProperties: false`` added to every object sub-schema (see
        ``_strict_json_schema`` -- Azure's strict mode requires it, Pydantic does not
        set it). ``num_ctx`` accepted and unused -- see ``chat``. See module-level
        ``_chat_json_with_retry`` for the validate/retry/fallback contract (T14.1.2, extended
        by DEBT-069 (2)/part 2g to also cover :class:`AzureReasoningBudgetExhausted`). Any
        exception that still escapes that contract (e.g. an HTTP error) is tagged with
        ``call_type`` (:func:`_tag_call_type`) before propagating.

        T15.4.9 (DEBT-071): paced per deployment and 429-retried (bounded) via
        :meth:`_paced_post`, same as ``chat`` -- each of ``_chat_json_with_retry``'s own
        (separate, schema-validation) retries makes its OWN fresh paced/429-retried attempt.
        """

        def _call() -> str:
            try:
                response = self._paced_post(
                    self._json_body(messages, temperature, max_tokens, schema), max_tokens
                )
                body = response.json()
                _record_provider_cache_usage(body.get("usage"))
                return parse_azure_chat_response(body, reasoning_model=self.reasoning_model)
            except Exception as exc:
                _reraise_scrubbed(exc, call_type)

        return _chat_json_with_retry(_call, schema, fallback, call_type=call_type)


def make_chat_client(
    settings: Settings | None = None, *, model_override: str | None = None
) -> ChatClient:
    """Return the chat client selected by ``LLM_PROVIDER`` (default: local Ollama).

    ``model_override`` (T15.16.1, block 15-model-be): picks a specific model/deployment name
    for whichever provider ``LLM_PROVIDER`` already selects -- e.g. the model catalogue's
    ``rag_app.models_catalog.catalog.build_chat_client`` passes a catalogue entry's own
    ``engine_model_name`` here. The PROVIDER itself is never inferred from the override
    string (an override can only pick a model/deployment WITHIN the already-configured
    provider); ``None`` (the default) keeps today's exact behaviour -- each client falls back
    to ``settings.llm_model``/``settings.azure_openai_deployment`` as before.
    """
    settings = settings or get_settings()
    provider = settings.llm_provider
    if provider == "ollama":
        return OllamaChat(model=model_override)
    if provider == "azure_openai":
        return AzureOpenAIChat(deployment=model_override)
    if provider == "fake":
        # T16.3.3/DEC-170: test-only provider. Refused here too (not only by
        # config.validate_api_settings at API start-up) so a Job/CLI that never runs the API
        # checks cannot reach it either; ENV defaults to "prod", so only an explicit ENV=dev
        # passes (fail closed).
        if settings.env != "dev":
            raise ValueError("LLM_PROVIDER=fake is test-only and is refused unless ENV=dev")
        from rag_app.llm_fake import FakeChat

        return FakeChat()
    raise ValueError(
        f"unknown LLM_PROVIDER: {provider!r} (expected 'ollama', 'azure_openai' or 'fake')"
    )
