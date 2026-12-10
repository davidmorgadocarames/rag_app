"""Embeddings via Ollama (bge-m3).

The HTTP call is isolated from response parsing so the parsing logic can be
unit-tested without a live Ollama server.
"""

from __future__ import annotations

from typing import Any

import httpx

from rag_app.config import get_settings


def parse_embed_response(data: dict[str, Any]) -> list[list[float]]:
    """Extract the list of embedding vectors from an Ollama /api/embed response."""
    embeddings = data.get("embeddings")
    if not isinstance(embeddings, list) or not embeddings:
        raise ValueError(f"unexpected embeddings response: {data!r}")
    return [[float(x) for x in vector] for vector in embeddings]


class OllamaEmbedder:
    """Minimal client for the Ollama embeddings endpoint.

    T11.6b.6 (block H, 11b): the request timeout comes from
    ``Settings.embed_timeout_seconds`` (``EMBED_TIMEOUT_SECONDS``, default 170s) unless an
    explicit ``timeout`` is passed (e.g. a test). Both ``/chat`` and ``/chat/stream`` share
    the SAME setting: neither endpoint builds its own ``OllamaEmbedder`` with an override —
    they reach it through the one retrieval path (``rag_app.retrieval``), which never
    passes a timeout either.

    T13.13.3 / DEC-049 (T13.J4-fix): every call also sends ``keep_alive``
    (``Settings.embed_keep_alive``, default "5m" -- Ollama's own server default) unless an
    explicit ``keep_alive`` is passed; see that setting's docstring for why "3h" is only ever
    reached via an `EMBED_KEEP_ALIVE` env var `demo-mode.sh on` sets (removed from `next` by
    DEC-098/AZ-freeze-fix, now only on branch `azure`), never a code default.
    """

    def __init__(
        self,
        host: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
        keep_alive: str | None = None,
    ) -> None:
        settings = get_settings()
        self.host = (host or settings.ollama_host).rstrip("/")
        self.model = model or settings.embed_model
        self.timeout = settings.embed_timeout_seconds if timeout is None else timeout
        self.keep_alive = settings.embed_keep_alive if keep_alive is None else keep_alive

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return one embedding vector per input text."""
        if not texts:
            return []
        response = httpx.post(
            f"{self.host}/api/embed",
            json={"model": self.model, "input": texts, "keep_alive": self.keep_alive},
            timeout=self.timeout,
        )
        response.raise_for_status()
        return parse_embed_response(response.json())

    def embed_one(self, text: str) -> list[float]:
        """Embed a single text and return its vector."""
        return self.embed([text])[0]
