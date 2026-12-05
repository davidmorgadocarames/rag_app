"""Digest of the embedding model served by Ollama (gate seed staleness, DA-B-9).

The gate seed stores document vectors made with one embedding model build. If Ollama later
serves a different build under the same name, query vectors no longer match the stored
ones and eval shifts silently, so ``gate.sh`` records the digest in ``seed.meta`` and fails
on a mismatch.

    python -m rag_app.devtools.ollama_digest [--host URL] [--model NAME]

Prints ``<model> <digest>``. Defaults: the app settings' ``OLLAMA_HOST`` / ``EMBED_MODEL``.
Exit 1 when Ollama is unreachable or does not serve the model.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

import httpx


def fetch_tags(host: str, *, timeout: float = 10) -> dict[str, Any]:
    """The raw ``/api/tags`` response from the Ollama server at ``host``. Raises
    ``httpx.HTTPError``/``ValueError`` on an unreachable host or a non-JSON body -- callers
    (this module's own ``main`` below, and ``rag_app.eval.exam_env.check_exam_env``, T15.17.2)
    catch those themselves so each can report the failure in its own idiom (SKIP vs FAIL).
    Pulled out of ``main`` (exam-v2-gate) so the exam-environment manifest check reuses this
    exact fetch instead of a second, separately-maintained copy of the same three lines."""
    response = httpx.get(f"{host.rstrip('/')}/api/tags", timeout=timeout)
    response.raise_for_status()
    result: dict[str, Any] = response.json()
    return result


def model_digest(tags: dict[str, Any], model: str) -> str | None:
    """Digest of ``model`` in an ``/api/tags`` response (a bare name means ``:latest``)."""
    wanted = {model} if ":" in model else {model, f"{model}:latest"}
    for entry in tags.get("models", []):
        if entry.get("name") in wanted or entry.get("model") in wanted:
            digest = entry.get("digest")
            return str(digest) if digest else None
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print the Ollama digest of a model.")
    parser.add_argument("--host")
    parser.add_argument("--model")
    args = parser.parse_args(argv)
    host, model = args.host, args.model
    if not host or not model:
        from rag_app.config import get_settings

        settings = get_settings()
        host = host or settings.ollama_host
        model = model or settings.embed_model
    try:
        tags = fetch_tags(host)
    except (httpx.HTTPError, ValueError) as exc:
        print(f"ollama_digest: {host} unreachable: {exc}", file=sys.stderr)
        return 1
    digest = model_digest(tags, model)
    if digest is None:
        print(f"ollama_digest: {model} not served by {host}", file=sys.stderr)
        return 1
    print(f"{model} {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
