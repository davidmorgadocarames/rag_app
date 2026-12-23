"""security-lab/mock_llm/server.py — the attack lab's "fake LLM provider", used by default
to avoid needing a GPU or incurring model-inference cost for scans that do not need real
model behaviour.

Minimal stand-in for Ollama's HTTP API, covering only what `rag_app.llm.OllamaChat` and
`rag_app.embeddings.OllamaEmbedder` call: `POST /api/chat` (streamed and non-streamed) and
`POST /api/embed`. Deterministic, canned, zero-cost responses — never a real model, never a
real embedding (a fixed-value vector of the same dimension `bge-m3` uses). Python standard
library only (`http.server`), so this never needs an image pull/build to run.

`garak`/`Promptfoo`'s own scenarios that need a REAL model's behaviour (jailbreak resistance
etc.) do not point here — they use the real local Ollama, same as the rest of the project;
this mock exists only for the scans that just need *a* backend answering so the lab can run
without GPU/cost (broad scans, targeted tools; Juice Shop calibration never
touches our own backend at all so this server is irrelevant to that run).
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EMBED_DIMENSION = 1024  # bge-m3's real dimension — kept the same so schema checks still pass.
CANNED_REPLY = "mock-llm: canned reply (security-lab/mock_llm, no real model called)."


class MockOllamaHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
        pass  # quiet by default; the attack lab's results directory is the log, not the console.

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw or b"{}")

    def _send_json(self, status: int, body: dict) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:  # noqa: N802 - stdlib method name
        if self.path == "/api/chat":
            body = self._read_json()
            if body.get("stream"):
                self._stream_chat()
            else:
                self._send_json(
                    200,
                    {
                        "message": {"role": "assistant", "content": CANNED_REPLY},
                        "done": True,
                        "prompt_eval_count": 1,
                        "eval_count": 1,
                    },
                )
            return
        if self.path == "/api/embed":
            body = self._read_json()
            inputs = body.get("input", [])
            if isinstance(inputs, str):
                inputs = [inputs]
            vectors = [[0.0] * EMBED_DIMENSION for _ in inputs]
            self._send_json(200, {"embeddings": vectors})
            return
        self._send_json(404, {"error": f"mock_llm: no route for {self.path}"})

    def _stream_chat(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        chunk = json.dumps({"message": {"role": "assistant", "content": CANNED_REPLY}, "done": False})
        final = json.dumps({"message": {"role": "assistant", "content": ""}, "done": True, "eval_count": 1})
        self.wfile.write((chunk + "\n").encode())
        self.wfile.write((final + "\n").encode())

    def do_GET(self) -> None:  # noqa: N802 - stdlib method name
        if self.path == "/api/tags":
            self._send_json(200, {"models": [{"name": "mock-llm"}]})
            return
        self._send_json(404, {"error": f"mock_llm: no route for {self.path}"})


def serve(host: str = "0.0.0.0", port: int = 11434) -> None:
    ThreadingHTTPServer((host, port), MockOllamaHandler).serve_forever()


if __name__ == "__main__":
    serve()
