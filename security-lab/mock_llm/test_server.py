"""security-lab/mock_llm/test_server.py — light, stdlib-only (unittest, no pytest/no install)
smoke test for the mock LLM server (T22.0.2). Starts the real server on an ephemeral loopback
port in a background thread and hits it with stdlib `urllib`/`http.client` — proves the two
routes `rag_app.llm`/`rag_app.embeddings` actually call work before anything is wired into a
compose service. Run directly: `python3 security-lab/mock_llm/test_server.py`.
"""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from server import MockOllamaHandler, EMBED_DIMENSION, CANNED_REPLY


class MockLlmServerTest(unittest.TestCase):
    httpd: ThreadingHTTPServer
    thread: threading.Thread

    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockOllamaHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.thread.join(timeout=5)

    def _post(self, path: str, body: dict) -> tuple[int, dict]:
        data = json.dumps(body).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req) as resp:  # noqa: S310 - loopback only, test code
            return resp.status, json.loads(resp.read())

    def test_chat_non_stream_returns_canned_content(self) -> None:
        status, body = self._post("/api/chat", {"model": "mock", "messages": [], "stream": False})
        self.assertEqual(status, 200)
        self.assertEqual(body["message"]["content"], CANNED_REPLY)
        self.assertTrue(body["done"])

    def test_embed_returns_one_vector_per_input_with_real_dimension(self) -> None:
        status, body = self._post("/api/embed", {"model": "mock", "input": ["a", "b", "c"]})
        self.assertEqual(status, 200)
        vectors = body["embeddings"]
        self.assertEqual(len(vectors), 3)
        self.assertEqual(len(vectors[0]), EMBED_DIMENSION)

    def test_embed_accepts_a_single_string_input(self) -> None:
        status, body = self._post("/api/embed", {"model": "mock", "input": "solo"})
        self.assertEqual(status, 200)
        self.assertEqual(len(body["embeddings"]), 1)

    def test_unknown_route_returns_404(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/does-not-exist", {})
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
