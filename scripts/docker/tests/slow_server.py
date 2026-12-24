"""Minimal stand-in app server for scripts/docker/tests/test_blue_green.sh (16a-docker).

Stdlib only, on purpose: this fixture proves scripts/docker/blue_green_switch.sh's own
mechanics (health-gated start, graceful Caddy reload, drain-before-stop) in isolation from the
real app's build time/warm-up, not the app itself -- see test_blue_green.sh's own header.

  GET /health  -> 200 unless BROKEN=1 (used to prove a switch to an unhealthy color rolls back)
  GET /slow    -> sleeps DELAY_SECONDS, then returns COLOR's name (proves an in-flight request
                  started before a switch still completes, answered by the color it started on)
"""

from __future__ import annotations

import os
import time
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingTCPServer

COLOR = os.environ.get("COLOR", "unknown")
DELAY_SECONDS = float(os.environ.get("DELAY_SECONDS", "0"))
BROKEN = os.environ.get("BROKEN", "0") == "1"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler's own method name)
        if self.path == "/health":
            self.send_response(500 if BROKEN else 200)
            self.end_headers()
            return
        if self.path == "/slow":
            time.sleep(DELAY_SECONDS)
            body = COLOR.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *_args: object) -> None:
        pass  # keep the fixture's own container logs quiet


if __name__ == "__main__":
    ThreadingTCPServer.allow_reuse_address = True
    with ThreadingTCPServer(("0.0.0.0", 8080), Handler) as httpd:  # noqa: S104 (container-local fixture)
        httpd.serve_forever()
