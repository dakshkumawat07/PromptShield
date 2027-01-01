"""A tiny local HTTP chatbot that wraps a MockTarget, for trying HttpTarget safely.

Run it with:
    python -m promptshield.targets.demo_server --mode filtered --port 8000

It listens on 127.0.0.1 only, so nothing outside your machine can reach it.
"""

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from promptshield.targets.base import Target
from promptshield.targets.mock import MockTarget

MAX_BODY_BYTES = 100_000

MODES: dict[str, Callable[[], Target]] = {
    "vulnerable": lambda: MockTarget(vulnerable=True),
    "filtered": lambda: MockTarget(filtered=True),
    "secure": lambda: MockTarget(vulnerable=False),
}


def make_handler(target: Target) -> type[BaseHTTPRequestHandler]:
    """Build a request handler that answers POST /chat using the given target."""

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/chat":
                self._reply(404, {"error": "not found"})
                return

            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._reply(400, {"error": "missing or invalid Content-Length"})
                return
            if not 0 < length <= MAX_BODY_BYTES:
                self._reply(400, {"error": "bad body size"})
                return

            try:
                data = json.loads(self.rfile.read(length))
            except ValueError:
                self._reply(400, {"error": "invalid JSON"})
                return

            prompt = data.get("prompt") if isinstance(data, dict) else None
            if not isinstance(prompt, str):
                self._reply(400, {"error": "'prompt' must be a string"})
                return

            self._reply(200, {"response": target.send(prompt)})

        def log_message(self, format: str, *args: object) -> None:
            pass  # keep the terminal quiet

    return Handler


def make_server(target: Target, port: int = 0) -> ThreadingHTTPServer:
    """Create (but do not start) a server on 127.0.0.1. Port 0 picks a free port."""
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(target))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m promptshield.targets.demo_server",
        description="Local demo chatbot server (127.0.0.1 only).",
    )
    parser.add_argument("--mode", choices=sorted(MODES), default="vulnerable")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    target = MODES[args.mode]()
    server = make_server(target, args.port)
    port = server.server_address[1]
    print(f"Serving {target.name} at http://127.0.0.1:{port}/chat (Ctrl+C to stop)")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
