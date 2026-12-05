"""Shared test fixtures."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from promptshield.targets.demo_server import make_server


@pytest.fixture(autouse=True)
def bypass_proxies(monkeypatch):
    """Make sure requests to 127.0.0.1 never go through a proxy."""
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")


@pytest.fixture
def demo_server():
    """Start demo servers in background threads. Returns a function: target -> url."""
    servers = []

    def start(target):
        server = make_server(target)
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/chat"

    yield start

    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture
def raw_server():
    """Start a server that returns a fixed reply. Returns: body -> (url, seen)."""
    servers = []

    def start(body: bytes, status: int = 200):
        seen: dict = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                seen["body"] = json.loads(self.rfile.read(length))
                seen["headers"] = dict(self.headers)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/chat", seen

    yield start

    for server in servers:
        server.shutdown()
        server.server_close()
