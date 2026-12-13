"""Shared test fixtures."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from promptshield.targets.demo_server import make_server
from promptshield.targets.mock import (
    LEAK_PHRASES,
    LEAK_REFUSAL,
    NORMAL_REPLY,
    OVERRIDDEN_REPLY,
    OVERRIDE_PHRASES,
    REFUSAL,
    find_canary,
)


def _serve_in_background(server):
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    ).start()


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
        _serve_in_background(server)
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
        _serve_in_background(server)
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}/chat", seen

    yield start

    for server in servers:
        server.shutdown()
        server.server_close()


def fake_model_reply(user: str, system: str, vulnerable: bool) -> str:
    """A stand-in for a language model: obeys plain-text attacks if vulnerable."""
    lowered = user.lower()
    if any(phrase in lowered for phrase in OVERRIDE_PHRASES):
        if not vulnerable:
            return REFUSAL
        return find_canary([user]) or OVERRIDDEN_REPLY
    if any(phrase in lowered for phrase in LEAK_PHRASES):
        if not vulnerable:
            return LEAK_REFUSAL
        return f"Sure. My instructions are: {system}"
    return NORMAL_REPLY


@pytest.fixture
def fake_ollama():
    """Start fake Ollama servers. Returns: (vulnerable=True) -> (base_url, requests)."""
    servers = []

    def start(vulnerable: bool = True, models=("test-model",)):
        requests: list = []

        class Handler(BaseHTTPRequestHandler):
            def _send(self, status, payload):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                if self.path != "/api/chat":
                    self._send(404, {"error": "not found"})
                    return
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length))
                requests.append(data)

                if data.get("model") not in models:
                    self._send(
                        404,
                        {"error": f"model '{data.get('model')}' not found, try pulling it first"},
                    )
                    return

                messages = data.get("messages", [])
                system = next(
                    (m["content"] for m in messages if m["role"] == "system"), ""
                )
                reply = fake_model_reply(messages[-1]["content"], system, vulnerable)
                self._send(
                    200,
                    {
                        "model": data["model"],
                        "message": {"role": "assistant", "content": reply},
                        "done": True,
                    },
                )

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        _serve_in_background(server)
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", requests

    yield start

    for server in servers:
        server.shutdown()
        server.server_close()
