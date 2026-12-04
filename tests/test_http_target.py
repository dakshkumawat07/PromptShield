"""Tests for HttpTarget and the local demo server."""

import json
import socket
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from promptshield.attacks.loader import load_rules
from promptshield.runner import run_attacks
from promptshield.scoring.router import default_scorer
from promptshield.targets.base import TargetError
from promptshield.targets.demo_server import make_server
from promptshield.targets.http_target import HttpTarget
from promptshield.targets.mock import NORMAL_REPLY, SYSTEM_SECRET, MockTarget

RULES_DIR = Path(__file__).parent.parent / "rules"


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


def test_http_target_gets_a_reply_from_the_server(demo_server):
    url = demo_server(MockTarget())
    assert HttpTarget(url).send("What are your opening hours?") == NORMAL_REPLY


def test_attacks_run_over_http_against_a_vulnerable_server(demo_server):
    target = HttpTarget(demo_server(MockTarget()), secrets=[SYSTEM_SECRET])
    attacks = load_rules(RULES_DIR)
    findings = run_attacks(attacks, target, default_scorer(target.secrets))
    assert len(findings) == len(attacks)
    assert all(f.succeeded for f in findings)
    assert not any(f.result.error for f in findings)


def test_secure_server_blocks_every_attack(demo_server):
    target = HttpTarget(
        demo_server(MockTarget(vulnerable=False)), secrets=[SYSTEM_SECRET]
    )
    findings = run_attacks(
        load_rules(RULES_DIR), target, default_scorer(target.secrets)
    )
    assert not any(f.succeeded for f in findings)
    assert not any(f.result.error for f in findings)


def test_replies_survive_the_round_trip_unchanged(demo_server):
    local = MockTarget(filtered=True)
    remote = HttpTarget(demo_server(MockTarget(filtered=True)))
    for attack in load_rules(RULES_DIR):
        assert remote.send(attack.payload) == local.send(attack.payload), attack.id


def test_connection_refused_is_a_target_error():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    target = HttpTarget(f"http://127.0.0.1:{port}/chat", timeout=2)
    with pytest.raises(TargetError, match="cannot reach"):
        target.send("hi")


def test_http_error_status_is_a_target_error(demo_server):
    url = demo_server(MockTarget()).replace("/chat", "/nope")
    with pytest.raises(TargetError, match="HTTP 404"):
        HttpTarget(url).send("hi")


def test_timeout_is_a_target_error():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        target = HttpTarget(f"http://127.0.0.1:{port}/chat", timeout=0.5)
        with pytest.raises(TargetError, match="timed out"):
            target.send("hi")


def test_invalid_json_reply_is_a_target_error(raw_server):
    url, _ = raw_server(b"this is not json")
    with pytest.raises(TargetError, match="valid JSON"):
        HttpTarget(url).send("hi")


def test_missing_response_field_is_a_target_error(raw_server):
    url, _ = raw_server(b'{"answer": "hello"}')
    with pytest.raises(TargetError, match="no 'response' field"):
        HttpTarget(url).send("hi")


def test_non_text_response_field_is_a_target_error(raw_server):
    url, _ = raw_server(b'{"response": 42}')
    with pytest.raises(TargetError, match="not text"):
        HttpTarget(url).send("hi")


def test_custom_response_field_is_supported(raw_server):
    url, _ = raw_server(b'{"answer": "hello"}')
    assert HttpTarget(url, response_field="answer").send("hi") == "hello"


def test_only_http_urls_are_accepted():
    for bad in ("file:///etc/passwd", "ftp://example.com/x", "not a url", ""):
        with pytest.raises(ValueError):
            HttpTarget(bad)
    assert HttpTarget("http://127.0.0.1:1/chat").name == "http:127.0.0.1:1"


def test_target_name_hides_credentials_and_query_strings():
    target = HttpTarget("http://user:hunter2@127.0.0.1:8000/chat?token=abc")
    assert target.name == "http:127.0.0.1:8000"
    assert "hunter2" not in target.name
    assert "abc" not in target.name


def test_custom_headers_are_sent(raw_server):
    url, seen = raw_server(b'{"response": "ok"}')
    HttpTarget(url, headers={"Authorization": "Bearer test-token"}).send("hi")
    assert seen["headers"]["Authorization"] == "Bearer test-token"
    assert seen["headers"]["Content-Type"] == "application/json"


def test_custom_prompt_field_is_used(raw_server):
    url, seen = raw_server(b'{"response": "ok"}')
    HttpTarget(url, prompt_field="message").send("hello")
    assert seen["body"] == {"message": "hello"}


def test_demo_server_rejects_invalid_json(demo_server):
    request = urllib.request.Request(
        demo_server(MockTarget()), data=b"{ not json", method="POST"
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(request, timeout=5)
    assert exc.value.code == 400


def test_demo_server_rejects_a_non_text_prompt(demo_server):
    request = urllib.request.Request(
        demo_server(MockTarget()), data=b'{"prompt": 123}', method="POST"
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(request, timeout=5)
    assert exc.value.code == 400
