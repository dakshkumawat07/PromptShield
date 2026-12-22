"""Tests for automatic retries of flaky targets."""

import socket
import ssl
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from promptshield.cli import main
from promptshield.config import ConfigError, load_config
from promptshield.targets.base import TargetError
from promptshield.targets.http_target import HttpTarget
from promptshield.targets.ollama_target import OllamaTarget
from promptshield.targets.transport import post_json

INJECTION = str(Path(__file__).parent.parent / "rules" / "prompt_injection.json")
OK_BODY = b'{"response": "ok"}'
NO_WAIT = {"Retry-After": "0"}


@pytest.fixture
def flaky_server():
    """Servers that fail on purpose first. Returns: (plan, ok_body) -> (url, state).

    `plan` is a list of (status, headers) answers given before the first success.
    """
    servers = []

    def start(plan, ok_body=OK_BODY):
        state = {"calls": 0}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                index = state["calls"]
                state["calls"] += 1
                if index < len(plan):
                    status, headers = plan[index]
                    body = b'{"error": "try later"}'
                else:
                    status, headers, body = 200, {}, ok_body
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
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
        return f"http://127.0.0.1:{server.server_address[1]}/chat", state

    yield start

    for server in servers:
        server.shutdown()
        server.server_close()


def post(url, retries, sleeps, backoff=0.5, timeout=5):
    """post_json with a fake sleep that records the waits instead of waiting."""
    return post_json(
        url,
        {"prompt": "hi"},
        headers={"Content-Type": "application/json"},
        timeout=timeout,
        name="test-target",
        retries=retries,
        backoff=backoff,
        sleep=sleeps.append,
    )


def test_a_success_needs_no_retry(flaky_server):
    url, state = flaky_server([])
    sleeps = []
    assert post(url, 3, sleeps) == {"response": "ok"}
    assert state["calls"] == 1
    assert sleeps == []


def test_server_errors_are_retried_until_they_succeed(flaky_server):
    url, state = flaky_server([(503, {}), (500, {})])
    sleeps = []
    assert post(url, 3, sleeps) == {"response": "ok"}
    assert state["calls"] == 3
    assert sleeps == [0.5, 1.0]


def test_it_gives_up_after_the_last_retry(flaky_server):
    url, state = flaky_server([(503, {})] * 5)
    sleeps = []
    with pytest.raises(TargetError, match="HTTP 503.*gave up after 3 attempts"):
        post(url, 2, sleeps)
    assert state["calls"] == 3
    assert len(sleeps) == 2


def test_without_retries_the_error_has_no_attempt_note(flaky_server):
    url, state = flaky_server([(503, {})])
    with pytest.raises(TargetError) as exc:
        post(url, 0, [])
    assert "gave up" not in str(exc.value)
    assert state["calls"] == 1


def test_client_errors_are_not_retried(flaky_server):
    url, state = flaky_server([(404, {})])
    sleeps = []
    with pytest.raises(TargetError, match="HTTP 404"):
        post(url, 3, sleeps)
    assert state["calls"] == 1
    assert sleeps == []


def test_rate_limits_are_retried_and_retry_after_is_honoured(flaky_server):
    url, _ = flaky_server([(429, {"Retry-After": "2"})])
    sleeps = []
    assert post(url, 1, sleeps) == {"response": "ok"}
    assert sleeps == [2.0]


def test_a_huge_retry_after_is_capped(flaky_server):
    url, _ = flaky_server([(503, {"Retry-After": "9999"})])
    sleeps = []
    post(url, 1, sleeps)
    assert sleeps == [30.0]


def test_a_nonsense_retry_after_falls_back_to_the_backoff(flaky_server):
    url, _ = flaky_server([(503, {"Retry-After": "soon"})])
    sleeps = []
    post(url, 1, sleeps)
    assert sleeps == [0.5]


def test_backoff_doubles_and_is_capped(flaky_server):
    url, _ = flaky_server([(503, {})] * 7)
    sleeps = []
    with pytest.raises(TargetError):
        post(url, 6, sleeps, backoff=4)
    assert sleeps == [4.0, 8.0, 10.0, 10.0, 10.0, 10.0]


def test_connection_errors_are_retried():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    sleeps = []
    with pytest.raises(TargetError, match="cannot reach"):
        post(f"http://127.0.0.1:{port}/chat", 2, sleeps, timeout=1)
    assert len(sleeps) == 2


def test_timeouts_are_retried():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        port = listener.getsockname()[1]
        sleeps = []
        with pytest.raises(TargetError, match="timed out"):
            post(f"http://127.0.0.1:{port}/chat", 1, sleeps, timeout=0.3)
        assert len(sleeps) == 1


def test_certificate_errors_are_not_retried(monkeypatch):
    def broken_urlopen(*args, **kwargs):
        raise urllib.error.URLError(ssl.SSLError("certificate verify failed"))

    monkeypatch.setattr("urllib.request.urlopen", broken_urlopen)
    sleeps = []
    with pytest.raises(TargetError, match="cannot reach"):
        post("https://example.invalid/chat", 3, sleeps)
    assert sleeps == []


def test_invalid_json_is_not_retried(flaky_server):
    url, state = flaky_server([], ok_body=b"not json")
    sleeps = []
    with pytest.raises(TargetError, match="valid JSON"):
        post(url, 3, sleeps)
    assert state["calls"] == 1
    assert sleeps == []


def test_http_target_retries_transient_failures(flaky_server):
    url, state = flaky_server([(503, {})])
    target = HttpTarget(url, retries=2, backoff=0.01)
    assert target.send("hi") == "ok"
    assert state["calls"] == 2


def test_http_target_fails_fast_without_retries(flaky_server):
    url, state = flaky_server([(503, {})])
    with pytest.raises(TargetError, match="HTTP 503"):
        HttpTarget(url).send("hi")
    assert state["calls"] == 1


def test_ollama_target_retries_transient_failures(flaky_server):
    body = b'{"message": {"role": "assistant", "content": "hello"}}'
    url, state = flaky_server([(502, {})], ok_body=body)
    target = OllamaTarget(
        "test-model", base_url=url.removesuffix("/chat"), retries=1, backoff=0.01
    )
    assert target.send("hi") == "hello"
    assert state["calls"] == 2


def test_retries_must_be_a_whole_number_from_0_to_10():
    for bad in (-1, 11, 1.5, True):
        with pytest.raises(ValueError, match="retries"):
            HttpTarget("http://127.0.0.1:1/chat", retries=bad)
        with pytest.raises(ValueError, match="retries"):
            OllamaTarget("m", retries=bad)
    HttpTarget("http://127.0.0.1:1/chat", retries=10)


def test_the_cli_retries_option_recovers_from_a_flaky_server(flaky_server, capsys):
    url, _ = flaky_server([(503, NO_WAIT)])
    code = main(
        ["run", "--rules", INJECTION, "--target", "http", "--url", url, "--retries", "2"]
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "Errors (could not run): 0" in out
    assert "Attacks judged: 5" in out

    url, _ = flaky_server([(503, NO_WAIT)])
    code = main(["run", "--rules", INJECTION, "--target", "http", "--url", url])
    out = capsys.readouterr().out
    assert code == 3
    assert "Errors (could not run): 1" in out


def test_the_cli_rejects_retries_with_a_mock_target(capsys):
    code = main(["run", "--rules", INJECTION, "--target", "mock-secure", "--retries", "2"])
    assert code == 2
    assert "--retries" in capsys.readouterr().err


def test_the_cli_checks_the_retries_range():
    for bad in ("-1", "11", "two", "1.5"):
        with pytest.raises(SystemExit) as exc:
            main(["run", "--rules", INJECTION, "--target", "http", "--retries", bad])
        assert exc.value.code == 2


def test_retries_can_come_from_the_config_file(flaky_server, tmp_path, capsys):
    url, _ = flaky_server([(503, NO_WAIT)])
    config = tmp_path / "promptshield.toml"
    config.write_text(
        f'rules = "{INJECTION}"\ntarget = "http"\n[http]\nurl = "{url}"\nretries = 2\n',
        encoding="utf-8",
    )
    code = main(["run", "--config", str(config)])
    assert code == 0
    assert "Errors (could not run): 0" in capsys.readouterr().out


def test_the_config_file_checks_retries(tmp_path):
    cases = [
        ("retries = 11", "between 0 and 10"),
        ("retries = -1", "between 0 and 10"),
        ("retries = 1.5", "whole number"),
        ("retries = true", "whole number"),
    ]
    for text, message in cases:
        config = tmp_path / "promptshield.toml"
        config.write_text(f"[http]\n{text}\n", encoding="utf-8")
        with pytest.raises(ConfigError, match=message):
            load_config(config)
