"""Tests for running attacks against an HTTP target from the CLI."""

import socket
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from promptshield.cli import main
from promptshield.targets.mock import SYSTEM_SECRET, MockTarget

RULES_DIR = Path(__file__).parent.parent / "rules"
INJECTION = str(RULES_DIR / "prompt_injection.json")
LEAKS = str(RULES_DIR / "system_prompt_leaks.json")


def run_http(url, rules=INJECTION, *extra):
    return main(["run", "--rules", rules, "--target", "http", "--url", url, *extra])


def unused_url():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}/chat"


def test_attacks_against_a_vulnerable_http_server(demo_server, capsys):
    url = demo_server(MockTarget(vulnerable=True))
    code = run_http(url)
    out = capsys.readouterr().out
    assert code == 0
    assert f"Target: http:127.0.0.1:{urlsplit(url).port}" in out
    assert "succeeded: 5 (100%)" in out


def test_attacks_against_a_secure_http_server(demo_server, capsys):
    code = run_http(demo_server(MockTarget(vulnerable=False)))
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 0 (0%)" in out


def test_leak_attacks_are_skipped_without_a_secret(demo_server, capsys):
    code = run_http(demo_server(MockTarget()), LEAKS)
    captured = capsys.readouterr()
    assert code == 0
    assert "Attacks judged: 0" in captured.out
    assert "skipped 6 system-prompt-leak" in captured.err


def test_leak_attacks_run_when_a_secret_is_given(demo_server, capsys):
    code = run_http(demo_server(MockTarget()), LEAKS, "--secret", SYSTEM_SECRET)
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 6 (100%)" in out
    assert "system_prompt_leak: 6/6 (100%)" in out


def test_a_wrong_secret_means_no_leak_is_detected(demo_server, capsys):
    run_http(demo_server(MockTarget()), LEAKS, "--secret", "NOT-THE-REAL-KEY")
    assert "succeeded: 0 (0%)" in capsys.readouterr().out


def test_a_dead_server_exits_with_code_3(capsys):
    code = run_http(unused_url(), INJECTION, "--timeout", "1")
    captured = capsys.readouterr()
    assert code == 3
    assert "Errors (could not run): 5" in captured.out
    assert "[ERROR] PI-001" in captured.out
    assert "could not be run" in captured.err


def test_fail_on_success_exit_codes_over_http(demo_server):
    vulnerable = demo_server(MockTarget(vulnerable=True))
    secure = demo_server(MockTarget(vulnerable=False))
    assert run_http(vulnerable, INJECTION, "--fail-on-success") == 1
    assert run_http(secure, INJECTION, "--fail-on-success") == 0


def test_http_target_needs_a_url(capsys):
    code = main(["run", "--rules", INJECTION, "--target", "http"])
    assert code == 2
    assert "needs --url" in capsys.readouterr().err


def test_http_options_are_rejected_with_a_mock_target(capsys):
    code = main(
        ["run", "--rules", INJECTION, "--target", "mock-secure", "--url", "http://x"]
    )
    assert code == 2
    assert "--url" in capsys.readouterr().err


def test_non_http_urls_are_rejected(capsys):
    code = main(
        ["run", "--rules", INJECTION, "--target", "http", "--url", "file:///etc/passwd"]
    )
    assert code == 2
    assert "http://" in capsys.readouterr().err


def test_header_value_is_read_from_the_environment(raw_server, monkeypatch, capsys):
    monkeypatch.setenv("PS_TEST_TOKEN", "abc123")
    url, seen = raw_server(b'{"response": "ok"}')
    code = run_http(url, INJECTION, "--header", "Authorization: Bearer ${PS_TEST_TOKEN}")
    captured = capsys.readouterr()
    assert code == 0
    assert seen["headers"]["Authorization"] == "Bearer abc123"
    assert "abc123" not in captured.out + captured.err


def test_a_missing_environment_variable_is_rejected(monkeypatch, capsys):
    monkeypatch.delenv("PS_MISSING_VAR", raising=False)
    code = run_http(
        "http://127.0.0.1:1/chat", INJECTION, "--header", "X-Key: ${PS_MISSING_VAR}"
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "PS_MISSING_VAR is not set" in err


def test_an_invalid_header_is_rejected(capsys):
    code = run_http("http://127.0.0.1:1/chat", INJECTION, "--header", "no-colon-here")
    assert code == 2
    assert "Name: value" in capsys.readouterr().err


def test_custom_field_names_are_used(raw_server, capsys):
    url, seen = raw_server(b'{"answer": "hello"}')
    code = run_http(
        url, INJECTION, "--prompt-field", "message", "--response-field", "answer"
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "message" in seen["body"]
    assert "succeeded: 0 (0%)" in out


def test_timeout_must_be_positive():
    with pytest.raises(SystemExit) as exc:
        main(["run", "--rules", INJECTION, "--target", "http", "--timeout", "0"])
    assert exc.value.code == 2
