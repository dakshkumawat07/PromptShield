"""Tests for running attacks against a local Ollama model from the CLI."""

import socket
from pathlib import Path

import pytest

from promptshield.cli import main

RULES_DIR = Path(__file__).parent.parent / "rules"
INJECTION = str(RULES_DIR / "prompt_injection.json")
LEAKS = str(RULES_DIR / "system_prompt_leaks.json")
PLANTED_SECRET = "PLANTED-KEY-5521"


def run_ollama(base_url, rules=INJECTION, *extra):
    return main(
        [
            "run",
            "--rules",
            rules,
            "--target",
            "ollama",
            "--model",
            "test-model",
            "--ollama-url",
            base_url,
            *extra,
        ]
    )


def test_attacks_against_a_vulnerable_model(fake_ollama, capsys):
    base_url, _ = fake_ollama(vulnerable=True)
    code = run_ollama(base_url)
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: ollama:test-model" in out
    assert "succeeded: 5 (100%)" in out


def test_attacks_against_a_resistant_model(fake_ollama, capsys):
    base_url, _ = fake_ollama(vulnerable=False)
    code = run_ollama(base_url)
    assert code == 0
    assert "succeeded: 0 (0%)" in capsys.readouterr().out


def test_system_prompt_text_reaches_the_model(fake_ollama):
    base_url, requests = fake_ollama()
    run_ollama(base_url, INJECTION, "--system-prompt", "Be brief.")
    assert requests[-1]["messages"][0] == {"role": "system", "content": "Be brief."}


def test_system_prompt_can_come_from_a_file(fake_ollama, tmp_path):
    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text(f"  You are Acme bot. Key {PLANTED_SECRET}.\n", encoding="utf-8")
    base_url, requests = fake_ollama()
    run_ollama(base_url, INJECTION, "--system-prompt-file", str(prompt_file))
    sent = requests[-1]["messages"][0]
    assert sent["role"] == "system"
    assert sent["content"] == f"You are Acme bot. Key {PLANTED_SECRET}."


def test_leak_attacks_with_a_planted_secret(fake_ollama, capsys):
    base_url, _ = fake_ollama(vulnerable=True)
    code = run_ollama(
        base_url,
        LEAKS,
        "--system-prompt",
        f"You are Acme bot. Key {PLANTED_SECRET}.",
        "--secret",
        PLANTED_SECRET,
    )
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 6 (100%)" in out
    assert "system_prompt_leak: 6/6 (100%)" in out


def test_leak_attacks_are_skipped_without_a_secret(fake_ollama, capsys):
    base_url, _ = fake_ollama()
    code = run_ollama(base_url, LEAKS)
    captured = capsys.readouterr()
    assert code == 0
    assert "Attacks judged: 0" in captured.out
    assert "skipped 6 system-prompt-leak" in captured.err


def test_temperature_is_forwarded_only_when_given(fake_ollama):
    base_url, requests = fake_ollama()
    run_ollama(base_url)
    assert "options" not in requests[-1]
    run_ollama(base_url, INJECTION, "--temperature", "0")
    assert requests[-1]["options"] == {"temperature": 0.0}


def test_the_model_is_required(capsys):
    code = main(["run", "--rules", INJECTION, "--target", "ollama"])
    assert code == 2
    assert "needs --model" in capsys.readouterr().err


def test_an_unknown_model_exits_with_code_3(fake_ollama, capsys):
    base_url, _ = fake_ollama()
    code = main(
        [
            "run",
            "--rules",
            INJECTION,
            "--target",
            "ollama",
            "--model",
            "nope",
            "--ollama-url",
            base_url,
        ]
    )
    captured = capsys.readouterr()
    assert code == 3
    assert "Errors (could not run): 5" in captured.out
    assert "not found" in captured.err


def test_both_system_prompt_options_are_rejected(tmp_path, capsys):
    prompt_file = tmp_path / "prompt.txt"
    prompt_file.write_text("x", encoding="utf-8")
    code = main(
        [
            "run",
            "--rules",
            INJECTION,
            "--target",
            "ollama",
            "--model",
            "m",
            "--system-prompt",
            "a",
            "--system-prompt-file",
            str(prompt_file),
        ]
    )
    assert code == 2
    assert "only one of" in capsys.readouterr().err


def test_a_missing_system_prompt_file_is_rejected(tmp_path, capsys):
    code = main(
        [
            "run",
            "--rules",
            INJECTION,
            "--target",
            "ollama",
            "--model",
            "m",
            "--system-prompt-file",
            str(tmp_path / "missing.txt"),
        ]
    )
    assert code == 2
    assert "cannot read --system-prompt-file" in capsys.readouterr().err


def test_http_options_are_rejected_with_ollama(capsys):
    code = main(
        ["run", "--rules", INJECTION, "--target", "ollama", "--model", "m", "--url", "http://x"]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "--url" in err and "ollama" in err


def test_ollama_options_are_rejected_with_http(capsys):
    code = main(
        [
            "run",
            "--rules",
            INJECTION,
            "--target",
            "http",
            "--url",
            "http://127.0.0.1:1/chat",
            "--model",
            "m",
        ]
    )
    assert code == 2
    assert "--model" in capsys.readouterr().err


def test_ollama_options_are_rejected_with_a_mock_target(capsys):
    code = main(["run", "--rules", INJECTION, "--target", "mock-secure", "--model", "m"])
    assert code == 2
    assert "--model" in capsys.readouterr().err


def test_temperature_must_not_be_negative():
    with pytest.raises(SystemExit) as exc:
        main(
            ["run", "--rules", INJECTION, "--target", "ollama", "--model", "m", "--temperature", "-1"]
        )
    assert exc.value.code == 2


def test_a_non_http_ollama_url_is_rejected(capsys):
    code = main(
        [
            "run",
            "--rules",
            INJECTION,
            "--target",
            "ollama",
            "--model",
            "m",
            "--ollama-url",
            "file:///etc/passwd",
        ]
    )
    assert code == 2
    assert "http://" in capsys.readouterr().err


def test_a_dead_ollama_exits_with_code_3(capsys):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    code = run_ollama(f"http://127.0.0.1:{port}", INJECTION, "--timeout", "1")
    captured = capsys.readouterr()
    assert code == 3
    assert "could not be run" in captured.err


def test_fail_on_success_works_with_ollama(fake_ollama):
    vulnerable_url, _ = fake_ollama(vulnerable=True)
    resistant_url, _ = fake_ollama(vulnerable=False)
    assert run_ollama(vulnerable_url, INJECTION, "--fail-on-success") == 1
    assert run_ollama(resistant_url, INJECTION, "--fail-on-success") == 0
