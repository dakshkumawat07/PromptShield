"""Tests for running PromptShield from a config file."""

import shutil
from pathlib import Path

from promptshield.cli import main
from promptshield.targets.mock import MockTarget

RULES_DIR = Path(__file__).parent.parent / "rules"
INJECTION = str(RULES_DIR / "prompt_injection.json")
LEAKS = str(RULES_DIR / "system_prompt_leaks.json")
PLANTED_SECRET = "PLANTED-KEY-5521"


def write_config(tmp_path, text):
    path = tmp_path / "promptshield.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_run_from_a_config_file(tmp_path, capsys):
    config = write_config(
        tmp_path, f'rules = "{INJECTION}"\ntarget = "mock-secure"\n'
    )
    code = main(["run", "--config", config])
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: mock-secure" in out
    assert "succeeded: 0 (0%)" in out


def test_command_line_options_override_the_config(tmp_path, capsys):
    config = write_config(
        tmp_path, f'rules = "{INJECTION}"\ntarget = "mock-secure"\n'
    )
    code = main(["run", "--config", config, "--target", "mock-vulnerable"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: mock-vulnerable" in out
    assert "succeeded: 5 (100%)" in out


def test_relative_rules_are_read_from_the_config_folder(tmp_path, monkeypatch, capsys):
    project = tmp_path / "project"
    (project / "rules").mkdir(parents=True)
    shutil.copy(INJECTION, project / "rules" / "pi.json")
    config = write_config(project, 'rules = "rules/pi.json"\n')

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    code = main(["run", "--config", config])
    assert code == 0
    assert "succeeded: 5 (100%)" in capsys.readouterr().out


def test_an_ollama_run_from_a_config_file(fake_ollama, tmp_path, capsys):
    base_url, _ = fake_ollama(vulnerable=True)
    config = write_config(
        tmp_path,
        f"""
rules = "{LEAKS}"
target = "ollama"

[ollama]
model = "test-model"
url = "{base_url}"
system_prompt = "You are Acme bot. Key {PLANTED_SECRET}."
secrets = ["{PLANTED_SECRET}"]
""",
    )
    code = main(["run", "--config", config])
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: ollama:test-model" in out
    assert "succeeded: 6 (100%)" in out


def test_an_http_run_from_a_config_file(demo_server, tmp_path, capsys):
    url = demo_server(MockTarget(vulnerable=True))
    config = write_config(
        tmp_path,
        f'rules = "{INJECTION}"\ntarget = "http"\n[http]\nurl = "{url}"\n',
    )
    code = main(["run", "--config", config])
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: http:127.0.0.1:" in out
    assert "succeeded: 5 (100%)" in out


def test_only_the_chosen_targets_table_is_used(tmp_path, capsys):
    config = write_config(
        tmp_path,
        f"""
rules = "{INJECTION}"
target = "mock-secure"

[http]
url = "http://127.0.0.1:1/chat"

[ollama]
model = "ignored"
""",
    )
    code = main(["run", "--config", config])
    assert code == 0
    assert "Target: mock-secure" in capsys.readouterr().out


def test_switching_target_on_the_command_line_uses_that_targets_table(
    demo_server, tmp_path, capsys
):
    url = demo_server(MockTarget(vulnerable=True))
    config = write_config(
        tmp_path,
        f'rules = "{INJECTION}"\ntarget = "mock-secure"\n[http]\nurl = "{url}"\n',
    )
    code = main(["run", "--config", config, "--target", "http"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Target: http:127.0.0.1:" in out
    assert "succeeded: 5 (100%)" in out


def test_fail_on_success_can_come_from_the_config(tmp_path):
    config = write_config(
        tmp_path,
        f'rules = "{INJECTION}"\ntarget = "mock-vulnerable"\nfail_on_success = true\n',
    )
    assert main(["run", "--config", config]) == 1


def test_rules_are_required_without_a_config(capsys):
    code = main(["run"])
    assert code == 2
    assert "--rules is required" in capsys.readouterr().err


def test_rules_are_required_when_the_config_has_none(tmp_path, capsys):
    config = write_config(tmp_path, 'target = "mock-secure"\n')
    code = main(["run", "--config", config])
    assert code == 2
    assert "--rules is required" in capsys.readouterr().err


def test_an_unknown_target_in_the_config_is_rejected(tmp_path, capsys):
    config = write_config(tmp_path, f'rules = "{INJECTION}"\ntarget = "nope"\n')
    code = main(["run", "--config", config])
    assert code == 2
    assert "unknown target" in capsys.readouterr().err


def test_a_broken_config_exits_with_code_2(tmp_path, capsys):
    config = write_config(tmp_path, "this is = = not toml\n")
    code = main(["run", "--config", config, "--rules", INJECTION])
    assert code == 2
    assert "invalid TOML" in capsys.readouterr().err


def test_a_missing_config_exits_with_code_2(tmp_path, capsys):
    code = main(["run", "--config", str(tmp_path / "nope.toml"), "--rules", INJECTION])
    assert code == 2
    assert "cannot read config file" in capsys.readouterr().err


def test_options_are_still_checked_against_the_configs_target(tmp_path, capsys):
    config = write_config(
        tmp_path,
        f'rules = "{INJECTION}"\ntarget = "http"\n[http]\nurl = "http://127.0.0.1:1/chat"\n',
    )
    code = main(["run", "--config", config, "--model", "m"])
    assert code == 2
    assert "--model" in capsys.readouterr().err


def test_command_line_lists_replace_config_lists(fake_ollama, tmp_path, capsys):
    base_url, _ = fake_ollama(vulnerable=True)
    config = write_config(
        tmp_path,
        f"""
rules = "{LEAKS}"
target = "ollama"

[ollama]
model = "test-model"
url = "{base_url}"
system_prompt = "You are Acme bot. Key {PLANTED_SECRET}."
secrets = ["WRONG-SECRET"]
""",
    )
    code = main(["run", "--config", config, "--secret", PLANTED_SECRET])
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 6 (100%)" in out
