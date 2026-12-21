"""Tests for loading settings from a TOML config file."""

from pathlib import Path

import pytest

from promptshield.config import ConfigError, load_config, settings_for

EXAMPLE = Path(__file__).parent.parent / "examples" / "promptshield.example.toml"

FULL_CONFIG = """
rules = "rules/"
target = "ollama"
fail_on_success = true

[ollama]
model = "test-model"
system_prompt = "Be brief."
url = "http://127.0.0.1:11434"
temperature = 0
timeout = 300
secrets = ["KEY-1", "KEY-2"]

[http]
url = "http://127.0.0.1:8000/chat"
prompt_field = "message"
response_field = "answer"
timeout = 5
headers = ["X-Test: yes"]
secrets = ["KEY-3"]
"""


def write_config(tmp_path, text, name="promptshield.toml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_a_full_config_is_loaded(tmp_path):
    settings = load_config(write_config(tmp_path, FULL_CONFIG))
    assert settings["top"]["target"] == "ollama"
    assert settings["top"]["fail_on_success"] is True
    assert settings["ollama"] == {
        "model": "test-model",
        "system_prompt": "Be brief.",
        "ollama_url": "http://127.0.0.1:11434",
        "temperature": 0.0,
        "timeout": 300.0,
        "secret": ["KEY-1", "KEY-2"],
    }
    assert settings["http"]["prompt_field"] == "message"
    assert settings["http"]["header"] == ["X-Test: yes"]
    assert settings["http"]["secret"] == ["KEY-3"]


def test_relative_paths_are_resolved_from_the_config_folder(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    config = write_config(
        folder,
        'rules = "rules/"\n[ollama]\nsystem_prompt_file = "p.txt"\n',
    )
    settings = load_config(config)
    base = folder.resolve()
    assert settings["top"]["rules"] == str(base / "rules")
    assert settings["ollama"]["system_prompt_file"] == str(base / "p.txt")


def test_absolute_paths_stay_as_they_are(tmp_path):
    config = write_config(tmp_path, 'rules = "/etc/somewhere/rules"\n')
    assert load_config(config)["top"]["rules"] == "/etc/somewhere/rules"


def test_a_misspelled_setting_gets_a_suggestion(tmp_path):
    config = write_config(tmp_path, "[ollama]\ntemprature = 0\n")
    with pytest.raises(ConfigError, match="did you mean 'temperature'"):
        load_config(config)


def test_an_unknown_top_level_setting_is_rejected(tmp_path):
    config = write_config(tmp_path, 'rulez = "x"\n')
    with pytest.raises(ConfigError, match="unknown setting 'rulez'"):
        load_config(config)


def test_wrong_types_are_rejected(tmp_path):
    cases = [
        ("rules = 5", "must be text"),
        ('fail_on_success = "yes"', "true or false"),
        ('[ollama]\ntimeout = "slow"', "must be a number"),
        ("[ollama]\ntimeout = true", "must be a number"),
        ('[http]\nsecrets = "one"', "list of text values"),
        ("[http]\nheaders = [1, 2]", "list of text values"),
    ]
    for text, message in cases:
        with pytest.raises(ConfigError, match=message):
            load_config(write_config(tmp_path, text + "\n"))


def test_numbers_must_be_in_range(tmp_path):
    cases = [
        ("[ollama]\ntimeout = 0", "greater than 0"),
        ("[http]\ntimeout = -3", "greater than 0"),
        ("[ollama]\ntemperature = -1", "0 or greater"),
        ("[ollama]\ntemperature = inf", "finite"),
    ]
    for text, message in cases:
        with pytest.raises(ConfigError, match=message):
            load_config(write_config(tmp_path, text + "\n"))


def test_invalid_toml_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(write_config(tmp_path, "this is = = not toml\n"))


def test_a_missing_file_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="cannot read config file"):
        load_config(tmp_path / "nope.toml")


def test_an_oversized_file_is_rejected(tmp_path):
    config = write_config(tmp_path, "#" * 1_000_001)
    with pytest.raises(ConfigError, match="too large"):
        load_config(config)


def test_a_target_table_must_be_a_table(tmp_path):
    with pytest.raises(ConfigError, match="must be a table"):
        load_config(write_config(tmp_path, 'http = "x"\n'))


def test_settings_for_picks_the_chosen_targets_table(tmp_path):
    settings = load_config(write_config(tmp_path, FULL_CONFIG))

    http = settings_for(settings, "http")
    assert http["url"] == "http://127.0.0.1:8000/chat"
    assert "model" not in http
    assert http["target"] == "ollama"  # top-level settings are always included

    ollama = settings_for(settings, "ollama")
    assert ollama["model"] == "test-model"
    assert "url" not in ollama

    assert settings_for(settings, "mock-secure") == settings["top"]


def test_the_example_config_loads():
    settings = load_config(EXAMPLE)
    assert settings["top"]["target"] == "ollama"
    assert settings["ollama"]["model"] == "YOUR_MODEL"
    assert settings["http"]["url"].startswith("http://")
