"""Loading run settings from a TOML config file."""

import difflib
import math
import tomllib
from pathlib import Path
from typing import Any

from promptshield.targets.transport import MAX_RETRIES

MAX_CONFIG_BYTES = 1_000_000


class ConfigError(ValueError):
    """Raised when a config file is missing, malformed or has bad settings."""


# Setting name in the file -> (kind of value, name of the matching CLI option).
TOP_LEVEL = {
    "rules": ("path", "rules"),
    "target": ("str", "target"),
    "fail_on_success": ("bool", "fail_on_success"),
}
HTTP_TABLE = {
    "url": ("str", "url"),
    "prompt_field": ("str", "prompt_field"),
    "response_field": ("str", "response_field"),
    "timeout": ("positive", "timeout"),
    "retries": ("retries", "retries"),
    "headers": ("strlist", "header"),
    "secrets": ("strlist", "secret"),
}
OLLAMA_TABLE = {
    "model": ("str", "model"),
    "system_prompt": ("str", "system_prompt"),
    "system_prompt_file": ("path", "system_prompt_file"),
    "url": ("str", "ollama_url"),
    "temperature": ("non_negative", "temperature"),
    "timeout": ("positive", "timeout"),
    "retries": ("retries", "retries"),
    "secrets": ("strlist", "secret"),
}
TABLES = {"http": HTTP_TABLE, "ollama": OLLAMA_TABLE}


def _check_keys(table: dict[str, Any], allowed: set[str], where: str) -> None:
    for key in table:
        if key not in allowed:
            hint = difflib.get_close_matches(key, sorted(allowed), n=1)
            suffix = f" (did you mean '{hint[0]}'?)" if hint else ""
            raise ConfigError(f"unknown setting '{key}' in {where}{suffix}")


def _convert(kind: str, value: Any, where: str, base: Path) -> Any:
    if kind in ("str", "path"):
        if not isinstance(value, str):
            raise ConfigError(f"{where} must be text")
        if kind == "path":
            path = Path(value)
            return str(path if path.is_absolute() else base / path)
        return value

    if kind == "bool":
        if not isinstance(value, bool):
            raise ConfigError(f"{where} must be true or false")
        return value

    if kind in ("positive", "non_negative"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ConfigError(f"{where} must be a number")
        number = float(value)
        if not math.isfinite(number):
            raise ConfigError(f"{where} must be a finite number")
        if kind == "positive" and number <= 0:
            raise ConfigError(f"{where} must be greater than 0")
        if kind == "non_negative" and number < 0:
            raise ConfigError(f"{where} must be 0 or greater")
        return number

    if kind == "retries":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{where} must be a whole number")
        if not 0 <= value <= MAX_RETRIES:
            raise ConfigError(f"{where} must be between 0 and {MAX_RETRIES}")
        return value

    if kind == "strlist":
        if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
            raise ConfigError(f"{where} must be a list of text values")
        return list(value)

    raise AssertionError(f"unknown setting kind: {kind}")


def load_config(path: str | Path) -> dict[str, dict[str, Any]]:
    """Read and validate a config file.

    Returns {"top": {...}, "http": {...}, "ollama": {...}}, where every key is
    the name of the matching command-line option. Relative paths are resolved
    from the folder that holds the config file.
    """
    path = Path(path)
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config file: {exc}") from exc
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{path}: config file is too large")

    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except ValueError as exc:  # bad UTF-8 and bad TOML are both ValueErrors
        raise ConfigError(f"{path}: invalid TOML ({exc})") from exc

    base = path.resolve().parent
    _check_keys(data, set(TOP_LEVEL) | set(TABLES), "the config file")

    settings: dict[str, dict[str, Any]] = {"top": {}, "http": {}, "ollama": {}}
    for key, (kind, dest) in TOP_LEVEL.items():
        if key in data:
            settings["top"][dest] = _convert(kind, data[key], f"'{key}'", base)

    for name, spec in TABLES.items():
        if name not in data:
            continue
        table = data[name]
        if not isinstance(table, dict):
            raise ConfigError(f"[{name}] must be a table")
        _check_keys(table, set(spec), f"[{name}]")
        for key, (kind, dest) in spec.items():
            if key in table:
                settings[name][dest] = _convert(
                    kind, table[key], f"[{name}] {key}", base
                )
    return settings


def settings_for(settings: dict[str, dict[str, Any]], target: str) -> dict[str, Any]:
    """The top-level settings plus the table that belongs to the chosen target."""
    merged = dict(settings["top"])
    if target in TABLES:
        merged.update(settings[target])
    return merged
