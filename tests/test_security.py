"""Tests for the security-focused lint rules and the checks they point at."""

import re
import tomllib
from pathlib import Path

import pytest

from promptshield.targets.base import TargetError
from promptshield.targets.transport import post_json

ROOT = Path(__file__).parent.parent
SOURCE = ROOT / "src" / "promptshield"
ALLOWED_TEST_EXCEPTIONS = {"S101", "S105", "S106", "S310"}


def ruff_lint_settings() -> dict:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return pyproject["tool"]["ruff"]["lint"]


def test_the_security_rules_are_enabled():
    assert "S" in ruff_lint_settings()["select"]


def test_every_security_exception_in_the_source_is_explained():
    found = 0
    for path in sorted(SOURCE.rglob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            if re.search(r"#\s*noqa:\s*S\d+", line):
                found += 1
                previous = lines[number - 2].strip() if number >= 2 else ""
                assert previous.startswith("#"), f"{path.name}:{number} needs a comment above it"
    assert found >= 1


def test_only_the_tests_folder_relaxes_security_rules():
    ignores = ruff_lint_settings()["per-file-ignores"]
    assert set(ignores) == {"tests/**"}
    assert set(ignores["tests/**"]) <= ALLOWED_TEST_EXCEPTIONS


def test_post_json_refuses_urls_that_are_not_http():
    for url in ("file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/"):
        with pytest.raises(TargetError, match="only http and https"):
            post_json(url, {}, headers={}, timeout=1, name="test-target")
