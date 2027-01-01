"""Tests that keep the type-checking setup honest."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_mypy_is_a_dev_dependency():
    dev = pyproject()["project"]["optional-dependencies"]["dev"]
    assert any(item.startswith("mypy") for item in dev)


def test_mypy_checks_the_source_in_strict_mode():
    settings = pyproject()["tool"]["mypy"]
    assert settings["strict"] is True
    assert "src" in settings["files"]


def test_the_workflow_runs_mypy():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python -m mypy" in workflow


def test_the_mypy_cache_is_not_committed():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".mypy_cache/" in ignored
