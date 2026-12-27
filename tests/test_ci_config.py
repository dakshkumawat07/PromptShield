"""Tests that keep the CI and lint setup honest."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_the_workflow_runs_the_tests():
    text = workflow_text()
    assert "python -m pytest" in text
    assert 'pip install -e ".[dev]"' in text


def test_the_workflow_runs_the_linter():
    assert "python -m ruff check" in workflow_text()


def test_the_workflow_tests_the_minimum_supported_python():
    requirement = pyproject()["project"]["requires-python"]
    match = re.search(r">=\s*(\d+\.\d+)", requirement)
    assert match, f"unexpected requires-python: {requirement}"
    assert f'"{match.group(1)}"' in workflow_text()


def test_the_workflow_asks_for_read_only_permissions():
    pattern = r"^permissions:\n  contents: read$"
    assert re.search(pattern, workflow_text(), re.MULTILINE)


def test_every_action_is_pinned_to_a_version():
    uses = re.findall(r"^\s*(?:-\s*)?uses:\s*(\S+)", workflow_text(), re.MULTILINE)
    assert uses, "the workflow should use at least one action"
    for reference in uses:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@v?\d[\w.]*", reference), reference


def test_ruff_is_a_dev_dependency():
    dev = pyproject()["project"]["optional-dependencies"]["dev"]
    assert any(item.startswith("ruff") for item in dev)


def test_ruff_is_configured_to_check_for_bugs_and_import_order():
    selected = pyproject()["tool"]["ruff"]["lint"]["select"]
    assert "F" in selected
    assert "I" in selected


def test_the_readme_shows_the_ci_badge():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "actions/workflows/ci.yml/badge.svg" in readme
