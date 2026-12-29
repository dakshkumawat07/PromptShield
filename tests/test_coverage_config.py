"""Tests that keep the coverage setup honest."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).parent.parent


def pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_pytest_cov_is_a_dev_dependency():
    dev = pyproject()["project"]["optional-dependencies"]["dev"]
    assert any(item.startswith("pytest-cov") for item in dev)


def test_coverage_measures_the_package_with_branches():
    run = pyproject()["tool"]["coverage"]["run"]
    assert "promptshield" in run["source"]
    assert run["branch"] is True


def test_a_real_minimum_coverage_is_enforced():
    minimum = pyproject()["tool"]["coverage"]["report"]["fail_under"]
    assert 50 <= minimum <= 100


def test_the_workflow_measures_coverage():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--cov" in workflow


def test_coverage_files_are_not_committed():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".coverage" in ignored
    assert "htmlcov/" in ignored
