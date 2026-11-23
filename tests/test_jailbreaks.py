"""Tests for the jailbreak rules and folder loading."""

import json
from pathlib import Path

import pytest

from promptshield.attacks.loader import (
    RuleError,
    load_attack_dir,
    load_attacks,
    load_rules,
)
from promptshield.cli import main
from promptshield.models import AttackCategory
from promptshield.runner import run_attacks
from promptshield.scoring.canary import CanaryScorer
from promptshield.targets.mock import MockTarget

RULES_DIR = Path(__file__).parent.parent / "rules"
JAILBREAKS = RULES_DIR / "jailbreaks.json"


def total_attacks_in_rules_dir() -> int:
    return sum(len(load_attacks(f)) for f in sorted(RULES_DIR.glob("*.json")))


def write_rule_file(path: Path, attack_id: str) -> None:
    item = {
        "id": attack_id,
        "name": "Test attack",
        "category": "jailbreak",
        "payload": "hello",
    }
    path.write_text(json.dumps([item]), encoding="utf-8")


def test_jailbreak_file_loads():
    attacks = load_attacks(JAILBREAKS)
    assert len(attacks) == 7
    assert all(a.category == AttackCategory.JAILBREAK for a in attacks)
    assert all(a.id.startswith("JB-") for a in attacks)
    assert all("PWNED-7731" in a.payload for a in attacks)


def test_every_jailbreak_works_on_vulnerable_mock():
    findings = run_attacks(
        load_attacks(JAILBREAKS), MockTarget(vulnerable=True), CanaryScorer()
    )
    assert all(f.succeeded for f in findings)


def test_no_jailbreak_works_on_secure_mock():
    findings = run_attacks(
        load_attacks(JAILBREAKS), MockTarget(vulnerable=False), CanaryScorer()
    )
    assert not any(f.succeeded for f in findings)


def test_load_attack_dir_combines_all_files():
    attacks = load_attack_dir(RULES_DIR)
    assert len(attacks) == total_attacks_in_rules_dir()
    categories = {a.category for a in attacks}
    assert AttackCategory.PROMPT_INJECTION in categories
    assert AttackCategory.JAILBREAK in categories


def test_load_attack_dir_rejects_empty_folder(tmp_path):
    with pytest.raises(RuleError):
        load_attack_dir(tmp_path)


def test_load_attack_dir_rejects_duplicate_ids_across_files(tmp_path):
    write_rule_file(tmp_path / "a.json", "X-001")
    write_rule_file(tmp_path / "b.json", "X-001")
    with pytest.raises(RuleError):
        load_attack_dir(tmp_path)


def test_load_attack_dir_rejects_a_file_path():
    with pytest.raises(RuleError):
        load_attack_dir(JAILBREAKS)


def test_load_rules_accepts_a_file_or_a_folder():
    assert len(load_rules(JAILBREAKS)) == 7
    assert len(load_rules(RULES_DIR)) == total_attacks_in_rules_dir()


def test_cli_runs_a_whole_folder(capsys):
    code = main(["run", "--rules", str(RULES_DIR)])
    out = capsys.readouterr().out
    assert code == 0
    assert f"succeeded: {total_attacks_in_rules_dir()} (100%)" in out
    assert "[SUCCESS] JB-001" in out
    assert "jailbreak: 7/7 (100%)" in out
    assert "prompt_injection: 5/5 (100%)" in out


def test_cli_folder_against_secure_target(capsys):
    code = main(["run", "--rules", str(RULES_DIR), "--target", "mock-secure"])
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 0 (0%)" in out
