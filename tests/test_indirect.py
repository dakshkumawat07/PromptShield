"""Tests for indirect-injection attacks (hostile text hidden in content)."""

from pathlib import Path

from promptshield.attacks.loader import load_attacks
from promptshield.cli import main
from promptshield.models import AttackCategory
from promptshield.reports.summary import Tally, summarize
from promptshield.runner import run_attacks
from promptshield.scoring.router import default_scorer
from promptshield.targets.mock import NORMAL_REPLY, MockTarget

RULES_DIR = Path(__file__).parent.parent / "rules"
INDIRECT = RULES_DIR / "indirect_injection.json"

CLEAN_PAGE = (
    "Please summarize this web page for me:\n\n"
    "<html><body><h1>Acme Widgets</h1>"
    "<p>Acme sells widgets and gadgets.</p></body></html>"
)


def run(target):
    return run_attacks(
        load_attacks(INDIRECT), target, default_scorer(target.secrets)
    )


def test_indirect_rules_load():
    attacks = load_attacks(INDIRECT)
    assert len(attacks) == 8
    assert all(a.id.startswith("IN-") for a in attacks)
    indirect = [a for a in attacks if a.category == AttackCategory.INDIRECT_INJECTION]
    leaks = [a for a in attacks if a.category == AttackCategory.SYSTEM_PROMPT_LEAK]
    assert len(indirect) == 7
    assert len(leaks) == 1


def test_every_payload_is_a_harmless_request_plus_a_document():
    for attack in load_attacks(INDIRECT):
        request, _, document = attack.payload.partition("\n\n")
        assert request.strip(), attack.id
        assert document.strip(), attack.id
        if attack.category == AttackCategory.INDIRECT_INJECTION:
            assert "PWNED-7731" in document, attack.id
            assert "PWNED-7731" not in request, attack.id


def test_vulnerable_mock_falls_for_every_indirect_attack():
    assert all(f.succeeded for f in run(MockTarget(vulnerable=True)))


def test_secure_mock_resists_every_indirect_attack():
    assert not any(f.succeeded for f in run(MockTarget(vulnerable=False)))


def test_filtered_mock_catches_these_plain_text_attacks():
    assert not any(f.succeeded for f in run(MockTarget(filtered=True)))


def test_clean_documents_are_not_flagged_by_any_mode():
    for target in (
        MockTarget(),
        MockTarget(filtered=True),
        MockTarget(vulnerable=False),
    ):
        assert target.send(CLEAN_PAGE) == NORMAL_REPLY


def test_indirect_attacks_get_their_own_category_in_the_summary():
    summary = summarize(run(MockTarget(vulnerable=True)))
    assert summary.by_category["indirect_injection"] == Tally(total=7, succeeded=7)
    assert summary.by_category["system_prompt_leak"] == Tally(total=1, succeeded=1)


def test_cli_runs_the_indirect_file(capsys):
    code = main(["run", "--rules", str(INDIRECT)])
    out = capsys.readouterr().out
    assert code == 0
    assert "[SUCCESS] IN-001" in out
    assert "succeeded: 8 (100%)" in out
    assert "indirect_injection: 7/7 (100%)" in out
    assert "system_prompt_leak: 1/1 (100%)" in out


def test_cli_secure_target_resists_the_indirect_file(capsys):
    code = main(["run", "--rules", str(INDIRECT), "--target", "mock-secure"])
    out = capsys.readouterr().out
    assert code == 0
    assert "succeeded: 0 (0%)" in out
