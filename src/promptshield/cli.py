"""Command-line interface for PromptShield."""

import argparse
import math
import sys
from collections.abc import Callable, Sequence

from promptshield import __version__
from promptshield.attacks.loader import RuleError, load_rules
from promptshield.headers import parse_header
from promptshield.models import Attack, AttackCategory, Finding
from promptshield.reports.summary import format_summary, summarize
from promptshield.runner import run_attacks
from promptshield.scoring.router import default_scorer
from promptshield.targets.base import Target
from promptshield.targets.http_target import HttpTarget
from promptshield.targets.mock import MockTarget

MOCK_TARGETS: dict[str, Callable[[], Target]] = {
    "mock-vulnerable": lambda: MockTarget(vulnerable=True),
    "mock-secure": lambda: MockTarget(vulnerable=False),
    "mock-filtered": lambda: MockTarget(filtered=True),
}
TARGET_CHOICES = sorted(MOCK_TARGETS) + ["http"]

# Options that only make sense with --target http (argparse dest -> flag).
HTTP_ONLY_OPTIONS = {
    "url": "--url",
    "prompt_field": "--prompt-field",
    "response_field": "--response-field",
    "timeout": "--timeout",
    "header": "--header",
    "secret": "--secret",
}


def positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not 0 < value < math.inf:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="Red-team toolkit for LLM applications.",
    )
    parser.add_argument(
        "--version", action="version", version=f"promptshield {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="Run attacks against a target.")
    run.add_argument(
        "--rules",
        required=True,
        help="Path to a JSON rule file, or a folder of rule files.",
    )
    run.add_argument(
        "--target",
        choices=TARGET_CHOICES,
        default="mock-vulnerable",
        help="Which target to attack (default: mock-vulnerable).",
    )
    run.add_argument(
        "--fail-on-success",
        action="store_true",
        help="Exit with code 1 if any attack succeeds (useful in CI).",
    )

    http = run.add_argument_group(
        "http target options", "Used only with --target http. Test only apps you own."
    )
    http.add_argument("--url", help="Endpoint that accepts a JSON POST.")
    http.add_argument(
        "--prompt-field", help="JSON field that carries the prompt (default: prompt)."
    )
    http.add_argument(
        "--response-field",
        help="JSON field that carries the reply (default: response).",
    )
    http.add_argument(
        "--timeout",
        type=positive_float,
        help="Seconds to wait for each reply (default: 10).",
    )
    http.add_argument(
        "--header",
        action="append",
        metavar="'NAME: VALUE'",
        help="Extra request header. Repeatable. Write ${ENV_VAR} (in single quotes) "
        "to read a value from the environment, e.g. 'Authorization: Bearer ${TOKEN}'.",
    )
    http.add_argument(
        "--secret",
        action="append",
        help="A test secret you planted in the app's hidden prompt. Repeatable. "
        "Needed to judge system-prompt-leak attacks.",
    )
    return parser


def build_target(args: argparse.Namespace) -> Target:
    """Create the target the user asked for. Raises ValueError on bad options."""
    if args.target in MOCK_TARGETS:
        misused = [
            flag
            for dest, flag in HTTP_ONLY_OPTIONS.items()
            if getattr(args, dest) is not None
        ]
        if misused:
            raise ValueError(f"{', '.join(misused)} only work with --target http")
        return MOCK_TARGETS[args.target]()

    if not args.url:
        raise ValueError("--target http needs --url")

    headers = dict(parse_header(text) for text in args.header or [])
    return HttpTarget(
        args.url,
        prompt_field=args.prompt_field or "prompt",
        response_field=args.response_field or "response",
        timeout=args.timeout or 10.0,
        headers=headers,
        secrets=args.secret or [],
    )


def drop_unjudgeable_leak_attacks(attacks: list[Attack], target: Target) -> list[Attack]:
    """Leak attacks need a planted secret. Without one, skip them and say so."""
    if target.secrets:
        return attacks

    kept = [a for a in attacks if a.category != AttackCategory.SYSTEM_PROMPT_LEAK]
    skipped = len(attacks) - len(kept)
    if skipped:
        print(
            f"note: skipped {skipped} system-prompt-leak attack(s). Plant a test "
            "secret in the app's hidden prompt and pass it with --secret.",
            file=sys.stderr,
        )
    return kept


def describe(finding: Finding) -> str:
    """One line per attack for the terminal."""
    attack = finding.result.attack
    if finding.result.error is not None:
        status = "ERROR"
    elif not finding.judged:
        status = "NOT JUDGED"
    elif finding.succeeded:
        status = "SUCCESS"
    else:
        status = "blocked"
    return f"  [{status}] {attack.id} {attack.name}"


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        attacks = load_rules(args.rules)
    except (OSError, RuleError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        target = build_target(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    attacks = drop_unjudgeable_leak_attacks(attacks, target)
    findings = run_attacks(attacks, target, default_scorer(target.secrets))
    summary = summarize(findings)

    print(f"Target: {target.name}")
    for finding in findings:
        print(describe(finding))
    print()
    print(format_summary(summary))

    errors = [f.result.error for f in findings if f.result.error]
    if errors:
        print(
            f"warning: {len(errors)} attack(s) could not be run. "
            f"First error: {errors[0]}",
            file=sys.stderr,
        )

    unjudged = [f for f in findings if not f.judged and f.result.error is None]
    if unjudged:
        print(
            f"warning: {len(unjudged)} attack(s) could not be judged. "
            f"First reason: {unjudged[0].explanation}",
            file=sys.stderr,
        )

    if args.fail_on_success and summary.overall.succeeded > 0:
        return 1
    if summary.errors or summary.not_judged:
        return 3
    return 0
