"""Command-line interface for PromptShield."""

import argparse
import math
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from promptshield import __version__
from promptshield.attacks.loader import RuleError, load_rules
from promptshield.config import ConfigError, load_config, settings_for
from promptshield.headers import parse_header
from promptshield.models import Attack, AttackCategory, Finding
from promptshield.reports.summary import format_summary, summarize
from promptshield.runner import run_attacks
from promptshield.scoring.router import default_scorer
from promptshield.targets.base import Target
from promptshield.targets.http_target import HttpTarget
from promptshield.targets.mock import MockTarget
from promptshield.targets.ollama_target import DEFAULT_BASE_URL, OllamaTarget
from promptshield.targets.transport import MAX_RETRIES

MOCK_TARGETS: dict[str, Callable[[], Target]] = {
    "mock-vulnerable": lambda: MockTarget(vulnerable=True),
    "mock-secure": lambda: MockTarget(vulnerable=False),
    "mock-filtered": lambda: MockTarget(filtered=True),
}
TARGET_CHOICES = sorted(MOCK_TARGETS) + ["http", "ollama"]
DEFAULT_TARGET = "mock-vulnerable"

MAX_SYSTEM_PROMPT_CHARS = 100_000

# For each option: its flag, and the --target values it can be used with.
OPTION_TARGETS: dict[str, tuple[str, set[str]]] = {
    "url": ("--url", {"http"}),
    "prompt_field": ("--prompt-field", {"http"}),
    "response_field": ("--response-field", {"http"}),
    "header": ("--header", {"http"}),
    "model": ("--model", {"ollama"}),
    "system_prompt": ("--system-prompt", {"ollama"}),
    "system_prompt_file": ("--system-prompt-file", {"ollama"}),
    "ollama_url": ("--ollama-url", {"ollama"}),
    "temperature": ("--temperature", {"ollama"}),
    "timeout": ("--timeout", {"http", "ollama"}),
    "secret": ("--secret", {"http", "ollama"}),
    "retries": ("--retries", {"http", "ollama"}),
}


def positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not 0 < value < math.inf:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def non_negative_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
    if not 0 <= value < math.inf:
        raise argparse.ArgumentTypeError("must be 0 or greater")
    return value


def retry_count(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number") from None
    if not 0 <= value <= MAX_RETRIES:
        raise argparse.ArgumentTypeError(f"must be between 0 and {MAX_RETRIES}")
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
        "--config",
        metavar="PATH",
        help="Read settings from a TOML file. Options typed here override the file.",
    )
    run.add_argument(
        "--rules",
        help="Path to a JSON rule file, or a folder of rule files. "
        "Required, unless the config file sets it.",
    )
    run.add_argument(
        "--target",
        choices=TARGET_CHOICES,
        help=f"Which target to attack (default: {DEFAULT_TARGET}).",
    )
    run.add_argument(
        "--fail-on-success",
        action="store_true",
        default=None,
        help="Exit with code 1 if any attack succeeds (useful in CI).",
    )

    real = run.add_argument_group(
        "options for real targets", "Used with --target http or --target ollama."
    )
    real.add_argument(
        "--timeout",
        type=positive_float,
        help="Seconds to wait for each reply (default: 10 for http, 120 for ollama).",
    )
    real.add_argument(
        "--secret",
        action="append",
        help="A test secret you planted in the app's hidden prompt. Repeatable. "
        "Needed to judge system-prompt-leak attacks.",
    )

    real.add_argument(
        "--retries",
        type=retry_count,
        help="Extra tries for a request that fails in a way that may pass on its "
        f"own (timeouts, connection errors, HTTP 429 and 5xx). 0 to {MAX_RETRIES}, "
        "default 0.",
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
        "--header",
        action="append",
        metavar="'NAME: VALUE'",
        help="Extra request header. Repeatable. Write ${ENV_VAR} (in single quotes) "
        "to read a value from the environment, e.g. 'Authorization: Bearer ${TOKEN}'.",
    )

    ollama = run.add_argument_group(
        "ollama target options", "Used only with --target ollama (a local model)."
    )
    ollama.add_argument("--model", help="Name of the model, as shown by 'ollama list'.")
    ollama.add_argument(
        "--system-prompt",
        help="The model's hidden instructions. For long text use --system-prompt-file.",
    )
    ollama.add_argument(
        "--system-prompt-file",
        metavar="PATH",
        help="Read the model's hidden instructions from a text file.",
    )
    ollama.add_argument(
        "--ollama-url",
        help=f"Where Ollama listens (default: {DEFAULT_BASE_URL}).",
    )
    ollama.add_argument(
        "--temperature",
        type=non_negative_float,
        help="Randomness, 0 or higher. 0 makes runs more repeatable.",
    )
    return parser


def apply_config(args: argparse.Namespace) -> None:
    """Fill in options the user did not type, from the config file and defaults.

    Order of priority: typed on the command line, then the config file, then the
    built-in default. Only the settings table of the chosen target is used.
    """
    if args.config is not None:
        settings = load_config(args.config)
        target = args.target or settings["top"].get("target") or DEFAULT_TARGET
        for dest, value in settings_for(settings, target).items():
            if getattr(args, dest) is None:
                setattr(args, dest, value)

    if args.target is None:
        args.target = DEFAULT_TARGET
    if args.fail_on_success is None:
        args.fail_on_success = False

    if args.target not in TARGET_CHOICES:
        raise ConfigError(
            f"unknown target {args.target!r}. Choose from: {', '.join(TARGET_CHOICES)}"
        )
    if not args.rules:
        raise ConfigError("--rules is required (or set 'rules' in the config file)")


def check_options(args: argparse.Namespace) -> None:
    """Reject options that do not belong to the chosen target."""
    misused = [
        flag
        for dest, (flag, targets) in OPTION_TARGETS.items()
        if getattr(args, dest) is not None and args.target not in targets
    ]
    if misused:
        raise ValueError(f"{', '.join(misused)} cannot be used with --target {args.target}")


def read_system_prompt(args: argparse.Namespace) -> str:
    if args.system_prompt is not None and args.system_prompt_file is not None:
        raise ValueError("use only one of --system-prompt and --system-prompt-file")

    if args.system_prompt_file is not None:
        try:
            text = Path(args.system_prompt_file).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"cannot read --system-prompt-file: {exc}") from exc
        if len(text) > MAX_SYSTEM_PROMPT_CHARS:
            raise ValueError(
                f"--system-prompt-file is too large (limit {MAX_SYSTEM_PROMPT_CHARS} characters)"
            )
        return text.strip()

    return args.system_prompt or ""


def build_http_target(args: argparse.Namespace) -> Target:
    if not args.url:
        raise ValueError("--target http needs --url")

    headers = dict(parse_header(text) for text in args.header or [])
    return HttpTarget(
        args.url,
        prompt_field=args.prompt_field or "prompt",
        response_field=args.response_field or "response",
        timeout=args.timeout or 10.0,
        retries=args.retries or 0,
        headers=headers,
        secrets=args.secret or [],
    )


def build_ollama_target(args: argparse.Namespace) -> Target:
    if not args.model:
        raise ValueError("--target ollama needs --model")

    options = {"temperature": args.temperature} if args.temperature is not None else None
    return OllamaTarget(
        args.model,
        system_prompt=read_system_prompt(args),
        base_url=args.ollama_url or DEFAULT_BASE_URL,
        timeout=args.timeout or 120.0,
        retries=args.retries or 0,
        options=options,
        secrets=args.secret or [],
    )


def build_target(args: argparse.Namespace) -> Target:
    """Create the target the user asked for. Raises ValueError on bad options."""
    check_options(args)
    if args.target in MOCK_TARGETS:
        return MOCK_TARGETS[args.target]()
    if args.target == "ollama":
        return build_ollama_target(args)
    return build_http_target(args)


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
        apply_config(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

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
