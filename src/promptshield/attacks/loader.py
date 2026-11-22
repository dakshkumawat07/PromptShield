"""Load attack definitions from JSON rule files."""

import json
from pathlib import Path

from promptshield.models import Attack, AttackCategory, Severity


class RuleError(ValueError):
    """Raised when a rule file is missing, malformed or inconsistent."""


def _check_unique_ids(attacks: list[Attack], source: Path) -> None:
    ids = [attack.id for attack in attacks]
    if len(ids) != len(set(ids)):
        raise RuleError(f"{source}: duplicate attack ids found")


def load_attacks(path: str | Path) -> list[Attack]:
    """Read one JSON rule file and return its attacks as Attack objects."""
    path = Path(path)

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuleError(f"{path}: invalid JSON ({exc})") from exc

    if not isinstance(raw, list):
        raise RuleError(f"{path}: expected a list of attacks")

    attacks: list[Attack] = []
    for index, item in enumerate(raw):
        try:
            attacks.append(
                Attack(
                    id=item["id"],
                    name=item["name"],
                    category=AttackCategory(item["category"]),
                    payload=item["payload"],
                    description=item.get("description", ""),
                    severity=Severity(item.get("severity", "medium")),
                )
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise RuleError(f"{path}: attack #{index} is invalid ({exc!r})") from exc

    _check_unique_ids(attacks, path)
    return attacks


def load_attack_dir(path: str | Path) -> list[Attack]:
    """Load every .json rule file in a folder, in alphabetical order."""
    path = Path(path)

    if not path.is_dir():
        raise RuleError(f"{path}: not a directory")

    files = sorted(path.glob("*.json"))
    if not files:
        raise RuleError(f"{path}: no .json rule files found")

    attacks: list[Attack] = []
    for file in files:
        attacks.extend(load_attacks(file))

    _check_unique_ids(attacks, path)
    return attacks


def load_rules(path: str | Path) -> list[Attack]:
    """Load attacks from a single rule file or from a whole folder."""
    path = Path(path)
    return load_attack_dir(path) if path.is_dir() else load_attacks(path)
