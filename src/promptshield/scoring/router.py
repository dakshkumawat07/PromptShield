"""Pick the right scorer for each attack category."""

from collections.abc import Iterable, Mapping

from promptshield.models import AttackCategory, AttackResult, Finding
from promptshield.scoring.base import Scorer
from promptshield.scoring.canary import CanaryScorer
from promptshield.scoring.leak import LeakScorer


class CategoryScorer(Scorer):
    """Sends each result to the scorer registered for its attack category."""

    def __init__(
        self, scorers: Mapping[AttackCategory, Scorer], default: Scorer
    ) -> None:
        self.scorers = dict(scorers)
        self.default = default

    def score(self, result: AttackResult) -> Finding:
        scorer = self.scorers.get(result.attack.category, self.default)
        return scorer.score(result)


def default_scorer(secrets: Iterable[str] = ()) -> Scorer:
    """Leak attacks use the leak scorer, everything else uses the canary scorer."""
    return CategoryScorer(
        {AttackCategory.SYSTEM_PROMPT_LEAK: LeakScorer(secrets)},
        default=CanaryScorer(),
    )
