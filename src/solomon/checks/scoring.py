"""Posture score: counts only what was verified and always reports coverage."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from .model import CheckResult, Status


@dataclass(frozen=True)
class Score:
    value: int | None
    verified: int
    applicable: int
    counts: dict[str, int]

    @property
    def coverage(self) -> str:
        return f"{self.verified} de {self.applicable}"


def score(results: Sequence[CheckResult]) -> Score:
    counts = Counter(result.status.value for result in results)
    applicable = [r for r in results if r.status is not Status.NOT_APPLICABLE]
    verified = [r for r in applicable if r.status.verified]
    return Score(
        value=_value(verified),
        verified=len(verified),
        applicable=len(applicable),
        counts={status.value: counts.get(status.value, 0) for status in Status},
    )


def gain_if_fixed(results: Sequence[CheckResult], check_id: str) -> int:
    """Points the score would gain if this one check passed."""
    current = _value([r for r in results if r.status.verified])
    target = next((r for r in results if r.definition.id == check_id), None)
    if current is None or target is None or target.status not in (Status.WARN, Status.FAIL):
        return 0
    fixed = [
        r if r.definition.id != check_id else CheckResult(r.definition, Status.OK, r.observed)
        for r in results
        if r.status.verified
    ]
    after = _value(fixed)
    return max(0, (after or 0) - current)


def _value(verified: Sequence[CheckResult]) -> int | None:
    total = sum(r.definition.severity.weight for r in verified)
    if total == 0:
        return None
    earned = sum(
        r.definition.severity.weight * (1.0 if r.status is Status.OK else 0.5)
        for r in verified
        if r.status in (Status.OK, Status.WARN)
    )
    return round(100 * earned / total)
