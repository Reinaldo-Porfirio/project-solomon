"""Runs the catalog through platform runners and evaluates the results."""

import socket
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from solomon.core.evidence import Evidence

from .evaluate import evaluate
from .model import CheckDefinition, CheckResult, CollectorOutput, Status
from .scoring import Score, score


class CollectorRunner(Protocol):
    """Executes the ``collect`` snippets of one collector type (``powershell``, ``sh``)."""

    collector: str
    method: str

    def run(self, checks: Sequence[CheckDefinition]) -> dict[str, CollectorOutput]: ...


@dataclass(frozen=True)
class CheckRun:
    platform: str
    host: str
    started_at: str
    duration_ms: int
    results: list[CheckResult]
    score: Score


class CheckEngine:
    def __init__(self, platform_id: str, platform_label: str, runners: Sequence[CollectorRunner]):
        self.platform_id = platform_id
        self.platform_label = platform_label
        self.runners: Mapping[str, CollectorRunner] = {r.collector: r for r in runners}

    def run(self, checks: Sequence[CheckDefinition]) -> CheckRun:
        started = time.perf_counter()
        started_at = datetime.now(UTC).isoformat()
        host = socket.gethostname()
        selected = [c for c in checks if c.platform == self.platform_id]

        outputs: dict[str, CollectorOutput] = {}
        methods: dict[str, str] = {}
        for collector in sorted({c.collector for c in selected}):
            group = [c for c in selected if c.collector == collector]
            runner = self.runners.get(collector)
            if runner is None:
                error = CollectorOutput(False, error=f"Coletor '{collector}' indisponível aqui.")
                outputs.update({c.id: error for c in group})
                continue
            outputs.update(runner.run(group))
            methods[collector] = runner.method

        collected_at = datetime.now(UTC).isoformat()
        results = []
        for check in selected:
            output = outputs.get(check.id)
            status, observed, reason = evaluate(check, output)
            evidence = None
            if output is not None and output.ok and status is not Status.ERROR:
                evidence = Evidence(
                    evidence_id=f"E-{check.id}",
                    source="solomon.checks",
                    category=f"check.{check.category}",
                    asset=host,
                    component=check.id,
                    observation=observed,
                    raw_data=output.data,
                    confidence=1.0,
                    platform=self.platform_label,
                    collection_method=methods.get(check.collector, check.collector),
                    timestamp=collected_at,
                )
            results.append(CheckResult(check, status, observed, reason, evidence))

        return CheckRun(
            platform=self.platform_label,
            host=host,
            started_at=started_at,
            duration_ms=round((time.perf_counter() - started) * 1000),
            results=results,
            score=score(results),
        )
