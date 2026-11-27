"""Builds real CheckRun objects from the catalog and the JSON fixtures (no PowerShell)."""

import json
from pathlib import Path

from solomon.checks.catalog import load_catalog
from solomon.checks.engine import CheckEngine
from solomon.checks.model import CollectorOutput

FIXTURES = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "checks" / "windows.json").read_text("utf-8")
)
CATALOG = load_catalog("windows")


def outputs(status: str = "FAIL", overrides: dict | None = None) -> dict[str, CollectorOutput]:
    """Per check, the first fixture with ``status`` (falls back to the first case)."""
    result = {}
    for check_id, cases in FIXTURES.items():
        if check_id.startswith("_"):
            continue
        case = next((c for c in cases if c["status"] == status), cases[0])
        result[check_id] = CollectorOutput(True, data=case["data"])
    result.update(overrides or {})
    return result


class FixtureRunner:
    collector = "powershell"
    method = "fixture"

    def __init__(self, data: dict[str, CollectorOutput]):
        self.data = data

    def run(self, checks):
        return {c.id: self.data[c.id] for c in checks if c.id in self.data}


def make_run(status: str = "FAIL", overrides: dict | None = None):
    engine = CheckEngine(
        "windows", "Windows 11 (teste)", [FixtureRunner(outputs(status, overrides))]
    )
    return engine.run(CATALOG)
