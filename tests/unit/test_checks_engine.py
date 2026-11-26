from solomon.checks.catalog import parse_entries
from solomon.checks.engine import CheckEngine
from solomon.checks.model import CollectorOutput, Status


def raw(check_id, platform="windows", collector="powershell"):
    return {
        "id": check_id,
        "title": "t",
        "category": "sistema",
        "severity": "alta",
        "platform": platform,
        "collector": collector,
        "collect": "x",
        "pass": [{"field": "A", "op": "eq", "value": 1}],
        "expected": "e",
        "observed": "A={A}",
        "why": "w",
        "fix_steps": ["f"],
    }


class FakeRunner:
    collector = "powershell"
    method = "fake"

    def __init__(self, outputs):
        self.outputs = outputs
        self.calls = []

    def run(self, checks):
        self.calls.append([c.id for c in checks])
        return {c.id: self.outputs[c.id] for c in checks if c.id in self.outputs}


def test_engine_runs_only_this_platform_and_builds_evidence():
    checks = parse_entries(
        [
            ("a", raw("WIN-TST-001")),
            ("b", raw("WIN-TST-002")),
            ("c", raw("LNX-TST-001", "linux", "sh")),
        ]
    )
    runner = FakeRunner(
        {
            "WIN-TST-001": CollectorOutput(True, data={"A": 1}),
            "WIN-TST-002": CollectorOutput(False, error="boom"),
        }
    )
    run = CheckEngine("windows", "Windows 11", [runner]).run(checks)
    assert runner.calls == [["WIN-TST-001", "WIN-TST-002"]]
    statuses = {r.definition.id: r.status for r in run.results}
    assert statuses == {"WIN-TST-001": Status.OK, "WIN-TST-002": Status.ERROR}
    ok = next(r for r in run.results if r.status is Status.OK)
    assert ok.evidence is not None
    assert ok.evidence.raw_data == {"A": 1}
    assert ok.evidence.collection_method == "fake"
    assert next(r for r in run.results if r.status is Status.ERROR).evidence is None
    assert run.score.value == 100
    assert run.score.coverage == "1 de 2"


def test_missing_runner_marks_checks_as_error():
    checks = parse_entries([("a", raw("WIN-TST-001", collector="sh"))])
    run = CheckEngine("windows", "Windows", []).run(checks)
    assert run.results[0].status is Status.ERROR
    assert "indisponível" in run.results[0].reason


def test_check_missing_from_runner_output_is_error_not_ok():
    checks = parse_entries([("a", raw("WIN-TST-001"))])
    run = CheckEngine("windows", "Windows", [FakeRunner({})]).run(checks)
    assert run.results[0].status is Status.ERROR
