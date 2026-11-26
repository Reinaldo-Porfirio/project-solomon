import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from solomon.checks.model import CollectorOutput
from solomon.cli import main
from solomon.platform.base.capabilities import PrivilegeLevel

FIXTURES = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "checks" / "windows.json").read_text("utf-8")
)


def first_case(status):
    """Collector outputs choosing, per check, the first fixture with this status (or OK)."""
    outputs = {}
    for check_id, cases in FIXTURES.items():
        if check_id.startswith("_"):
            continue
        case = next((c for c in cases if c["status"] == status), cases[0])
        outputs[check_id] = CollectorOutput(True, data=case["data"])
    return outputs


@pytest.fixture
def fake_platform():
    caps = SimpleNamespace(
        platform="Windows 11 (teste)", privilege_level=PrivilegeLevel.STANDARD_USER
    )
    detector = SimpleNamespace(detect=lambda: caps)
    with patch("solomon.cli.get_platform_detector", return_value=detector):
        yield


def run_cli(args, outputs, capsys):
    with patch(
        "solomon.platform.windows.powershell_runner.PowerShellRunner.run",
        lambda self, checks: {c.id: outputs[c.id] for c in checks if c.id in outputs},
    ):
        code = main(args)
    return code, capsys.readouterr().out


def test_json_output_is_complete_and_hashed(fake_platform, capsys):
    code, out = run_cli(["check", "--json"], first_case("FAIL"), capsys)
    data = json.loads(out)
    assert code == 0
    assert data["kind"] == "check"
    assert len(data["results"]) == 22
    assert data["score"]["applicable"] == 22
    with_evidence = [r for r in data["results"] if r["evidence"]]
    assert with_evidence
    assert all(len(r["evidence"]["sha256"]) == 64 for r in with_evidence)
    assert data["results"][0]["status"] == "FAIL"  # worst first


def test_table_output_shows_score_coverage_and_todo(fake_platform, capsys):
    code, out = run_cli(["check", "--no-color"], first_case("FAIL"), capsys)
    assert code == 0
    assert "NOTA" in out and "COBERTURA 22 de 22" in out
    assert "O QUE CORRIGIR PRIMEIRO" in out
    assert "\033[" not in out


def test_strict_exit_code(fake_platform, capsys):
    assert run_cli(["check", "--strict"], first_case("FAIL"), capsys)[0] == 1
    assert run_cli(["check", "--strict"], first_case("OK"), capsys)[0] == 0


def test_all_errors_exit_code(fake_platform, capsys):
    assert run_cli(["check"], {}, capsys)[0] == 2


def test_explain_one_check(fake_platform, capsys):
    code, out = run_cli(
        ["check", "--explain", "win-blk-001", "--no-color"], first_case("FAIL"), capsys
    )
    assert code == 0
    assert "WIN-BLK-001" in out and "COMO CORRIGIR" in out and "FALHA" in out


def test_explain_unknown_check(fake_platform, capsys):
    assert run_cli(["check", "--explain", "WIN-NOPE-999"], first_case("OK"), capsys)[0] == 2


def test_category_filter(fake_platform, capsys):
    code, out = run_cli(["check", "--json", "--category", "contas"], first_case("OK"), capsys)
    assert {r["category"] for r in json.loads(out)["results"]} == {"contas"}
