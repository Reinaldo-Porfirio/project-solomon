import json
import re
from pathlib import Path

import pytest

from solomon.checks.catalog import CatalogError, load_catalog, parse_check, parse_entries
from solomon.checks.evaluate import evaluate
from solomon.checks.model import CollectorOutput, Status

FIXTURES = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "checks" / "windows.json").read_text("utf-8")
)
CATALOG = load_catalog("windows")
BY_ID = {check.id: check for check in CATALOG}

# Read-only guarantee: collectors must never contain commands that change the system.
FORBIDDEN = re.compile(
    r"\b(Set|Remove|Disable|Enable|Add|Clear|Stop|Start|Restart|Install|Uninstall|Register|"
    r"Unregister|Update|Rename|Move|Copy)-[A-Za-z]+|\bNew-Item(Property)?\b|"
    r"\bInvoke-(WebRequest|RestMethod|Expression)\b|\biex\b|\bnet(\.exe)?\"?\s+accounts\s+/",
    re.IGNORECASE,
)


def minimal(**overrides):
    raw = {
        "id": "WIN-TST-001",
        "title": "Teste",
        "category": "sistema",
        "severity": "baixa",
        "platform": "windows",
        "collector": "powershell",
        "collect": "[pscustomobject]@{ A = 1 }",
        "pass": [{"field": "A", "op": "eq", "value": 1}],
        "expected": "A = 1",
        "observed": "A = {A}",
        "why": "Motivo.",
        "fix_steps": ["Passo."],
    }
    raw.update(overrides)
    return raw


def test_catalog_has_the_22_planned_windows_checks():
    assert len(CATALOG) == 22
    assert len(BY_ID) == 22


def test_v03_checks_never_require_admin():
    assert not [c.id for c in CATALOG if c.requires_admin]


@pytest.mark.parametrize("check", CATALOG, ids=lambda c: c.id)
def test_collectors_are_read_only(check):
    assert not FORBIDDEN.search(check.collect), check.collect


@pytest.mark.parametrize("check", CATALOG, ids=lambda c: c.id)
def test_every_check_explains_and_fixes(check):
    assert check.why and check.expected and check.fix_steps
    assert all(step for step in check.fix_steps)


@pytest.mark.parametrize("check", CATALOG, ids=lambda c: c.id)
def test_every_check_has_passing_and_failing_fixtures(check):
    cases = FIXTURES.get(check.id, [])
    statuses = {case["status"] for case in cases}
    assert "OK" in statuses
    assert statuses & {"WARN", "FAIL"}


CASES = [
    (check_id, case)
    for check_id, cases in FIXTURES.items()
    if not check_id.startswith("_")
    for case in cases
]


@pytest.mark.parametrize(
    ("check_id", "case"), CASES, ids=[f"{cid}-{case['name']}" for cid, case in CASES]
)
def test_fixture_case(check_id, case):
    status, observed, _ = evaluate(BY_ID[check_id], CollectorOutput(True, data=case["data"]))
    assert status is Status(case["status"])
    assert "{" not in observed


def test_no_fixture_for_unknown_check():
    assert {key for key in FIXTURES if not key.startswith("_")} == set(BY_ID)


def test_minimal_entry_parses():
    check = parse_check(minimal())
    assert check.id == "WIN-TST-001"
    assert check.otherwise is Status.FAIL


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "win-tst-1"}, "ID"),
        ({"unexpected": True}, "desconhecidos"),
        ({"severity": "critica"}, "severity"),
        ({"platform": "macos"}, "platform"),
        ({"collector": "cmd"}, "collector"),
        ({"category": "outra"}, "category"),
        ({"otherwise": "ok"}, "otherwise"),
        ({"pass": []}, "ao menos uma"),
        ({"pass": [{"field": "A", "op": "regex", "value": "."}]}, "operador"),
        ({"pass": [{"field": "A", "op": "in", "value": 1}]}, "lista"),
        ({"pass": [{"field": "A.B", "op": "eq", "value": 1}]}, "campo"),
        ({"pass": [{"field": "A", "op": "eq"}]}, "field, op e value"),
        ({"title": "  "}, "title"),
        ({"fix_steps": "um passo"}, "fix_steps"),
        ({"defaults": {"bad key": 1}}, "defaults"),
    ],
)
def test_invalid_entries_are_rejected(overrides, message):
    with pytest.raises(CatalogError, match=message):
        parse_check(minimal(**overrides))


def test_missing_required_field_is_rejected():
    raw = minimal()
    del raw["why"]
    with pytest.raises(CatalogError, match="obrigatórios"):
        parse_check(raw)


def test_duplicate_ids_are_rejected():
    with pytest.raises(CatalogError, match="duplicado"):
        parse_entries([("a.toml", minimal()), ("b.toml", minimal())])


def test_platform_filter():
    linux = minimal(id="LNX-TST-001", platform="linux", collector="sh")
    checks = parse_entries([("a.toml", minimal()), ("b.toml", linux)])
    assert [c.platform for c in checks] == ["windows", "linux"]
    assert load_catalog("linux") == []
