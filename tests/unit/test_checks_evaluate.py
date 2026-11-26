import pytest

from solomon.checks.catalog import parse_check
from solomon.checks.evaluate import evaluate, matches, render
from solomon.checks.model import CollectorOutput, Condition, Status


def check(**overrides):
    raw = {
        "id": "WIN-TST-001",
        "title": "Teste",
        "category": "sistema",
        "severity": "media",
        "platform": "windows",
        "collector": "powershell",
        "collect": "x",
        "pass": [{"field": "Value", "op": "lte", "value": 1}],
        "expected": "≤ 1",
        "observed": "Valor {Value}",
        "why": "w",
        "fix_steps": ["f"],
    }
    raw.update(overrides)
    return parse_check(raw)


@pytest.mark.parametrize(
    ("op", "actual", "expected", "result"),
    [
        ("eq", 1, 1, True),
        ("eq", "Normal", "normal", True),
        ("eq", True, 1, False),
        ("eq", 1, True, False),
        ("eq", False, False, True),
        ("ne", 0, 1, True),
        ("in", 2, [1, 2], True),
        ("in", True, [1], False),
        ("not_in", 3, [1, 2], True),
        ("lt", 1, 2, True),
        ("lte", 2, 2, True),
        ("gt", 3, 2, True),
        ("gte", 2, 2, True),
        ("lte", "1", 2, False),
        ("gt", True, 0, False),
        ("lte", 1.5, 2, True),
    ],
)
def test_operators(op, actual, expected, result):
    assert matches(Condition("X", op, expected), {"X": actual}) is result


def test_unknown_operator_raises():
    with pytest.raises(ValueError):
        matches(Condition("X", "regex", "."), {"X": 1})


def test_no_output_is_an_error():
    status, _, reason = evaluate(check(), None)
    assert status is Status.ERROR
    assert reason


def test_denied_collection_is_not_verified_never_ok():
    status, _, reason = evaluate(
        check(), CollectorOutput(False, error="Acesso negado", denied=True)
    )
    assert status is Status.NOT_VERIFIED
    assert "administrador" in reason


def test_collection_error_is_reported_and_shortened():
    status, _, reason = evaluate(check(), CollectorOutput(False, error="x" * 1000))
    assert status is Status.ERROR
    assert len(reason) <= 300


@pytest.mark.parametrize("data", [None, [], "texto", 3])
def test_non_object_data_is_not_verified(data):
    assert evaluate(check(), CollectorOutput(True, data=data))[0] is Status.NOT_VERIFIED


def test_missing_field_is_not_verified_never_ok():
    status, _, reason = evaluate(check(), CollectorOutput(True, data={"Other": 1}))
    assert status is Status.NOT_VERIFIED
    assert "Value" in reason


def test_null_field_falls_back_to_default():
    definition = check(defaults={"Value": 0})
    assert evaluate(definition, CollectorOutput(True, data={"Value": None}))[0] is Status.OK


def test_warn_then_fail_then_otherwise_order():
    definition = check(
        warn=[{"field": "Value", "op": "lte", "value": 3}],
        fail=[{"field": "Value", "op": "lte", "value": 10}],
        otherwise="not_verified",
    )
    statuses = [
        evaluate(definition, CollectorOutput(True, data={"Value": value}))[0]
        for value in (1, 3, 10, 11)
    ]
    assert statuses == [Status.OK, Status.WARN, Status.FAIL, Status.NOT_VERIFIED]


def test_applicable_if():
    definition = check(applicable_if=[{"field": "Mode", "op": "eq", "value": "Normal"}])
    data = {"Mode": "Passive Mode", "Value": 99}
    assert evaluate(definition, CollectorOutput(True, data=data))[0] is Status.NOT_APPLICABLE
    no_mode = evaluate(definition, CollectorOutput(True, data={"Value": 1}))
    assert no_mode[0] is Status.NOT_VERIFIED


def test_render_only_substitutes_plain_names():
    values = {"A": True, "B": [1, 2], "C": None, "D": []}
    assert render("{A} {B} {C} {D} {missing}", values) == "sim 1, 2 ? nenhum ?"
    # attribute/index syntax is left untouched: no format() evaluation of data
    assert render("{A.__class__} {B[0]}", values) == "{A.__class__} {B[0]}"


def test_render_is_bounded():
    assert len(render("{A}", {"A": "x" * 1000})) <= 160
