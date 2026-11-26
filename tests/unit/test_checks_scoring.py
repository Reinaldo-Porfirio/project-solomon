from solomon.checks.catalog import parse_check
from solomon.checks.model import CheckResult, Status
from solomon.checks.scoring import gain_if_fixed, score


def result(check_id, severity, status):
    definition = parse_check(
        {
            "id": check_id,
            "title": "t",
            "category": "sistema",
            "severity": severity,
            "platform": "windows",
            "collector": "powershell",
            "collect": "x",
            "pass": [{"field": "A", "op": "eq", "value": 1}],
            "expected": "e",
            "observed": "o",
            "why": "w",
            "fix_steps": ["f"],
        }
    )
    return CheckResult(definition, status, "o")


def test_score_weights_ok_full_and_warn_half():
    results = [
        result("WIN-TST-001", "alta", Status.OK),  # 10 of 10
        result("WIN-TST-002", "media", Status.WARN),  # 2.5 of 5
        result("WIN-TST-003", "baixa", Status.FAIL),  # 0 of 2
    ]
    assert score(results).value == round(100 * 12.5 / 17)


def test_unverified_checks_do_not_count_as_passing():
    results = [
        result("WIN-TST-001", "alta", Status.FAIL),
        result("WIN-TST-002", "alta", Status.NOT_VERIFIED),
        result("WIN-TST-003", "alta", Status.ERROR),
        result("WIN-TST-004", "alta", Status.NOT_APPLICABLE),
    ]
    s = score(results)
    assert s.value == 0
    assert (s.verified, s.applicable) == (1, 3)
    assert s.coverage == "1 de 3"


def test_no_score_without_weighted_evidence():
    assert score([]).value is None
    assert score([result("WIN-TST-001", "alta", Status.NOT_VERIFIED)]).value is None
    assert score([result("WIN-TST-001", "info", Status.FAIL)]).value is None


def test_info_checks_do_not_move_the_score():
    base = [result("WIN-TST-001", "alta", Status.OK)]
    with_info = base + [result("WIN-TST-002", "info", Status.WARN)]
    assert score(base).value == score(with_info).value == 100


def test_gain_if_fixed():
    results = [
        result("WIN-TST-001", "alta", Status.FAIL),
        result("WIN-TST-002", "alta", Status.OK),
    ]
    assert gain_if_fixed(results, "WIN-TST-001") == 50
    assert gain_if_fixed(results, "WIN-TST-002") == 0
    assert gain_if_fixed(results, "WIN-NOPE-001") == 0


def test_counts_cover_every_status():
    counts = score([result("WIN-TST-001", "alta", Status.OK)]).counts
    assert set(counts) == {status.value for status in Status}
