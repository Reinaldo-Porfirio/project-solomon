import json
from dataclasses import asdict

import pytest

from solomon.analysis.engine import AnalysisEngine
from solomon.analysis.health import HealthEngine
from solomon.core.evidence import Evidence
from solomon.reporting import load_report, prepare_report, report_evidence, save_reports


def firewall_evidence():
    return Evidence(
        "fw",
        "mock",
        "network.firewall",
        "localhost",
        "Windows Defender Firewall",
        "Disabled <script>alert(1)</script>",
        {
            "profiles": [{"Name": "Private", "Enabled": False}],
            "note": "api_key=supersecret",
            "community": "public-secret",
        },
        0.7,
        "Windows",
        "mock",
        "2026-01-01T00:00:00+00:00",
    )


def result():
    evidence = [firewall_evidence()]
    analysis = AnalysisEngine("Windows 11").run(evidence)
    return {
        "schema_version": 1,
        "session_id": "LOCAL-TEST",
        "kind": "audit",
        "session_status": "COMPLETED",
        "target": "Windows 11",
        "platform": "Windows 11",
        "status": {"firewall": "SUCCESS"},
        "checks": [],
        "evidence": evidence,
        "findings": analysis.findings,
        "security_health": analysis.health.overall,
        "limitations": [],
    }


def test_exports_are_redacted_escaped_and_hashed(tmp_path):
    paths = save_reports(result(), tmp_path)
    report = load_report(paths["json"])
    assert report["session_id"] == "LOCAL-TEST"
    for path in paths.values():
        text = path.read_text(encoding="utf-8")
        assert "supersecret" not in text
        assert "public-secret" not in text
    rendered = paths["html"].read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "default-src 'none'" in rendered
    assert len(report["evidence"][0]["sha256"]) == 64
    assert report["findings"][0]["evidence"][0]["sha256"] == report["evidence"][0]["sha256"]
    assert len(report_evidence(report)) == 1


def test_modified_evidence_rejected(tmp_path):
    path = save_reports(result(), tmp_path)["json"]
    data = json.loads(path.read_text(encoding="utf-8"))
    data["evidence"][0]["observation"] = "altered"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="Hash"):
        load_report(path)


def test_report_path_cannot_escape_output(tmp_path):
    data = result()
    data["session_id"] = "../../outside"
    with pytest.raises(ValueError):
        save_reports(data, tmp_path)


def test_offline_reanalysis_preserves_findings_after_secret_redaction():
    report = prepare_report(result())
    previous = report["findings"]
    regenerated = AnalysisEngine("Windows 11").run(report_evidence(report)).findings
    assert {f["finding_id"] for f in previous} == {asdict(f)["finding_id"] for f in regenerated}


def test_audit_rules_loaded_in_normal_execution_and_findings_are_deterministic():
    firewall = firewall_evidence()
    first = AnalysisEngine("Windows 11").run([firewall])
    second = AnalysisEngine("Windows 11").run([firewall])
    assert len(first.findings) == 1
    assert first.findings == second.findings
    assert first.findings[0].confidence == 0.7
    assert first.findings[0].recommendation
    assert first.findings[0].evidence[0] == firewall


def test_health_engine_does_not_retain_previous_category_state():
    finding = AnalysisEngine("Windows 11").run([firewall_evidence()]).findings[0]
    engine = HealthEngine()
    original = engine.calculate([]).overall
    engine.calculate([finding])
    assert engine.calculate([]).overall == original == 100
