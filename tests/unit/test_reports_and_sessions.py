"""Legacy report exporter (rewritten in phase 6): escaping, redaction and integrity."""

import json

import pytest

from solomon.core.evidence import Evidence
from solomon.reporting import load_report, report_evidence, save_reports


def evidence():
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
    return {
        "schema_version": 1,
        "session_id": "LOCAL-TEST",
        "kind": "check",
        "session_status": "COMPLETED",
        "target": "Windows 11",
        "platform": "Windows 11",
        "status": {"firewall": "SUCCESS"},
        "checks": [],
        "evidence": [evidence()],
        "findings": [],
        "security_health": None,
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
