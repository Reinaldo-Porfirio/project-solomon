import json
import os
from unittest.mock import patch

import pytest

from solomon.checks.catalog import load_catalog, parse_check
from solomon.platform.base.subprocess import SubprocessResult
from solomon.platform.windows import powershell_runner as pr

CATALOG = load_catalog("windows")


def fake_check(check_id="WIN-TST-001", collect="[pscustomobject]@{ A = 1 }"):
    return parse_check(
        {
            "id": check_id,
            "title": "t",
            "category": "sistema",
            "severity": "baixa",
            "platform": "windows",
            "collector": "powershell",
            "collect": collect,
            "pass": [{"field": "A", "op": "eq", "value": 1}],
            "expected": "e",
            "observed": "o",
            "why": "w",
            "fix_steps": ["f"],
        }
    )


def ok_stdout(payload):
    return "﻿WARNING: noise\n" + pr.MARKER + "\n" + json.dumps(payload)


def test_whole_catalog_fits_one_process():
    scripts = pr.build_scripts(CATALOG)
    assert len(scripts) == 1
    assert all(f"$solomonResults['{c.id}']" in scripts[0] for c in CATALOG)
    assert len(pr.encode(scripts[0])) <= pr.MAX_ENCODED


def test_large_batches_are_split_under_the_command_line_limit():
    big = "\n".join(f"$x{i} = {i}" for i in range(300)) + "\n[pscustomobject]@{ A = 1 }"
    checks = [fake_check(f"WIN-TST-{n:03d}", big) for n in range(1, 13)]
    scripts = pr.build_scripts(checks)
    assert len(scripts) > 1
    assert all(len(pr.encode(script)) <= pr.MAX_ENCODED for script in scripts)
    joined = "".join(scripts)
    assert all(joined.count(f"$solomonResults['{c.id}']") == 1 for c in checks)


def test_single_oversized_check_is_rejected():
    huge = fake_check(collect="#" + "x" * 40_000)
    with pytest.raises(ValueError, match="grande demais"):
        pr.build_scripts([huge])


def test_compact_removes_indentation_and_blank_lines():
    assert pr.compact("  a\n\n    b  \n") == "a\nb\n"


def test_parse_output_maps_success_errors_and_denials():
    stdout = ok_stdout(
        {
            "WIN-TST-001": {"ok": True, "data": {"A": 1}},
            "WIN-TST-002": {"ok": False, "denied": True, "error": "Acesso negado"},
            "WIN-TST-003": {"ok": False, "denied": False, "error": "boom"},
        }
    )
    out = pr.parse_output(stdout, ["WIN-TST-001", "WIN-TST-002", "WIN-TST-003", "WIN-TST-004"])
    assert out["WIN-TST-001"].ok and out["WIN-TST-001"].data == {"A": 1}
    assert out["WIN-TST-002"].denied
    assert out["WIN-TST-003"].error == "boom"
    assert "WIN-TST-004" not in out


def test_parse_output_ignores_ids_not_requested():
    out = pr.parse_output(ok_stdout({"WIN-EVIL-001": {"ok": True, "data": {}}}), ["WIN-TST-001"])
    assert out == {}


def test_parse_output_rejects_oversized_data():
    stdout = ok_stdout({"WIN-TST-001": {"ok": True, "data": {"A": "x" * 20_000}}})
    out = pr.parse_output(stdout, ["WIN-TST-001"])
    assert not out["WIN-TST-001"].ok


@pytest.mark.parametrize("stdout", ["", "no marker here", pr.MARKER + "\n[1, 2]"])
def test_parse_output_rejects_malformed_output(stdout):
    with pytest.raises(ValueError):
        pr.parse_output(stdout, ["WIN-TST-001"])


def test_runner_uses_one_process_and_encoded_command():
    checks = [fake_check("WIN-TST-001"), fake_check("WIN-TST-002")]
    payload = {c.id: {"ok": True, "data": {"A": 1}} for c in checks}
    with patch.object(pr.SafeSubprocess, "run") as run:
        run.return_value = SubprocessResult(ok_stdout(payload), "", 0, True)
        out = pr.PowerShellRunner(executable="powershell.exe").run(checks)
    assert run.call_count == 1
    command = run.call_args.args[0]
    assert command[:5] == [
        "powershell.exe",
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
    ]
    assert all(out[c.id].ok for c in checks)


def test_runner_failure_marks_every_check_as_error():
    checks = [fake_check("WIN-TST-001"), fake_check("WIN-TST-002")]
    with patch.object(pr.SafeSubprocess, "run") as run:
        run.return_value = SubprocessResult("", "", -1, False, "Command timed out after 60s")
        out = pr.PowerShellRunner(executable="powershell.exe").run(checks)
    assert {c.id for c in checks} == set(out)
    assert all(not o.ok and "timed out" in o.error for o in out.values())


def test_runner_without_powershell():
    with patch.object(pr, "powershell_executable", return_value=None):
        out = pr.PowerShellRunner().run([fake_check()])
    assert not out["WIN-TST-001"].ok


def test_executable_is_resolved_by_absolute_path(tmp_path, monkeypatch):
    exe = tmp_path / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    assert pr.powershell_executable() == str(exe)


windows_only = pytest.mark.skipif(os.name != "nt", reason="precisa do PowerShell do Windows")


@windows_only
def test_generated_scripts_have_no_powershell_syntax_errors(tmp_path):
    from solomon.platform.base.subprocess import SafeSubprocess

    for index, script in enumerate(pr.build_scripts(CATALOG)):
        path = tmp_path / f"batch{index}.ps1"
        path.write_text(script, encoding="utf-8-sig")
        parse = (
            "$t = $null; $e = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile("
            f"'{path}', [ref]$t, [ref]$e); "
            "($e | ForEach-Object { $_.Message }) -join ' | '"
        )
        result = SafeSubprocess(timeout=60).run(
            [
                pr.powershell_executable(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                parse,
            ]
        )
        assert result.success, result.stderr
        assert result.stdout == "", result.stdout


@windows_only
def test_live_run_answers_every_check():
    out = pr.PowerShellRunner().run(CATALOG)
    assert set(out) == {c.id for c in CATALOG}
    helper_errors = [
        o.error for o in out.values() if "Solomon" in o.error or "não é reconhecido" in o.error
    ]
    assert not helper_errors
    assert sum(o.ok for o in out.values()) >= len(CATALOG) // 2
