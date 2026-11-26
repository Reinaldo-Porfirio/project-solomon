"""Runs every PowerShell check of the catalog in as few processes as possible.

Starting Windows PowerShell costs ~0.5 s, so checks are batched into one script
(split only if the command line would exceed Windows' limit). Each check runs in
its own try/catch: one failure never hides the others. Scripts come from the
packaged catalog only; no user input is interpolated into them.
"""

import base64
import json
import os
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from solomon.checks.model import CheckDefinition, CollectorOutput
from solomon.platform.base.subprocess import SafeSubprocess

MARKER = "<<<SOLOMON-JSON>>>"
# CreateProcess accepts 32 767 characters; keep room for the executable and flags.
MAX_ENCODED = 30_000
MAX_DATA_BYTES = 16_384

PRELUDE_SOURCE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$script:SolomonCache = @{}
function Get-SolomonCached([string]$Key, [scriptblock]$Factory) {
    if (-not $script:SolomonCache.ContainsKey($Key)) { $script:SolomonCache[$Key] = & $Factory }
    return $script:SolomonCache[$Key]
}
function Invoke-SolomonCheck([scriptblock]$Collect) {
    try {
        $items = @(& $Collect)
        $data = if ($items.Count -gt 0) { $items[0] } else { $null }
        return [ordered]@{ ok = $true; data = $data }
    } catch {
        $e = $_.Exception
        $denied = ($e -is [System.UnauthorizedAccessException]) -or
            ($_.CategoryInfo.Category -eq 'PermissionDenied') -or ($e.HResult -eq -2147024891)
        return [ordered]@{ ok = $false; denied = [bool]$denied; error = [string]$e.Message }
    }
}
$solomonResults = [ordered]@{}
"""

EPILOGUE_SOURCE = f"""
'{MARKER}'
$solomonResults | ConvertTo-Json -Depth 6 -Compress
"""


def powershell_executable() -> str | None:
    """Windows PowerShell by absolute path (not PATH lookup), else PowerShell 7."""
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    builtin = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if builtin.is_file():
        return str(builtin)
    return shutil.which("pwsh")


def compact(script: str) -> str:
    """Drop indentation and blank lines: PowerShell ignores them and the command line shrinks."""
    return "\n".join(line.strip() for line in script.splitlines() if line.strip()) + "\n"


PRELUDE = compact(PRELUDE_SOURCE)
EPILOGUE = compact(EPILOGUE_SOURCE)


def check_block(check: CheckDefinition) -> str:
    # IDs are validated against ^(WIN|LNX)-[A-Z]{2,5}-\d{3}$ by the catalog loader.
    return compact(f"$solomonResults['{check.id}'] = Invoke-SolomonCheck {{\n{check.collect}\n}}")


def encode(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def build_scripts(checks: Sequence[CheckDefinition]) -> list[str]:
    """Group checks into scripts whose encoded size fits on one command line."""
    scripts: list[str] = []
    blocks: list[str] = []
    for check in checks:
        block = check_block(check)
        candidate = PRELUDE + "".join(blocks) + block + EPILOGUE
        if blocks and len(encode(candidate)) > MAX_ENCODED:
            scripts.append(PRELUDE + "".join(blocks) + EPILOGUE)
            blocks = []
        if len(encode(PRELUDE + block + EPILOGUE)) > MAX_ENCODED:
            raise ValueError(f"{check.id}: script grande demais para a linha de comando.")
        blocks.append(block)
    if blocks:
        scripts.append(PRELUDE + "".join(blocks) + EPILOGUE)
    return scripts


def parse_output(stdout: str, expected: Sequence[str]) -> dict[str, CollectorOutput]:
    text = stdout.lstrip("\ufeff")
    position = text.rfind(MARKER)
    if position < 0:
        raise ValueError("Saída do PowerShell sem o marcador de resultado.")
    payload = json.loads(text[position + len(MARKER) :].strip())
    if not isinstance(payload, dict):
        raise ValueError("Resultado do PowerShell não é um objeto JSON.")
    outputs: dict[str, CollectorOutput] = {}
    for check_id in expected:
        item = payload.get(check_id)
        if not isinstance(item, dict):
            continue
        if item.get("ok") is True:
            data = item.get("data")
            if len(json.dumps(data, ensure_ascii=False).encode("utf-8")) > MAX_DATA_BYTES:
                outputs[check_id] = CollectorOutput(False, error="Saída grande demais; ignorada.")
            else:
                outputs[check_id] = CollectorOutput(True, data=data)
        else:
            outputs[check_id] = CollectorOutput(
                False, error=str(item.get("error", "")), denied=bool(item.get("denied"))
            )
    return outputs


class PowerShellRunner:
    collector = "powershell"
    method = "PowerShell (lote, sem admin)"

    def __init__(self, timeout: int = 60, executable: str | None = None):
        self.timeout = timeout
        self.executable = executable

    def run(self, checks: Sequence[CheckDefinition]) -> dict[str, CollectorOutput]:
        executable = self.executable or powershell_executable()
        if executable is None:
            return self._fail_all(checks, "PowerShell não encontrado.")
        outputs: dict[str, CollectorOutput] = {}
        process = SafeSubprocess(timeout=self.timeout)
        index = {check.id: check for check in checks}
        for script in build_scripts(checks):
            ids = [check_id for check_id in index if f"$solomonResults['{check_id}']" in script]
            result = process.run(
                [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand"]
                + [encode(script)]
            )
            try:
                outputs.update(parse_output(result.stdout, ids))
            except (ValueError, json.JSONDecodeError) as exc:
                detail = result.error_message or result.stderr or str(exc)
                outputs.update(self._fail_all([index[i] for i in ids], _first_line(detail)))
        return outputs

    @staticmethod
    def _fail_all(checks: Sequence[CheckDefinition], message: str) -> dict[str, CollectorOutput]:
        return {check.id: CollectorOutput(False, error=message) for check in checks}


def _first_line(text: Any) -> str:
    lines = [line.strip() for line in str(text).splitlines() if line.strip()]
    return lines[0][:300] if lines else "Falha ao executar o PowerShell."
