# Project Solomon

![CI](https://github.com/Reinaldo-Porfirio/project-solomon/actions/workflows/ci.yml/badge.svg?branch=v0.3)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

> 🇧🇷 [Leia em português](README.pt-BR.md)

> [!NOTE]
> **Version 0.3 is being rebuilt.** Solomon is turning into a read-only Windows tool that combines **home-network monitoring** (ICMP/SNMP) with **security posture checks**, shows both in a local control-room dashboard and feeds the results to **Zabbix**. The full plan is in [docs/PLANEJAMENTO.md](docs/PLANEJAMENTO.md) (Portuguese).
>
> The previous version (authorized pentest framework + local audit) is preserved in the [`v0.2-pentest`](https://github.com/Reinaldo-Porfirio/project-solomon/tree/v0.2-pentest) tag.

## What it will do

- **Monitor** the router, this PC and other devices: latency, packet loss, jitter, availability and alerts with hysteresis.
- **Check** about 22 Windows security settings (Defender, BitLocker, firewall, SMBv1, accounts, updates...) as a **standard user**. Anything that needs admin is reported as "not verified", never as passed.
- **Prove** every result with evidence hashed with SHA-256; tampered evidence is rejected on re-analysis.
- **Explain** each failure in plain language, with the exact fix to copy. Solomon never changes the system itself.
- **Integrate** with Zabbix 7.0 LTS: each check becomes a trapper item with a trigger.

## Current state

| Phase | Status |
|---|---|
| 0. Cleanup, archive v0.2, CI | done |
| 1. Declarative check engine (`solomon check`) | done |
| 2. History (SQLite) and local dashboard (`solomon run`) | done |
| 3. Network monitoring (ICMP) | next |
| 4. Zabbix integration | planned |
| 5. SNMP | planned |
| 6. HTML report and release | planned |

## Try it

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1
.\solomon.cmd run                        # control-room dashboard on 127.0.0.1, history, scans every hour
.\solomon.cmd check                      # score, coverage and the 22 checks, ~3 s
.\solomon.cmd check --explain WIN-BLK-001  # why it matters and how to fix it
.\solomon.cmd check --json > result.json   # machine-readable, with SHA-256 evidence hashes
.\solomon.cmd check --strict               # exit code 1 if any check fails (CI-friendly)
```

The dashboard listens on 127.0.0.1 only, opens through a one-time link and keeps history in SQLite with hashed evidence. All 22 checks run as a standard user, in a single PowerShell process, and only read the system. The catalog is plain TOML in [`src/solomon/checks/catalog/`](src/solomon/checks/catalog/).

`-ExecutionPolicy Bypass` applies only to that process. The installer does not change system policy, firewall, services or permissions.

## Development

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Dev
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src --ignore-missing-imports
.\.venv\Scripts\python.exe -m pytest -q
```

The same checks run on GitHub Actions (`windows-latest`). See [docs/development.md](docs/development.md).

## License

[MIT](LICENSE).
