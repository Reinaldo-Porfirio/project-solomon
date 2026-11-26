"""Command-line entry point. Read-only: no command changes Windows configuration."""

import argparse
import json
import os
import shutil
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .checks.catalog import CATEGORIES, load_catalog
from .checks.engine import CheckEngine
from .checks.model import Status
from .checks.presenter import render_explain, render_table, to_dict
from .config import ConfigManager
from .core.exceptions import ConfigurationError
from .logging import setup_logging
from .platform.factory import get_platform_detector
from .reporting import load_report, report_evidence, save_reports


def _export(result, output: str) -> None:
    for kind, path in save_reports(result, Path(output)).items():
        print(f"Relatório {kind.upper()}: {path.resolve()}")


def _summary(result) -> None:
    print(f"Solomon — {result['kind']} / {result['session_status']}")
    print(f"Alvo: {result['target']}")
    for module, status in result["status"].items():
        print(f"  {module:<15} {status}")
    print(f"Evidências: {len(result['evidence'])} | Achados: {len(result['findings'])}")
    health = result["security_health"]
    print(
        "Nota das verificações coletadas: "
        + (f"{health}/100" if health is not None else "não calculada (sem cobertura suficiente)")
    )
    for finding in result["findings"]:
        print(f"[{finding.severity.value}] {finding.finding_id}: {finding.title}")
        print(
            f"  Confiança: {round(finding.confidence * 100)}% | Prioridade: {finding.priority}/100"
        )
        print(f"  Justificativa: {finding.reasoning}")
        print(f"  Correção: {finding.recommendation}")
    for check in result.get("checks", []):
        if check["status"] not in ("SUCCESS", "SKIPPED"):
            print(f"  {check['module']}: {check['status']} — {check['reason']}")


def cmd_local(args) -> int:
    from .analysis.engine import AnalysisEngine
    from .diagnostics.engine import DiagnosticsEngine

    detector = get_platform_detector()
    capabilities = detector.detect()
    started = datetime.now(UTC).isoformat()
    print(f"Coletando evidências locais em {capabilities.platform}...")
    results = DiagnosticsEngine(detector).run()
    evidence = [ev for result in results.values() for ev in result.evidence]
    analysis = AnalysisEngine(capabilities.platform).run(evidence)
    complete = all(result.status.value == "SUCCESS" for result in results.values())
    report = {
        "schema_version": 1,
        "kind": args.command,
        "session_id": f"LOCAL-{uuid.uuid4().hex[:12].upper()}",
        "session_status": "COMPLETED" if complete else "PARTIAL",
        "target": capabilities.platform,
        "platform": capabilities.platform,
        "started_at": started,
        "ended_at": datetime.now(UTC).isoformat(),
        "status": {name: result.status.value for name, result in results.items()},
        "checks": [
            {
                "module": name,
                "target": "local",
                "status": result.status.value,
                "reason": result.message or "",
            }
            for name, result in results.items()
        ],
        "evidence": evidence,
        "findings": analysis.findings if args.command == "audit" else [],
        "security_health": analysis.health.overall
        if args.command == "audit" and evidence
        else None,
        "limitations": [
            "Somente leitura; nenhuma configuração do Windows é modificada.",
            "A nota considera somente as regras implementadas e as evidências disponíveis.",
            "Coletores indisponíveis ou sem privilégios deixam lacunas na cobertura.",
        ],
    }
    _summary(report)
    _export(report, args.output)
    return 0


PRIVILEGE_LABELS = {"Administrator": "administrador", "Standard User": "usuário padrão"}


def cmd_check(args) -> int:
    capabilities = get_platform_detector().detect()  # raises outside Windows
    from .platform.windows.console import enable_ansi
    from .platform.windows.powershell_runner import PowerShellRunner

    checks = load_catalog("windows")
    if args.category:
        checks = [c for c in checks if c.category == args.category]
    if args.explain:
        wanted = args.explain.strip().upper()
        checks = [c for c in checks if c.id == wanted]
        if not checks:
            raise ValueError(f"Verificação desconhecida: {args.explain}")

    run = CheckEngine("windows", capabilities.platform, [PowerShellRunner()]).run(checks)

    if args.json:
        print(json.dumps(to_dict(run), ensure_ascii=False, indent=2))
    else:
        color = (
            not args.no_color
            and "NO_COLOR" not in os.environ
            and sys.stdout.isatty()
            and enable_ansi()
        )
        if args.explain:
            print(render_explain(run, color))
        else:
            privilege = capabilities.privilege_level.value
            width = shutil.get_terminal_size((120, 40)).columns
            print(render_table(run, PRIVILEGE_LABELS.get(privilege, privilege), color, width))

    if run.results and all(r.status is Status.ERROR for r in run.results):
        return 2
    if args.strict and any(r.status is Status.FAIL for r in run.results):
        return 1
    return 0


def cmd_status(args) -> int:
    caps = get_platform_detector().detect()
    print(f"Solomon v{__version__}")
    print(f"Sistema: {caps.platform} | Privilégio: {caps.privilege_level.value}")
    for capability, available in caps.capabilities.items():
        print(f"  {'[OK]' if available else '[  ]'} {capability}")
    return 0


def cmd_analyze(args) -> int:
    from .analysis.engine import AnalysisEngine
    from .analysis.health import HealthEngine

    report = load_report(Path(args.input))
    evidence = report_evidence(report)
    platform_name = report.get("platform", report.get("target", ""))
    findings = AnalysisEngine(platform_name).run(evidence).findings
    report["findings"] = findings
    report["security_health"] = HealthEngine().calculate(findings).overall if evidence else None
    _summary(report)
    _export(report, args.output)
    return 0


def cmd_report(args) -> int:
    report = load_report(Path(args.input))
    _export(report, args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solomon",
        description="Solomon — monitoramento de rede e postura de segurança do Windows "
        "(somente leitura). Versão em reconstrução; veja docs/PLANEJAMENTO.md.",
    )
    parser.add_argument("--version", action="version", version=f"Solomon {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    check = subparsers.add_parser(
        "check", help="Verificações de postura de segurança do Windows (somente leitura)"
    )
    check.add_argument("--json", action="store_true", help="Saída JSON com hashes SHA-256")
    check.add_argument("--explain", metavar="ID", help="Detalhes e correção de uma verificação")
    check.add_argument("--category", choices=sorted(CATEGORIES), help="Só uma categoria")
    check.add_argument("--strict", action="store_true", help="Sai com código 1 se houver FALHA")
    check.add_argument("--no-color", action="store_true", help="Sem cores no terminal")
    check.set_defaults(func=cmd_check)
    for command in ("diagnostics", "audit"):
        sub = subparsers.add_parser(command, help="Auditoria herdada da v0.2 (sai na Fase 2)")
        sub.add_argument("--output", default="reports", help="Diretório dos relatórios")
        sub.set_defaults(func=cmd_local)
    status = subparsers.add_parser("status", help="Plataforma e capacidades")
    status.set_defaults(func=cmd_status)
    version = subparsers.add_parser("version", help="Versão")
    version.set_defaults(func=lambda args: print(f"Solomon {__version__}") or 0)
    for command, handler in (("analyze", cmd_analyze), ("report", cmd_report)):
        sub = subparsers.add_parser(command, help="Processar relatório salvo, sem coleta nova")
        sub.add_argument("--input", required=True)
        sub.add_argument("--output", default="reports")
        sub.set_defaults(func=handler)
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    setup_logging()
    config = ConfigManager()
    try:
        config.load()
        return args.func(args)
    except (OSError, ValueError, TypeError, RuntimeError, ConfigurationError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Execução interrompida pelo usuário.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
