"""Command-line entry point. Read-only: no command changes Windows configuration."""

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

from . import __version__
from .checks.catalog import CATEGORIES, load_catalog
from .checks.engine import CheckEngine
from .checks.model import Status
from .checks.presenter import render_explain, render_table, to_dict
from .config import ConfigManager, get_default_config_dir, get_default_data_dir
from .core.exceptions import ConfigurationError
from .logging import setup_logging
from .platform.factory import get_platform_detector

PRIVILEGE_LABELS = {"Administrator": "administrador", "Standard User": "usuário padrão"}
MIN_INTERVAL_MINUTES = 5
MIN_MONITOR_SECONDS = 30


def _privilege(capabilities) -> str:
    value = capabilities.privilege_level.value
    return PRIVILEGE_LABELS.get(value, value)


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
            width = shutil.get_terminal_size((120, 40)).columns
            print(render_table(run, _privilege(capabilities), color, width))

    if run.results and all(r.status is Status.ERROR for r in run.results):
        return 2
    if args.strict and any(r.status is Status.FAIL for r in run.results):
        return 1
    return 0


def cmd_run(args) -> int:
    """Scan on a schedule, keep history and serve the dashboard on 127.0.0.1."""
    capabilities = get_platform_detector().detect()  # raises outside Windows
    import secrets
    import socket
    import webbrowser

    import uvicorn

    from .platform.windows.powershell_runner import PowerShellRunner
    from .service import ScanService
    from .store.db import HistoryStore
    from .web.app import create_app

    interval = args.interval or int(args.config.get("scan.interval_minutes", 60))
    if interval < MIN_INTERVAL_MINUTES:
        raise ValueError(f"O intervalo mínimo é {MIN_INTERVAL_MINUTES} minutos.")

    catalog = load_catalog("windows")
    engine = CheckEngine("windows", capabilities.platform, [PowerShellRunner()])
    store = HistoryStore(store_path(args))
    service = ScanService(store, lambda: engine.run(catalog), interval_seconds=interval * 60)
    monitor = None if args.no_monitor else build_monitor(args, store)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", args.port))  # loopback only: never reachable from the network
    port = listener.getsockname()[1]
    token = secrets.token_urlsafe(32)
    app = create_app(
        store,
        service,
        catalog,
        token,
        allowed_hosts=("127.0.0.1", "localhost"),
        allowed_origins=(f"http://127.0.0.1:{port}", f"http://localhost:{port}"),
        platform_label=capabilities.platform,
        privilege_label=_privilege(capabilities),
        monitor=monitor,
    )
    url = f"http://127.0.0.1:{port}/?token={token}"
    print(f"Solomon {__version__} · painel local (somente este computador)")
    print(f"Abra: {url}")
    print(f"Verificação agora e a cada {interval} min · histórico em {store_path(args)}")
    if monitor is not None:
        hosts = ", ".join(f"{h.name} ({h.address})" for h in monitor.hosts()) or "nenhum"
        print(f"Monitorando a cada {monitor.interval_seconds} s: {hosts}")
        print(f"Lista de hosts: {monitor.hosts_path}")
    print("Ctrl+C para encerrar.", flush=True)

    service.start()
    if monitor is not None:
        monitor.start()
    if not args.no_browser:
        webbrowser.open(url)
    # Access log off: the opening URL carries the access token.
    config = uvicorn.Config(
        app, log_level="warning", access_log=False, server_header=False, date_header=False
    )
    try:
        uvicorn.Server(config).run(sockets=[listener])
    finally:
        if monitor is not None:
            monitor.stop()
        service.stop()
        store.close()
        listener.close()
    return 0


def build_monitor(args, store):
    """ICMP monitor; on the very first run, seeds hosts.toml with the default gateway."""
    from .monitor.hosts import save_hosts, validate
    from .monitor.service import MonitorService, psutil_local_metrics
    from .platform.windows.icmp import WindowsIcmpProber
    from .platform.windows.network import default_gateway

    hosts_path = Path(args.hosts) if args.hosts else get_default_config_dir() / "hosts.toml"
    if not hosts_path.exists():
        gateway = default_gateway()
        save_hosts(hosts_path, [validate("Roteador", gateway)] if gateway else [])
    seconds = int(args.config.get("monitor.interval_seconds", 60))
    if seconds < MIN_MONITOR_SECONDS:
        raise ValueError(f"O intervalo mínimo do monitoramento é {MIN_MONITOR_SECONDS} s.")
    return MonitorService(
        store,
        WindowsIcmpProber(),
        hosts_path,
        interval_seconds=seconds,
        local_metrics=psutil_local_metrics,
    )


def store_path(args) -> Path:
    return Path(args.db) if args.db else get_default_data_dir() / "solomon.db"


def cmd_status(args) -> int:
    caps = get_platform_detector().detect()
    print(f"Solomon v{__version__}")
    print(f"Sistema: {caps.platform} | Privilégio: {caps.privilege_level.value}")
    for capability, available in caps.capabilities.items():
        print(f"  {'[OK]' if available else '[  ]'} {capability}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solomon",
        description="Solomon — monitoramento de rede e postura de segurança do Windows "
        "(somente leitura). Versão em reconstrução; veja docs/PLANEJAMENTO.md.",
    )
    parser.add_argument("--version", action="version", version=f"Solomon {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    run = subparsers.add_parser("run", help="Painel local com histórico e verificação periódica")
    run.add_argument("--port", type=int, default=0, help="Porta local (padrão: livre)")
    run.add_argument("--interval", type=int, help="Minutos entre verificações (padrão: 60)")
    run.add_argument("--no-browser", action="store_true", help="Não abrir o navegador")
    run.add_argument("--no-monitor", action="store_true", help="Sem monitoramento de rede")
    run.add_argument("--hosts", help=r"Arquivo de hosts (padrão: %%APPDATA%%\Solomon\hosts.toml)")
    run.add_argument("--db", help="Arquivo do histórico (padrão: %%LOCALAPPDATA%%\\Solomon)")
    run.set_defaults(func=cmd_run)

    check = subparsers.add_parser(
        "check", help="Verificações de postura de segurança do Windows (somente leitura)"
    )
    check.add_argument("--json", action="store_true", help="Saída JSON com hashes SHA-256")
    check.add_argument("--explain", metavar="ID", help="Detalhes e correção de uma verificação")
    check.add_argument("--category", choices=sorted(CATEGORIES), help="Só uma categoria")
    check.add_argument("--strict", action="store_true", help="Sai com código 1 se houver FALHA")
    check.add_argument("--no-color", action="store_true", help="Sem cores no terminal")
    check.set_defaults(func=cmd_check)

    status = subparsers.add_parser("status", help="Plataforma e capacidades")
    status.set_defaults(func=cmd_status)
    version = subparsers.add_parser("version", help="Versão")
    version.set_defaults(func=lambda args: print(f"Solomon {__version__}") or 0)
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
        args.config = config
        return args.func(args)
    except (OSError, ValueError, TypeError, RuntimeError, ConfigurationError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Execução interrompida pelo usuário.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
