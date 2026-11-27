"""Starlette app for the local dashboard.

Security model (the dashboard runs on the user's PC, next to a browser that visits
untrusted sites):

- Binds to 127.0.0.1 only (see ``solomon run``) and rejects other Host headers,
  which blocks DNS-rebinding attacks.
- The terminal prints a one-time URL with a random access token. Opening it sets an
  HttpOnly, SameSite=Strict session cookie and redirects, so the token leaves the
  address bar and history. Every page and API call needs that cookie.
- The only state-changing call (start a scan, which itself only reads) is a POST
  that also needs a CSRF header and a same-origin Origin.
- Strict CSP: no inline scripts or styles, no external resources.
"""

import hmac
import json
import secrets
import time
from collections.abc import Sequence
from datetime import datetime
from importlib import resources
from typing import Any

from jinja2 import Environment, FileSystemLoader
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from solomon import __version__
from solomon.checks.model import CheckDefinition
from solomon.monitor.hosts import HostError, add_host, remove_host, validate
from solomon.monitor.model import HostConfig
from solomon.monitor.service import MonitorService
from solomon.service import ScanService
from solomon.store.db import HistoryStore

from . import monitor_views as mviews
from . import views

SESSION_COOKIE = "solomon_session"
CSRF_HEADER = "x-solomon-csrf"
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
SECURITY_HEADERS = [
    (b"content-security-policy", CSP.encode()),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]


class SecurityHeaders:
    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                names = {name for name, _ in message.get("headers", [])}
                extra = [(n, v) for n, v in SECURITY_HEADERS if n not in names]
                message["headers"] = list(message.get("headers", [])) + extra
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(
    store: HistoryStore,
    service: ScanService,
    catalog: Sequence[CheckDefinition],
    access_token: str,
    *,
    allowed_hosts: Sequence[str] = ("127.0.0.1", "localhost"),
    allowed_origins: Sequence[str] = (),
    platform_label: str = "",
    privilege_label: str = "",
    monitor: MonitorService | None = None,
) -> Starlette:
    session_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    env = Environment(
        loader=FileSystemLoader(str(resources.files("solomon.web") / "templates")),
        autoescape=True,  # every value is escaped; data from the system is untrusted
    )
    env.filters["hora"] = views.local_time
    env.globals["ms"] = mviews.ms
    templates = Jinja2Templates(env=env)
    catalog = list(catalog)
    by_id = {c.id: c for c in catalog}

    def authorized(request: Request) -> bool:
        cookie = request.cookies.get(SESSION_COOKIE, "")
        return hmac.compare_digest(cookie.encode(), session_token.encode())

    def denied(request: Request) -> Response:
        return templates.TemplateResponse(
            request, "denied.html", {"version": __version__}, status_code=401
        )

    def hosts() -> list[HostConfig]:
        return monitor.hosts() if monitor else []

    def names() -> dict[str, str]:
        return {h.address: h.name for h in hosts()}

    def last_cycle() -> int:
        samples = store.latest_samples()
        return max((s.ts for s in samples.values()), default=0)

    def page(request: Request, name: str, context: dict[str, Any]) -> Response:
        run = context.get("run")
        check_events = [
            (_ts(e.at), line) for e, line in zip(store.events(), views.ticker_lines(store.events()))
        ]
        net_events = mviews.alert_events(store.alert_history(limit=10), names())
        ticker = [line for _, line in sorted(check_events + net_events, reverse=True)[:8]]
        context.update(
            {
                "version": __version__,
                "csrf": csrf_token,
                "platform": platform_label or (run.platform if run else ""),
                "privilege": privilege_label,
                "run_id": run.id if run else 0,
                "running": service.running,
                "cycle": last_cycle(),
                "ticker": ticker,
                "monitoring": monitor is not None,
            }
        )
        return templates.TemplateResponse(request, name, context)

    def post_allowed(request: Request) -> Response | None:
        """None when the POST may proceed; otherwise the refusal to return."""
        if not authorized(request):
            return JSONResponse({"error": "não autorizado"}, status_code=401)
        header = request.headers.get(CSRF_HEADER, "")
        origin = request.headers.get("origin")
        if not hmac.compare_digest(header.encode(), csrf_token.encode()) or (
            origin is not None and origin not in allowed_origins
        ):
            return JSONResponse({"error": "requisição recusada"}, status_code=403)
        return None

    def network_context(now: int) -> dict[str, Any]:
        configured = hosts()
        open_alerts = store.open_alerts()
        latest = store.latest_samples()
        recent = {h.address: store.recent_samples(h.address) for h in configured}
        primary = configured[0] if configured else None
        chart = None
        if primary is not None:
            since = now - 24 * 3600
            since -= since % 1800
            chart = mviews.latency_chart(
                store.series(primary.address, since, 1800), since, 1800, 48, primary.latency_ms
            )
        return {
            "cards": mviews.host_cards(configured, latest, recent, open_alerts, now),
            "local": mviews.local_card(store.latest_local(), store.recent_local_cpu()),
            "net_alerts": mviews.network_alerts(
                open_alerts, {h.address: h.name for h in configured}
            ),
            "primary": primary,
            "primary_stats": store.host_stats(primary.address, now - 24 * 3600)
            if primary
            else None,
            "latency": chart,
            "online": sum(1 for h in configured if (s := latest.get(h.address)) and s.received),
        }

    async def overview(request: Request) -> Response:
        token = request.query_params.get("token")
        if token is not None:
            if not hmac.compare_digest(token.encode(), access_token.encode()):
                return denied(request)
            response = RedirectResponse("/", status_code=303)
            response.set_cookie(
                SESSION_COOKIE, session_token, httponly=True, samesite="strict", path="/"
            )
            return response
        if not authorized(request):
            return denied(request)
        run = store.get_run()
        table = views.rows(run, catalog) if run else []
        history = store.score_history()
        previous = history[-2][2] if len(history) >= 2 else None
        delta = (
            run.score - previous if run and run.score is not None and previous is not None else None
        )
        context: dict[str, Any] = {
            "run": run,
            "rows": table,
            "cells": views.coverage_cells(table),
            "alerts": views.alerts(table),
            "chart": views.score_bars(history),
            "delta": delta,
            "intact": sum(1 for r in table if r.result.evidence_intact),
            "with_evidence": sum(1 for r in table if r.result.evidence is not None),
            "live": True,
        }
        context.update(network_context(int(time.time())))
        return page(request, "overview.html", context)

    async def hosts_page(request: Request) -> Response:
        if not authorized(request):
            return denied(request)
        now = int(time.time())
        configured = hosts()
        address = request.path_params.get("address")
        if address is not None and address not in {h.address for h in configured}:
            return page(
                request,
                "hosts.html",
                {"run": store.get_run(), "missing": address, "cards": [], "selected": None},
            )
        selected = next((h for h in configured if h.address == address), None)
        if selected is None and configured:
            selected = configured[0]
        window = "7d" if request.query_params.get("janela") == "7d" else "24h"
        context: dict[str, Any] = {"run": store.get_run(), "live": True, "window": window}
        context.update(network_context(now))
        context["selected"] = selected
        if selected is not None:
            if window == "7d":
                since = now - 7 * 86400
                since -= since % 3600
                buckets, size, slots = store.hourly_series(selected.address, since), 3600, 168
            else:
                since = now - 24 * 3600
                since -= since % 900
                buckets, size, slots = store.series(selected.address, since, 900), 900, 96
            context.update(
                {
                    "detail_chart": mviews.latency_chart(
                        buckets, since, size, slots, selected.latency_ms
                    ),
                    "stats": store.host_stats(selected.address, now - 86400),
                    "now_sample": store.latest_samples().get(selected.address),
                    "history_rows": mviews.alert_rows(store.alert_history(selected.address)),
                    "card": next(c for c in context["cards"] if c["host"] == selected),
                }
            )
        return page(request, "hosts.html", context)

    async def add_host_api(request: Request) -> Response:
        refusal = post_allowed(request)
        if refusal is not None:
            return refusal
        if monitor is None:
            return JSONResponse({"error": "monitoramento desligado"}, status_code=409)
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise HostError("Corpo inválido.")
            host = validate(
                body.get("name", ""), body.get("address", ""), int(body.get("latency_ms", 100))
            )
            add_host(monitor.hosts_path, host)
        except (HostError, ValueError, TypeError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"address": host.address}, status_code=201)

    async def remove_host_api(request: Request) -> Response:
        refusal = post_allowed(request)
        if refusal is not None:
            return refusal
        if monitor is None:
            return JSONResponse({"error": "monitoramento desligado"}, status_code=409)
        try:
            body = await request.json()
            address = str(body.get("address", "")) if isinstance(body, dict) else ""
            remove_host(monitor.hosts_path, address)
        except (HostError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
        return JSONResponse({"removed": address})

    async def security(request: Request) -> Response:
        if not authorized(request):
            return denied(request)
        run = store.get_run()
        table = views.rows(run, catalog) if run else []
        if not table:
            return page(request, "security.html", {"run": run, "groups": [], "selected": None})
        wanted_key = request.query_params.get("estado", "")
        wanted = views.FILTERS.get(wanted_key)
        check_id = request.path_params.get("check_id")
        if check_id is not None and check_id not in by_id:
            return page(request, "notfound.html", {"run": run})
        selected = next((r for r in table if r.check.id == check_id), table[0])
        history = store.check_history(selected.check.id)
        return page(
            request,
            "security.html",
            {
                "run": run,
                "groups": views.groups(table, wanted),
                "filter": wanted_key if wanted else "",
                "counts": {
                    key: sum(1 for r in table if r.result.status is s)
                    for key, s in views.FILTERS.items()
                },
                "total": len(table),
                "selected": selected,
                "history": views.history_cells(history),
                "change": views.last_change(history),
                "evidence_json": _pretty(selected.result.evidence),
            },
        )

    async def state(request: Request) -> Response:
        if not authorized(request):
            return JSONResponse({"error": "não autorizado"}, status_code=401)
        return JSONResponse(
            {
                "running": service.running,
                "last_run_id": store.latest_run_id(),
                "last_error": service.last_error,
                "last_cycle": last_cycle(),
            }
        )

    async def scan(request: Request) -> Response:
        refusal = post_allowed(request)
        if refusal is not None:
            return refusal
        started = service.trigger()
        return JSONResponse({"started": started}, status_code=202)

    static = StaticFiles(directory=str(resources.files("solomon.web") / "static"))
    app = Starlette(
        routes=[
            Route("/", overview),
            Route("/seguranca", security),
            Route("/seguranca/{check_id}", security),
            Route("/hosts", hosts_page),
            Route("/hosts/{address}", hosts_page),
            Route("/api/estado", state),
            Route("/api/verificar", scan, methods=["POST"]),
            Route("/api/hosts", add_host_api, methods=["POST"]),
            Route("/api/hosts/remover", remove_host_api, methods=["POST"]),
            Mount("/static", static, name="static"),
        ],
        middleware=[
            Middleware(SecurityHeaders),
            Middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts)),
        ],
    )
    return app


def _ts(iso: str) -> int:
    try:
        return int(datetime.fromisoformat(iso).timestamp())
    except ValueError:
        return 0


def _pretty(evidence: dict[str, Any] | None) -> str:
    if evidence is None:
        return ""
    raw = evidence.get("raw_data")
    return json.dumps(raw, ensure_ascii=False, indent=2)
