"""Turns stored runs and the catalog into plain data for the templates."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from solomon.checks.model import CheckDefinition, CheckResult, Status
from solomon.checks.presenter import ORDER
from solomon.checks.scoring import gain_if_fixed
from solomon.store.db import Event, StoredResult, StoredRun

CSS = {
    Status.OK: "ok",
    Status.WARN: "warn",
    Status.FAIL: "fail",
    Status.NOT_VERIFIED: "off",
    Status.NOT_APPLICABLE: "na",
    Status.ERROR: "err",
}
CATEGORY_LABELS = {
    "protecao": "PROTEÇÃO",
    "sistema": "SISTEMA",
    "atualizacoes": "ATUALIZAÇÕES",
    "rede": "REDE E SERVIÇOS",
    "contas": "CONTAS",
}
SEVERITY_LABELS = {"alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA", "info": "INFO"}
FILTERS = {"falha": Status.FAIL, "atencao": Status.WARN, "ok": Status.OK}


@dataclass(frozen=True)
class Row:
    check: CheckDefinition
    result: StoredResult
    label: str
    css: str
    severity: str
    gain: int


def local_time(iso: str, fmt: str = "%d/%m %H:%M") -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime(fmt)
    except ValueError:
        return iso


def rows(run: StoredRun, catalog: Sequence[CheckDefinition]) -> list[Row]:
    by_id = {c.id: c for c in catalog}
    known = [r for r in run.results if r.check_id in by_id]
    as_results = [CheckResult(by_id[r.check_id], r.status, r.observed) for r in known]
    built = [
        Row(
            check=by_id[r.check_id],
            result=r,
            label=r.status.label,
            css=CSS[r.status],
            severity=SEVERITY_LABELS[by_id[r.check_id].severity.value],
            gain=gain_if_fixed(as_results, r.check_id),
        )
        for r in known
    ]
    return sorted(
        built, key=lambda x: (ORDER[x.result.status], -x.check.severity.weight, x.check.id)
    )


def coverage_cells(table: Sequence[Row]) -> list[str]:
    applicable = [r for r in table if r.result.status is not Status.NOT_APPLICABLE]
    order = [Status.OK, Status.WARN, Status.FAIL, Status.ERROR, Status.NOT_VERIFIED]
    return [CSS[s] for s in order for r in applicable if r.result.status is s]


def score_bars(history: Sequence[tuple[int, str, int | None]], height: int = 120) -> dict[str, Any]:
    """Geometry for an SVG bar chart (attributes, not inline CSS, so the CSP stays strict)."""
    slots = 24
    width = 10
    gap = 3
    bars = []
    padded: list[tuple[int, str, int | None] | None] = [None] * (slots - len(history[-slots:]))
    padded += list(history[-slots:])
    for index, item in enumerate(padded):
        if item is None or item[2] is None:
            continue
        value = item[2]
        h = max(2, round(value / 100 * height))
        css = "ok" if value >= 80 else "warn" if value >= 50 else "fail"
        bars.append(
            {
                "x": index * (width + gap),
                "y": height - h,
                "w": width,
                "h": h,
                "css": css,
                "title": f"{local_time(item[1])} · {value}",
            }
        )
    values = [v for _, _, v in history if v is not None]
    return {
        "bars": bars,
        "view_width": slots * (width + gap) - gap,
        "view_height": height,
        "min": min(values) if values else None,
        "max": max(values) if values else None,
        "count": len(values),
    }


def ticker_lines(events: Sequence[Event]) -> list[str]:
    """One ticker line per event, same order and length as ``events``."""
    items = []
    for event in events:
        time = local_time(event.at, "%H:%M")
        if event.kind == "change" and event.before and event.after:
            items.append(f"{time} {event.check_id} {event.before.label} → {event.after.label}")
        else:
            items.append(f"{time} {event.text.upper()}")
    return items


def alerts(table: Sequence[Row], limit: int = 6) -> list[Row]:
    return [r for r in table if r.result.status in (Status.FAIL, Status.WARN)][:limit]


def groups(table: Sequence[Row], wanted: Status | None) -> list[dict[str, Any]]:
    result = []
    for key, label in CATEGORY_LABELS.items():
        items = [r for r in table if r.check.category == key]
        shown = [r for r in items if wanted is None or r.result.status is wanted]
        if not shown:
            continue
        counts = {css: sum(1 for r in items if r.css == css) for css in ("fail", "warn", "ok")}
        result.append({"label": label, "rows": shown, "counts": counts})
    return result


def history_cells(history: Sequence[tuple[int, str, Status]]) -> list[dict[str, str]]:
    return [{"css": CSS[s], "title": f"{local_time(at)} · {s.label}"} for _, at, s in history]


def last_change(history: Sequence[tuple[int, str, Status]]) -> dict[str, Any] | None:
    """When the current status started (first run of the current streak)."""
    if not history:
        return None
    current = history[-1][2]
    start = len(history) - 1
    while start > 0 and history[start - 1][2] is current:
        start -= 1
    before = history[start - 1][2] if start > 0 else None
    return {"since": local_time(history[start][1]), "before": before, "after": current}
