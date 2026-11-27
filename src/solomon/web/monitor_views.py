"""Template data for network monitoring (host cards, latency charts, alerts, ticker)."""

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from solomon.monitor.alerts import DOWN
from solomon.monitor.model import HostConfig, LocalMetrics
from solomon.store.monitoring import AlertRecord, Bucket, SampleRecord

STALE_SECONDS = 180


def clock(ts: int, fmt: str = "%H:%M") -> str:
    return datetime.fromtimestamp(ts).strftime(fmt)


def ms(value: float | None) -> str:
    if value is None:
        return "—"
    return "<1 ms" if value < 1 else f"{value:.0f} ms"


def sparkline(samples: Sequence[SampleRecord], slots: int = 24, height: int = 34) -> dict[str, Any]:
    """Bars for the last cycles; missing slots stay empty, lost cycles drawn as a red stub."""
    width, gap = 6, 2
    values = list(samples)[-slots:]
    offset = slots - len(values)
    top = max([s.rtt_avg for s in values if s.rtt_avg is not None] + [10.0])
    bars = []
    for index, sample in enumerate(values):
        x = (offset + index) * (width + gap)
        if sample.received == 0:
            bars.append({"x": x, "y": height - 4, "w": width, "h": 4, "css": "fail"})
            continue
        value = sample.rtt_avg or 0.0
        h = max(2, round(value / top * height))
        bars.append({"x": x, "y": height - h, "w": width, "h": h, "css": "lat"})
    return {"bars": bars, "w": slots * (width + gap) - gap, "h": height}


def host_cards(
    hosts: Sequence[HostConfig],
    latest: dict[str, SampleRecord],
    recent: dict[str, list[SampleRecord]],
    open_alerts: Sequence[AlertRecord],
    now: int,
) -> list[dict[str, Any]]:
    alerted = {(a.host, a.kind) for a in open_alerts}
    cards = []
    for host in hosts:
        sample = latest.get(host.address)
        if sample is None or now - sample.ts > STALE_SECONDS:
            state, css = "AGUARDANDO", "off"
        elif (host.address, DOWN) in alerted or sample.received == 0:
            state, css = "SEM RESPOSTA", "fail"
        elif any(a == host.address for a, _ in alerted):
            state, css = "LATÊNCIA ALTA", "warn"
        else:
            state, css = "ONLINE", "ok"
        cards.append(
            {
                "host": host,
                "state": state,
                "css": css,
                "latency": ms(sample.rtt_avg) if sample else "—",
                "loss": f"{sample.loss_pct:.0f}%" if sample else "—",
                "jitter": ms(sample.jitter) if sample else "—",
                "spark": sparkline(recent.get(host.address, [])),
            }
        )
    return cards


def local_card(
    latest: tuple[int, LocalMetrics] | None, cpu_history: Sequence[float]
) -> dict[str, Any] | None:
    if latest is None:
        return None
    ts, metrics = latest
    height, width, gap, slots = 34, 6, 2, 24
    values = list(cpu_history)[-slots:]
    offset = slots - len(values)
    bars = [
        {
            "x": (offset + i) * (width + gap),
            "y": height - max(2, round(v / 100 * height)),
            "w": width,
            "h": max(2, round(v / 100 * height)),
            "css": "warn" if v >= 85 else "lat",
        }
        for i, v in enumerate(values)
    ]
    return {
        "cpu": f"{metrics.cpu_pct:.0f}%",
        "ram": f"{metrics.ram_pct:.0f}%",
        "disk": f"{metrics.disk_pct:.0f}%",
        "at": clock(ts),
        "spark": {"bars": bars, "w": slots * (width + gap) - gap, "h": height},
    }


def latency_chart(
    buckets: Sequence[Bucket],
    since: int,
    bucket_seconds: int,
    slots: int,
    threshold_ms: int,
    height: int = 200,
) -> dict[str, Any]:
    """Latency bars + loss strip on a fixed time grid; gaps show when nothing was measured."""
    width, gap = 10, 3
    by_slot = {(b.start - since) // bucket_seconds: b for b in buckets}
    values = [b.rtt_avg for b in buckets if b.rtt_avg is not None]
    top = max(values + [threshold_ms * 1.25, 10.0])
    bars, loss = [], []
    for slot in range(slots):
        bucket = by_slot.get(slot)
        x = slot * (width + gap)
        if bucket is None:
            continue
        when = clock(bucket.start, "%d/%m %H:%M")
        title = f"{when} · {ms(bucket.rtt_avg)} · perda {bucket.loss_pct:.0f}%"
        if bucket.rtt_avg is not None:
            h = max(2, round(bucket.rtt_avg / top * height))
            css = "warn" if bucket.rtt_avg > threshold_ms else "lat"
            bars.append({"x": x, "y": height - h, "w": width, "h": h, "css": css, "title": title})
        css = "fail" if bucket.loss_pct >= 100 else "warn" if bucket.loss_pct > 0 else "zero"
        loss.append({"x": x, "w": width, "css": css, "title": title})
    return {
        "bars": bars,
        "loss": loss,
        "w": slots * (width + gap) - gap,
        "h": height,
        "threshold_y": round(height - threshold_ms / top * height),
        "threshold": threshold_ms,
        "top": round(top),
        "mid": round(top / 2),
    }


def network_alerts(
    open_alerts: Sequence[AlertRecord], names: dict[str, str]
) -> list[dict[str, Any]]:
    return [
        {
            "host": a.host,
            "name": names.get(a.host, a.host),
            "css": "fail" if a.kind == DOWN else "warn",
            "severity": "ALTA" if a.kind == DOWN else "MÉDIA",
            "detail": a.detail,
            "since": clock(a.opened_ts),
        }
        for a in open_alerts
    ]


def alert_events(history: Sequence[AlertRecord], names: dict[str, str]) -> list[tuple[int, str]]:
    events = []
    for a in history:
        name = names.get(a.host, a.host).upper()
        events.append((a.opened_ts, f"{clock(a.opened_ts)} {a.detail.upper()}"))
        if a.closed_ts is not None:
            events.append(
                (a.closed_ts, f"{clock(a.closed_ts)} {name} {(a.closed_detail or '').upper()}")
            )
    return events


def alert_rows(history: Sequence[AlertRecord]) -> list[dict[str, Any]]:
    rows = []
    for a in history:
        rows.append(
            {
                "opened": clock(a.opened_ts, "%d/%m %H:%M"),
                "closed": clock(a.closed_ts, "%d/%m %H:%M") if a.closed_ts else None,
                "detail": a.detail,
                "closed_detail": a.closed_detail,
                "css": ("fail" if a.kind == DOWN else "warn") if a.closed_ts is None else "ok",
                "minutes": round(((a.closed_ts or 0) - a.opened_ts) / 60) if a.closed_ts else None,
            }
        )
    return rows
