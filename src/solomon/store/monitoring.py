"""Monitoring tables: ICMP samples, hourly aggregates, local metrics and alerts.

Mixed into ``HistoryStore`` so everything shares one connection and one lock.
Timestamps are Unix seconds (UTC): bucketing a day of samples is plain integer math.
"""

import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from solomon.monitor.model import LocalMetrics, PingResult

RAW_DAYS = 7
HOURLY_DAYS = 90


@dataclass(frozen=True)
class SampleRecord:
    host: str
    ts: int
    sent: int
    received: int
    rtt_avg: float | None
    rtt_max: float | None
    jitter: float | None

    @property
    def loss_pct(self) -> float:
        return 100.0 if not self.sent else round(100 * (self.sent - self.received) / self.sent, 1)


@dataclass(frozen=True)
class AlertRecord:
    id: int
    host: str
    kind: str
    opened_ts: int
    closed_ts: int | None
    detail: str
    closed_detail: str | None


@dataclass(frozen=True)
class Bucket:
    start: int
    sent: int
    received: int
    rtt_avg: float | None
    rtt_max: float | None

    @property
    def loss_pct(self) -> float:
        return 100.0 if not self.sent else round(100 * (self.sent - self.received) / self.sent, 1)


def iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat()


class MonitoringRecords:
    _db: sqlite3.Connection
    _lock: threading.Lock

    def save_cycle(
        self, ts: int, results: Mapping[str, PingResult], local: LocalMetrics | None = None
    ) -> None:
        hour = ts - ts % 3600
        with self._lock, self._db:
            for host, r in results.items():
                self._db.execute(
                    "INSERT OR REPLACE INTO samples VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (host, ts, r.sent, r.received, r.rtt_avg, r.rtt_max, r.jitter),
                )
                self._db.execute(
                    "INSERT INTO hourly VALUES (?, ?, 1, ?, ?, ?, ?, ?)"
                    " ON CONFLICT (host, hour) DO UPDATE SET cycles = cycles + 1,"
                    " sent = sent + excluded.sent, received = received + excluded.received,"
                    " rtt_sum = rtt_sum + excluded.rtt_sum, rtt_n = rtt_n + excluded.rtt_n,"
                    " rtt_max = CASE WHEN excluded.rtt_max IS NULL THEN rtt_max"
                    " WHEN rtt_max IS NULL THEN excluded.rtt_max"
                    " ELSE MAX(rtt_max, excluded.rtt_max) END",
                    (
                        host,
                        hour,
                        r.sent,
                        r.received,
                        r.rtt_avg or 0.0,
                        1 if r.rtt_avg is not None else 0,
                        r.rtt_max,
                    ),
                )
            if local is not None:
                self._db.execute(
                    "INSERT OR REPLACE INTO local_samples VALUES (?, ?, ?, ?)",
                    (ts, local.cpu_pct, local.ram_pct, local.disk_pct),
                )

    def prune_monitoring(self, now_ts: int) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM samples WHERE ts < ?", (now_ts - RAW_DAYS * 86400,))
            self._db.execute("DELETE FROM local_samples WHERE ts < ?", (now_ts - RAW_DAYS * 86400,))
            self._db.execute("DELETE FROM hourly WHERE hour < ?", (now_ts - HOURLY_DAYS * 86400,))
            self._db.execute(
                "DELETE FROM alerts WHERE closed_ts IS NOT NULL AND closed_ts < ?",
                (now_ts - HOURLY_DAYS * 86400,),
            )

    def latest_samples(self) -> dict[str, SampleRecord]:
        with self._lock:
            rows = self._db.execute(
                "SELECT s.* FROM samples s JOIN (SELECT host, MAX(ts) AS ts FROM samples"
                " GROUP BY host) last ON last.host = s.host AND last.ts = s.ts"
            ).fetchall()
        return {r["host"]: _sample(r) for r in rows}

    def recent_samples(self, host: str, limit: int = 24) -> list[SampleRecord]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM samples WHERE host = ? ORDER BY ts DESC LIMIT ?", (host, limit)
            ).fetchall()
        return [_sample(r) for r in reversed(rows)]

    def series(self, host: str, since_ts: int, bucket_seconds: int) -> list[Bucket]:
        """Samples grouped into fixed buckets (raw table, up to 7 days back)."""
        with self._lock:
            rows = self._db.execute(
                "SELECT (ts / ?) * ? AS start, SUM(sent) AS sent, SUM(received) AS received,"
                " AVG(rtt_avg) AS rtt_avg, MAX(rtt_max) AS rtt_max FROM samples"
                " WHERE host = ? AND ts >= ? GROUP BY start ORDER BY start",
                (bucket_seconds, bucket_seconds, host, since_ts),
            ).fetchall()
        return [
            Bucket(r["start"], r["sent"], r["received"], r["rtt_avg"], r["rtt_max"]) for r in rows
        ]

    def hourly_series(self, host: str, since_ts: int) -> list[Bucket]:
        with self._lock:
            rows = self._db.execute(
                "SELECT hour, sent, received, CASE WHEN rtt_n > 0 THEN rtt_sum / rtt_n END AS avg,"
                " rtt_max FROM hourly WHERE host = ? AND hour >= ? ORDER BY hour",
                (host, since_ts),
            ).fetchall()
        return [Bucket(r["hour"], r["sent"], r["received"], r["avg"], r["rtt_max"]) for r in rows]

    def host_stats(self, host: str, since_ts: int) -> dict[str, float | int | None]:
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS cycles, SUM(sent) AS sent, SUM(received) AS received,"
                " AVG(rtt_avg) AS avg, MAX(rtt_max) AS peak, AVG(jitter) AS jitter,"
                " SUM(CASE WHEN received > 0 THEN 1 ELSE 0 END) AS up"
                " FROM samples WHERE host = ? AND ts >= ?",
                (host, since_ts),
            ).fetchone()
        cycles = row["cycles"] or 0
        sent = row["sent"] or 0
        return {
            "cycles": cycles,
            "avg": round(row["avg"], 1) if row["avg"] is not None else None,
            "peak": row["peak"],
            "jitter": round(row["jitter"], 1) if row["jitter"] is not None else None,
            "loss_pct": round(100 * (sent - (row["received"] or 0)) / sent, 1) if sent else None,
            "availability": round(100 * (row["up"] or 0) / cycles, 1) if cycles else None,
        }

    def latest_local(self) -> tuple[int, LocalMetrics] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM local_samples ORDER BY ts DESC LIMIT 1"
            ).fetchone()
        return (row["ts"], LocalMetrics(row["cpu"], row["ram"], row["disk"])) if row else None

    def recent_local_cpu(self, limit: int = 24) -> list[float]:
        with self._lock:
            rows = self._db.execute(
                "SELECT cpu FROM local_samples ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [r["cpu"] for r in reversed(rows)]

    def open_alert(self, host: str, kind: str, ts: int, detail: str) -> int:
        with self._lock, self._db:
            cursor = self._db.execute(
                "INSERT INTO alerts (host, kind, opened_ts, detail) VALUES (?, ?, ?, ?)",
                (host, kind, ts, detail),
            )
        return int(cursor.lastrowid or 0)

    def close_alert(self, host: str, kind: str, ts: int, detail: str) -> None:
        with self._lock, self._db:
            self._db.execute(
                "UPDATE alerts SET closed_ts = ?, closed_detail = ?"
                " WHERE host = ? AND kind = ? AND closed_ts IS NULL",
                (ts, detail, host, kind),
            )

    def open_alerts(self) -> list[AlertRecord]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM alerts WHERE closed_ts IS NULL ORDER BY opened_ts DESC"
            ).fetchall()
        return [_alert(r) for r in rows]

    def alert_history(self, host: str | None = None, limit: int = 20) -> list[AlertRecord]:
        with self._lock:
            if host is None:
                rows = self._db.execute(
                    "SELECT * FROM alerts ORDER BY MAX(opened_ts, COALESCE(closed_ts, 0)) DESC"
                    " LIMIT ?",
                    (limit,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    "SELECT * FROM alerts WHERE host = ? ORDER BY opened_ts DESC LIMIT ?",
                    (host, limit),
                ).fetchall()
        return [_alert(r) for r in rows]


def _sample(row: sqlite3.Row) -> SampleRecord:
    return SampleRecord(
        row["host"],
        row["ts"],
        row["sent"],
        row["received"],
        row["rtt_avg"],
        row["rtt_max"],
        row["jitter"],
    )


def _alert(row: sqlite3.Row) -> AlertRecord:
    return AlertRecord(
        row["id"],
        row["host"],
        row["kind"],
        row["opened_ts"],
        row["closed_ts"],
        row["detail"],
        row["closed_detail"],
    )
