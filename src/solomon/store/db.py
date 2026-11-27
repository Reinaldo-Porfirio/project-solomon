"""SQLite history: every run, every result and its sealed evidence.

One connection guarded by a lock: the web server and the scheduler thread share it.
Schema changes are numbered migrations tracked by ``PRAGMA user_version``.
"""

import json
import sqlite3
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from solomon import __version__
from solomon.checks.engine import CheckRun
from solomon.checks.model import Status
from solomon.checks.presenter import seal_evidence
from solomon.core.evidence import evidence_digest

from .monitoring import MonitoringRecords

MIGRATIONS: Sequence[str] = (
    """
    CREATE TABLE runs (
        id INTEGER PRIMARY KEY,
        started_at TEXT NOT NULL,
        duration_ms INTEGER NOT NULL,
        platform TEXT NOT NULL,
        host TEXT NOT NULL,
        score INTEGER,
        verified INTEGER NOT NULL,
        applicable INTEGER NOT NULL,
        counts TEXT NOT NULL,
        solomon_version TEXT NOT NULL
    );
    CREATE TABLE results (
        run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        check_id TEXT NOT NULL,
        status TEXT NOT NULL,
        observed TEXT NOT NULL,
        reason TEXT NOT NULL,
        evidence TEXT,
        sha256 TEXT,
        PRIMARY KEY (run_id, check_id)
    );
    CREATE INDEX results_by_check ON results (check_id, run_id);
    """,
    """
    CREATE TABLE samples (
        host TEXT NOT NULL,
        ts INTEGER NOT NULL,
        sent INTEGER NOT NULL,
        received INTEGER NOT NULL,
        rtt_avg REAL,
        rtt_max REAL,
        jitter REAL,
        PRIMARY KEY (host, ts)
    ) WITHOUT ROWID;
    CREATE TABLE hourly (
        host TEXT NOT NULL,
        hour INTEGER NOT NULL,
        cycles INTEGER NOT NULL,
        sent INTEGER NOT NULL,
        received INTEGER NOT NULL,
        rtt_sum REAL NOT NULL,
        rtt_n INTEGER NOT NULL,
        rtt_max REAL,
        PRIMARY KEY (host, hour)
    ) WITHOUT ROWID;
    CREATE TABLE local_samples (
        ts INTEGER PRIMARY KEY,
        cpu REAL NOT NULL,
        ram REAL NOT NULL,
        disk REAL NOT NULL
    );
    CREATE TABLE alerts (
        id INTEGER PRIMARY KEY,
        host TEXT NOT NULL,
        kind TEXT NOT NULL,
        opened_ts INTEGER NOT NULL,
        closed_ts INTEGER,
        detail TEXT NOT NULL,
        closed_detail TEXT
    );
    CREATE INDEX alerts_open ON alerts (closed_ts, host);
    CREATE INDEX alerts_by_host ON alerts (host, opened_ts);
    """,
)
DEFAULT_KEEP_RUNS = 2000  # ~83 days of hourly checks


@dataclass(frozen=True)
class StoredResult:
    check_id: str
    status: Status
    observed: str
    reason: str
    evidence: dict[str, Any] | None
    evidence_intact: bool | None


@dataclass(frozen=True)
class StoredRun:
    id: int
    started_at: str
    duration_ms: int
    platform: str
    host: str
    score: int | None
    verified: int
    applicable: int
    counts: dict[str, int]
    results: list[StoredResult] = field(default_factory=list)


@dataclass(frozen=True)
class Event:
    run_id: int
    at: str
    kind: str  # "run" or "change"
    check_id: str = ""
    before: Status | None = None
    after: Status | None = None
    text: str = ""


class HistoryStore(MonitoringRecords):
    def __init__(self, path: Path | str, keep_runs: int = DEFAULT_KEEP_RUNS):
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.keep_runs = keep_runs
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA foreign_keys = ON")
            if str(path) != ":memory:":
                self._db.execute("PRAGMA journal_mode = WAL")
                self._db.execute("PRAGMA synchronous = NORMAL")
            self._migrate()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _migrate(self) -> None:
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > len(MIGRATIONS):
            raise RuntimeError("Banco de dados criado por uma versão mais nova do Solomon.")
        for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
            with self._db:
                self._db.executescript(script)
                self._db.execute(f"PRAGMA user_version = {number:d}")

    @property
    def schema_version(self) -> int:
        with self._lock:
            return int(self._db.execute("PRAGMA user_version").fetchone()[0])

    def save_run(self, run: CheckRun) -> int:
        rows = []
        for result in run.results:
            evidence = seal_evidence(result.evidence) if result.evidence else None
            rows.append(
                (
                    result.definition.id,
                    result.status.value,
                    result.observed,
                    result.reason,
                    json.dumps(evidence, ensure_ascii=False) if evidence else None,
                    evidence["sha256"] if evidence else None,
                )
            )
        with self._lock, self._db:
            cursor = self._db.execute(
                "INSERT INTO runs (started_at, duration_ms, platform, host, score, verified,"
                " applicable, counts, solomon_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run.started_at,
                    run.duration_ms,
                    run.platform,
                    run.host,
                    run.score.value,
                    run.score.verified,
                    run.score.applicable,
                    json.dumps(run.score.counts),
                    __version__,
                ),
            )
            run_id = int(cursor.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO results (run_id, check_id, status, observed, reason, evidence, sha256)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                [(run_id, *row) for row in rows],
            )
            self._db.execute(
                "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)",
                (self.keep_runs,),
            )
        return run_id

    def latest_run_id(self) -> int | None:
        with self._lock:
            row = self._db.execute("SELECT MAX(id) FROM runs").fetchone()
        return int(row[0]) if row and row[0] is not None else None

    def get_run(self, run_id: int | None = None) -> StoredRun | None:
        """A run with its results; the latest one when ``run_id`` is None."""
        with self._lock:
            if run_id is None:
                row = self._db.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()
            else:
                row = self._db.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            results = self._db.execute(
                "SELECT * FROM results WHERE run_id = ? ORDER BY check_id", (row["id"],)
            ).fetchall()
        return StoredRun(
            id=row["id"],
            started_at=row["started_at"],
            duration_ms=row["duration_ms"],
            platform=row["platform"],
            host=row["host"],
            score=row["score"],
            verified=row["verified"],
            applicable=row["applicable"],
            counts=json.loads(row["counts"]),
            results=[_result(r) for r in results],
        )

    def score_history(self, limit: int = 24) -> list[tuple[int, str, int | None]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, started_at, score FROM runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [(r["id"], r["started_at"], r["score"]) for r in reversed(rows)]

    def check_history(self, check_id: str, limit: int = 24) -> list[tuple[int, str, Status]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT r.id, r.started_at, x.status FROM results x JOIN runs r ON r.id = x.run_id"
                " WHERE x.check_id = ? ORDER BY r.id DESC LIMIT ?",
                (check_id, limit),
            ).fetchall()
        return [(r["id"], r["started_at"], Status(r["status"])) for r in reversed(rows)]

    def events(self, runs: int = 30, limit: int = 20) -> list[Event]:
        """Completed runs and status changes between consecutive runs, newest first."""
        with self._lock:
            run_rows = self._db.execute(
                "SELECT id, started_at, score, verified, applicable FROM runs"
                " ORDER BY id DESC LIMIT ?",
                (runs + 1,),
            ).fetchall()
            ids = [r["id"] for r in run_rows]
            result_rows = (
                self._db.execute(
                    f"SELECT run_id, check_id, status FROM results"
                    f" WHERE run_id IN ({','.join('?' * len(ids))})",
                    ids,
                ).fetchall()
                if ids
                else []
            )
        by_run: dict[int, dict[str, Status]] = {}
        for row in result_rows:
            by_run.setdefault(row["run_id"], {})[row["check_id"]] = Status(row["status"])
        events: list[Event] = []
        ordered = list(reversed(run_rows))
        for index, run in enumerate(ordered):
            if index == 0 and len(ordered) > runs:
                continue  # only used as the baseline for the next run
            current = by_run.get(run["id"], {})
            previous = by_run.get(ordered[index - 1]["id"], {}) if index > 0 else {}
            score = f" · nota {run['score']}" if run["score"] is not None else ""
            events.append(
                Event(
                    run["id"],
                    run["started_at"],
                    "run",
                    text=f"Verificação concluída {run['verified']}/{run['applicable']}{score}",
                )
            )
            for check_id in sorted(current):
                before = previous.get(check_id)
                if before is not None and before is not current[check_id]:
                    events.append(
                        Event(
                            run["id"],
                            run["started_at"],
                            "change",
                            check_id,
                            before,
                            current[check_id],
                        )
                    )
        events.reverse()
        return events[:limit]


def _result(row: sqlite3.Row) -> StoredResult:
    evidence = json.loads(row["evidence"]) if row["evidence"] else None
    intact = None
    if evidence is not None:
        intact = evidence.get("sha256") == row["sha256"] == evidence_digest(evidence)
    return StoredResult(
        check_id=row["check_id"],
        status=Status(row["status"]),
        observed=row["observed"],
        reason=row["reason"],
        evidence=evidence,
        evidence_intact=intact,
    )
