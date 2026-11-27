"""Background scans: one at a time, on a schedule and on demand."""

import logging
import threading
from collections.abc import Callable

from solomon.checks.engine import CheckRun
from solomon.store.db import HistoryStore

log = logging.getLogger("solomon.service")


class ScanService:
    def __init__(
        self,
        store: HistoryStore,
        run_checks: Callable[[], CheckRun],
        interval_seconds: int = 3600,
    ):
        self.store = store
        self.run_checks = run_checks
        self.interval_seconds = interval_seconds
        self.last_error = ""
        self._busy = threading.Lock()
        self._stop = threading.Event()
        self._scheduler: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._busy.locked()

    def run_once(self) -> int | None:
        """Run and store one scan. Returns None if another scan is already running."""
        if not self._busy.acquire(blocking=False):
            return None
        try:
            run = self.run_checks()
            run_id = self.store.save_run(run)
            self.last_error = ""
            return run_id
        except Exception as exc:  # a failed scan must never kill the dashboard
            log.exception("Falha na verificação")
            self.last_error = str(exc)[:300]
            return None
        finally:
            self._busy.release()

    def trigger(self) -> bool:
        """Start a scan in the background. False when one is already running."""
        if self.running:
            return False
        threading.Thread(target=self.run_once, name="solomon-scan", daemon=True).start()
        return True

    def start(self) -> None:
        """Scan now and then every ``interval_seconds`` until ``stop()``."""
        if self._scheduler is not None:
            return

        def loop() -> None:
            while not self._stop.is_set():
                self.run_once()
                self._stop.wait(self.interval_seconds)

        self._scheduler = threading.Thread(target=loop, name="solomon-scheduler", daemon=True)
        self._scheduler.start()

    def stop(self) -> None:
        self._stop.set()
        if self._scheduler is not None:
            self._scheduler.join(timeout=5)
