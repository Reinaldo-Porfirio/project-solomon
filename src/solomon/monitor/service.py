"""Monitor loop: every cycle pings each host in parallel, stores samples and alerts."""

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from solomon.store.db import HistoryStore

from .alerts import AlertTracker
from .hosts import load_hosts
from .model import HostConfig, IcmpProber, LocalMetrics, PingResult

log = logging.getLogger("solomon.monitor")

PINGS_PER_CYCLE = 4
TIMEOUT_MS = 1000
MAX_WORKERS = 16
PRUNE_EVERY_SECONDS = 3600


class MonitorService:
    def __init__(
        self,
        store: HistoryStore,
        prober: IcmpProber,
        hosts_path: Path,
        interval_seconds: int = 60,
        local_metrics: Callable[[], LocalMetrics | None] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.store = store
        self.prober = prober
        self.hosts_path = hosts_path
        self.interval_seconds = interval_seconds
        self.local_metrics = local_metrics
        self.clock = clock
        self.tracker = AlertTracker()
        for alert in store.open_alerts():
            self.tracker.restore(alert.host, alert.kind)
        self.last_error = ""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_prune = 0.0
        self._executor = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="icmp")

    def hosts(self) -> list[HostConfig]:
        try:
            return load_hosts(self.hosts_path)
        except (OSError, ValueError) as exc:
            self.last_error = f"hosts.toml inválido: {exc}"[:300]
            return []

    def _probe(self, host: HostConfig) -> PingResult:
        try:
            return self.prober.ping(host.address, PINGS_PER_CYCLE, TIMEOUT_MS)
        except Exception as exc:  # one broken host never stops the others
            log.warning("Falha ao pingar %s: %s", host.address, exc)
            return PingResult(sent=PINGS_PER_CYCLE, error=str(exc)[:200])

    def cycle(self) -> dict[str, PingResult]:
        hosts = self.hosts()
        ts = int(self.clock())
        results = dict(
            zip((h.address for h in hosts), self._executor.map(self._probe, hosts), strict=True)
        )
        local = None
        if self.local_metrics is not None:
            try:
                local = self.local_metrics()
            except Exception as exc:
                log.warning("Métricas locais indisponíveis: %s", exc)
        self.store.save_cycle(ts, results, local)
        for host in hosts:
            for transition in self.tracker.update(host, results[host.address]):
                if transition.opened:
                    self.store.open_alert(host.address, transition.kind, ts, transition.detail)
                else:
                    self.store.close_alert(host.address, transition.kind, ts, transition.detail)
        self._close_alerts_of_removed_hosts({h.address for h in hosts}, ts)
        if ts - self._last_prune >= PRUNE_EVERY_SECONDS:
            self.store.prune_monitoring(ts)
            self._last_prune = ts
        return results

    def _close_alerts_of_removed_hosts(self, current: set[str], ts: int) -> None:
        for alert in self.store.open_alerts():
            if alert.host not in current:
                self.store.close_alert(alert.host, alert.kind, ts, "host removido do monitoramento")
                self.tracker.forget(alert.host)

    def start(self) -> None:
        if self._thread is not None:
            return

        def loop() -> None:
            while not self._stop.is_set():
                started = time.monotonic()
                try:
                    self.cycle()
                    self.last_error = ""
                except Exception as exc:  # the dashboard must survive a failed cycle
                    log.exception("Falha no ciclo de monitoramento")
                    self.last_error = str(exc)[:300]
                elapsed = time.monotonic() - started
                self._stop.wait(max(1.0, self.interval_seconds - elapsed))

        self._thread = threading.Thread(target=loop, name="solomon-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._executor.shutdown(wait=False, cancel_futures=True)


def psutil_local_metrics() -> LocalMetrics:
    """CPU (since the previous call), RAM and system-drive usage of this PC."""
    import os

    import psutil

    drive = os.environ.get("SystemDrive", "C:") + "\\" if os.name == "nt" else "/"
    return LocalMetrics(
        cpu_pct=float(psutil.cpu_percent(interval=None)),
        ram_pct=float(psutil.virtual_memory().percent),
        disk_pct=float(psutil.disk_usage(drive).percent),
    )
