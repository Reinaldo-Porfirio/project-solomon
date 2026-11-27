import threading

from fixture_runs import make_run

from solomon.service import ScanService
from solomon.store.db import HistoryStore


def test_run_once_saves_a_run():
    store = HistoryStore(":memory:")
    service = ScanService(store, lambda: make_run("OK"))
    run_id = service.run_once()
    assert run_id == store.latest_run_id()
    assert not service.running


def test_only_one_scan_at_a_time():
    store = HistoryStore(":memory:")
    started, release = threading.Event(), threading.Event()

    def slow():
        started.set()
        release.wait(5)
        return make_run("OK")

    service = ScanService(store, slow)
    assert service.trigger() is True
    assert started.wait(5)
    assert service.running
    assert service.trigger() is False
    assert service.run_once() is None
    release.set()
    for _ in range(100):
        if not service.running:
            break
        threading.Event().wait(0.02)
    assert store.latest_run_id() == 1


def test_failed_scan_is_reported_not_raised():
    def boom():
        raise RuntimeError("PowerShell sumiu")

    service = ScanService(HistoryStore(":memory:"), boom)
    assert service.run_once() is None
    assert "PowerShell sumiu" in service.last_error
    assert not service.running


def test_scheduler_runs_immediately_and_stops():
    store = HistoryStore(":memory:")
    done = threading.Event()

    def scan():
        done.set()
        return make_run("OK")

    service = ScanService(store, scan, interval_seconds=3600)
    service.start()
    assert done.wait(5)
    service.stop()
    assert store.latest_run_id() == 1
