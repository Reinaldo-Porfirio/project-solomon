import os

import pytest

from solomon.monitor.alerts import DOWN, LATENCY, AlertTracker
from solomon.monitor.hosts import HostError, add_host, load_hosts, remove_host, save_hosts, validate
from solomon.monitor.model import HostConfig, PingResult
from solomon.monitor.service import MonitorService
from solomon.store.db import HistoryStore

UP = PingResult(sent=4, rtts=(2.0, 3.0, 2.0, 5.0))
SLOW = PingResult(sent=4, rtts=(150.0, 160.0, 140.0, 155.0))
DEAD = PingResult(sent=4)
HOST = HostConfig("Roteador", "192.168.0.1", latency_ms=100)


# --- PingResult -------------------------------------------------------------


def test_ping_result_metrics():
    assert UP.received == 4 and UP.loss_pct == 0.0
    assert UP.rtt_avg == 3.0 and UP.rtt_max == 5.0
    assert UP.jitter == round((1 + 1 + 3) / 3, 2)
    assert DEAD.loss_pct == 100.0 and DEAD.rtt_avg is None and DEAD.jitter is None
    assert PingResult(sent=4, rtts=(1.0,)).jitter is None
    assert PingResult(sent=0).loss_pct == 100.0


# --- hosts.toml ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "address"),
    [("Roteador", "192.168.0.1"), ("Impressora (sala)", "printer.lan"), ("NAS-01", "10.0.0.5")],
)
def test_valid_hosts(name, address):
    assert validate(name, address).address == address


@pytest.mark.parametrize(
    ("name", "address", "latency"),
    [
        ("", "192.168.0.1", 100),
        ('x"; rm', "192.168.0.1", 100),
        ("ok", "::1", 100),
        ("ok", "0.0.0.0", 100),
        ("ok", "224.0.0.1", 100),
        ("ok", "bad host name", 100),
        ("ok", "a" * 300, 100),
        ("ok", "192.168.0.1", 0),
        ("ok", "192.168.0.1", True),
    ],
)
def test_invalid_hosts(name, address, latency):
    with pytest.raises(HostError):
        validate(name, address, latency)


def test_save_load_add_remove(tmp_path):
    path = tmp_path / "hosts.toml"
    assert load_hosts(path) == []
    save_hosts(path, [HOST])
    assert load_hosts(path) == [HOST]
    add_host(path, validate("Impressora", "192.168.0.40", 50))
    assert [h.address for h in load_hosts(path)] == ["192.168.0.1", "192.168.0.40"]
    with pytest.raises(HostError, match="já está"):
        add_host(path, validate("Outro", "192.168.0.40"))
    remove_host(path, "192.168.0.1")
    assert [h.address for h in load_hosts(path)] == ["192.168.0.40"]
    with pytest.raises(HostError):
        remove_host(path, "192.168.0.1")
    assert not (tmp_path / "hosts.tmp").exists()


def test_bad_hand_edited_entries_are_skipped(tmp_path):
    path = tmp_path / "hosts.toml"
    path.write_text(
        '[[host]]\nname = "Bom"\naddress = "10.0.0.1"\n\n'
        '[[host]]\nname = "Ruim"\naddress = "não é endereço"\n\n'
        '[[host]]\nname = "Duplicado"\naddress = "10.0.0.1"\n',
        encoding="utf-8",
    )
    assert [h.name for h in load_hosts(path)] == ["Bom"]


# --- alert hysteresis -------------------------------------------------------


def run(tracker, results):
    transitions = []
    for result in results:
        transitions.append(tracker.update(HOST, result))
    return transitions


def test_down_alert_opens_after_three_bad_cycles_and_closes_after_three_good():
    tracker = AlertTracker()
    steps = run(tracker, [DEAD, DEAD, DEAD, UP, UP, UP])
    assert [len(s) for s in steps] == [0, 0, 1, 0, 0, 1]
    assert steps[2][0].kind == DOWN and steps[2][0].opened
    assert steps[5][0].kind == DOWN and not steps[5][0].opened


def test_flapping_host_does_not_spam_alerts():
    tracker = AlertTracker()
    steps = run(tracker, [DEAD, UP, DEAD, DEAD, UP, DEAD, DEAD, UP])
    assert all(not s for s in steps)


def test_latency_alert_and_no_latency_while_down():
    tracker = AlertTracker()
    steps = run(tracker, [SLOW, SLOW, SLOW])
    assert steps[2][0].kind == LATENCY and "151 ms" in steps[2][0].detail  # avg 151.25
    steps = run(tracker, [DEAD, DEAD, DEAD])
    assert [t.kind for t in steps[2]] == [DOWN]
    assert tracker.is_open(HOST.address, LATENCY)  # stays open, not evaluated while down


def test_restore_keeps_open_alert_after_restart():
    tracker = AlertTracker()
    tracker.restore(HOST.address, DOWN)
    steps = run(tracker, [UP, UP, UP])
    assert steps[2][0].kind == DOWN and not steps[2][0].opened


# --- service ------------------------------------------------------------------


class FakeProber:
    def __init__(self, script):
        self.script = script  # address -> list of results, consumed per cycle
        self.calls = []

    def ping(self, address, count, timeout_ms):
        self.calls.append((address, count, timeout_ms))
        queue = self.script[address]
        result = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(result, Exception):
            raise result
        return result


class Clock:
    def __init__(self, start=1_800_000_000):
        self.now = start

    def __call__(self):
        return self.now

    def tick(self, seconds=60):
        self.now += seconds


def service(tmp_path, script, hosts=(HOST,)):
    path = tmp_path / "hosts.toml"
    save_hosts(path, list(hosts))
    store = HistoryStore(":memory:")
    clock = Clock()
    return MonitorService(store, FakeProber(script), path, clock=clock), store, clock


def test_cycle_stores_samples_and_aggregates(tmp_path):
    svc, store, clock = service(tmp_path, {HOST.address: [UP]})
    svc.cycle()
    clock.tick()
    svc.cycle()
    latest = store.latest_samples()[HOST.address]
    assert latest.received == 4 and latest.rtt_avg == 3.0
    stats = store.host_stats(HOST.address, 0)
    assert stats["cycles"] == 2 and stats["availability"] == 100.0 and stats["loss_pct"] == 0.0
    hourly = store.hourly_series(HOST.address, 0)
    assert sum(b.sent for b in hourly) == 8
    svc.stop()


def test_notebook_off_alerts_within_three_cycles_and_recovers(tmp_path):
    notebook = HostConfig("Notebook", "192.168.0.23")
    svc, store, clock = service(
        tmp_path, {notebook.address: [DEAD, DEAD, DEAD, UP, UP, UP]}, hosts=(notebook,)
    )
    for _ in range(3):
        svc.cycle()
        clock.tick()
    opened = store.open_alerts()
    assert len(opened) == 1 and opened[0].kind == DOWN and "Notebook" in opened[0].detail
    for _ in range(3):
        svc.cycle()
        clock.tick()
    assert store.open_alerts() == []
    history = store.alert_history(notebook.address)
    assert history[0].closed_ts is not None and history[0].closed_detail == "voltou a responder"
    svc.stop()


def test_one_broken_probe_does_not_stop_the_cycle(tmp_path):
    other = HostConfig("Impressora", "192.168.0.40")
    svc, store, _ = service(
        tmp_path, {HOST.address: [RuntimeError("boom")], other.address: [UP]}, hosts=(HOST, other)
    )
    results = svc.cycle()
    assert results[HOST.address].received == 0 and "boom" in results[HOST.address].error
    assert results[other.address].received == 4
    svc.stop()


def test_removing_a_host_closes_its_open_alerts(tmp_path):
    svc, store, clock = service(tmp_path, {HOST.address: [DEAD]})
    for _ in range(3):
        svc.cycle()
        clock.tick()
    assert store.open_alerts()
    remove_host(svc.hosts_path, HOST.address)
    svc.cycle()
    assert store.open_alerts() == []
    svc.stop()


def test_open_alerts_survive_a_restart(tmp_path):
    svc, store, clock = service(tmp_path, {HOST.address: [DEAD]})
    for _ in range(3):
        svc.cycle()
        clock.tick()
    svc.stop()
    again = MonitorService(store, FakeProber({HOST.address: [UP]}), svc.hosts_path, clock=clock)
    assert again.tracker.is_open(HOST.address, DOWN)
    again.stop()


def test_retention(tmp_path):
    svc, store, clock = service(tmp_path, {HOST.address: [UP]})
    svc.cycle()
    clock.tick(8 * 86400)
    store.prune_monitoring(int(clock()))
    assert store.latest_samples() == {}
    assert store.hourly_series(HOST.address, 0)  # hourly kept for 90 days
    svc.stop()


@pytest.mark.skipif(os.name != "nt", reason="ICMP do Windows")
def test_live_icmp_loopback():
    from solomon.platform.windows.icmp import WindowsIcmpProber

    result = WindowsIcmpProber(pause_ms=0).ping("127.0.0.1", 2, 1000)
    assert result.received == 2 and result.loss_pct == 0.0


@pytest.mark.skipif(os.name != "nt", reason="ICMP do Windows")
def test_live_icmp_unresolvable_name():
    from solomon.platform.windows.icmp import WindowsIcmpProber

    result = WindowsIcmpProber(pause_ms=0).ping("nome-que-nao-existe.invalid", 2, 500)
    assert result.received == 0 and result.error
