"""Alert state machine with hysteresis: OK -> PROBLEM after N bad cycles, back after N good.

Pure logic, no I/O: the monitor service persists the transitions it returns.
"""

from dataclasses import dataclass, field

from .model import HostConfig, PingResult

DOWN = "down"
LATENCY = "latency"
KINDS = (DOWN, LATENCY)


@dataclass(frozen=True)
class Transition:
    address: str
    kind: str
    opened: bool  # True = alert opened, False = alert closed
    detail: str


@dataclass
class _Counter:
    open: bool = False
    bad: int = 0
    good: int = 0


@dataclass
class AlertTracker:
    threshold: int = 3
    _state: dict[tuple[str, str], _Counter] = field(default_factory=dict)

    def restore(self, address: str, kind: str) -> None:
        """Mark an alert as already open (loaded from the database on start)."""
        self._state[(address, kind)] = _Counter(open=True)

    def is_open(self, address: str, kind: str) -> bool:
        return self._state.get((address, kind), _Counter()).open

    def update(self, host: HostConfig, result: PingResult) -> list[Transition]:
        down = result.received == 0
        slow = (not down) and result.rtt_avg is not None and result.rtt_avg > host.latency_ms
        transitions = []
        for kind, bad in ((DOWN, down), (LATENCY, slow)):
            if kind == LATENCY and down:
                continue  # latency is meaningless while the host does not answer
            counter = self._state.setdefault((host.address, kind), _Counter())
            if bad:
                counter.bad += 1
                counter.good = 0
            else:
                counter.good += 1
                counter.bad = 0
            if not counter.open and counter.bad >= self.threshold:
                counter.open = True
                transitions.append(
                    Transition(host.address, kind, True, _detail(kind, host, result))
                )
            elif counter.open and counter.good >= self.threshold:
                counter.open = False
                transitions.append(Transition(host.address, kind, False, _recovered(kind, result)))
        return transitions

    def forget(self, address: str) -> None:
        for kind in KINDS:
            self._state.pop((address, kind), None)


def _detail(kind: str, host: HostConfig, result: PingResult) -> str:
    if kind == DOWN:
        return f"{host.name} parou de responder ao ping"
    return f"{host.name} com latência de {result.rtt_avg:.0f} ms (limite {host.latency_ms} ms)"


def _recovered(kind: str, result: PingResult) -> str:
    if kind == DOWN:
        return "voltou a responder"
    return f"latência normalizou ({result.rtt_avg:.0f} ms)"
