"""Types shared by the monitor, the store and the dashboard."""

import statistics
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class HostConfig:
    name: str
    address: str
    latency_ms: int = 100


@dataclass(frozen=True)
class PingResult:
    sent: int
    rtts: tuple[float, ...] = ()  # one entry per reply received, in milliseconds
    error: str = ""

    @property
    def received(self) -> int:
        return len(self.rtts)

    @property
    def loss_pct(self) -> float:
        return 100.0 if self.sent == 0 else round(100 * (self.sent - self.received) / self.sent, 1)

    @property
    def rtt_avg(self) -> float | None:
        return round(statistics.fmean(self.rtts), 2) if self.rtts else None

    @property
    def rtt_max(self) -> float | None:
        return max(self.rtts) if self.rtts else None

    @property
    def jitter(self) -> float | None:
        """Mean absolute difference between consecutive replies (RFC 3550 style)."""
        if len(self.rtts) < 2:
            return None
        diffs = [abs(b - a) for a, b in zip(self.rtts, self.rtts[1:], strict=False)]
        return round(statistics.fmean(diffs), 2)


@dataclass(frozen=True)
class LocalMetrics:
    cpu_pct: float
    ram_pct: float
    disk_pct: float


@dataclass
class HostState:
    """What the dashboard shows for a host right now."""

    config: HostConfig
    last: PingResult | None = None
    history: list[float | None] = field(default_factory=list)


class IcmpProber(Protocol):
    def ping(self, address: str, count: int, timeout_ms: int) -> PingResult: ...
