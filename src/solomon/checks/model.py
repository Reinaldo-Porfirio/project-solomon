"""Data types shared by the catalog, the evaluator, the runners and the scoring."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from solomon.core.evidence import Evidence


class Severity(Enum):
    HIGH = "alta"
    MEDIUM = "media"
    LOW = "baixa"
    INFO = "info"

    @property
    def weight(self) -> int:
        return _WEIGHTS[self]


_WEIGHTS = {Severity.HIGH: 10, Severity.MEDIUM: 5, Severity.LOW: 2, Severity.INFO: 0}


class Status(Enum):
    OK = "OK"
    WARN = "WARN"
    FAIL = "FAIL"
    NOT_VERIFIED = "NOT_VERIFIED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"

    @property
    def verified(self) -> bool:
        return self in (Status.OK, Status.WARN, Status.FAIL)

    @property
    def label(self) -> str:
        return _LABELS[self]


_LABELS = {
    Status.OK: "OK",
    Status.WARN: "ATENÇÃO",
    Status.FAIL: "FALHA",
    Status.NOT_VERIFIED: "NÃO VERIF.",
    Status.NOT_APPLICABLE: "N/A",
    Status.ERROR: "ERRO",
}

OPERATORS = frozenset({"eq", "ne", "in", "not_in", "lt", "lte", "gt", "gte"})


@dataclass(frozen=True)
class Condition:
    field: str
    op: str
    value: Any


@dataclass(frozen=True)
class CheckDefinition:
    id: str
    title: str
    category: str
    severity: Severity
    platform: str
    collector: str
    collect: str
    passing: tuple[Condition, ...]
    expected: str
    observed: str
    why: str
    fix_steps: tuple[str, ...]
    requires_admin: bool = False
    warning: tuple[Condition, ...] = ()
    failing: tuple[Condition, ...] = ()
    applicable_if: tuple[Condition, ...] = ()
    otherwise: Status = Status.FAIL
    defaults: dict[str, Any] = field(default_factory=dict)
    fix_command: str = ""
    fix_requires_admin: bool = True
    references: tuple[str, ...] = ()
    limitations: str = ""


@dataclass(frozen=True)
class CollectorOutput:
    """What a runner returns for one check: data, or an error."""

    ok: bool
    data: Any = None
    error: str = ""
    denied: bool = False


@dataclass(frozen=True)
class CheckResult:
    definition: CheckDefinition
    status: Status
    observed: str
    reason: str = ""
    evidence: Evidence | None = None
