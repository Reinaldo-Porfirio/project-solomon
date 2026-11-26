"""Turns one collector output into a status. Pure functions, no I/O."""

import re
from typing import Any

from .model import OPERATORS, CheckDefinition, CollectorOutput, Condition, Status

_PLACEHOLDER = re.compile(r"\{([A-Za-z][A-Za-z0-9_]{0,63})\}")
_MAX_REASON = 300


def evaluate(check: CheckDefinition, output: CollectorOutput | None) -> tuple[Status, str, str]:
    """Return (status, observed text, reason). Missing data never yields OK."""
    if output is None:
        return Status.ERROR, "—", "O coletor não devolveu resposta para esta verificação."
    if not output.ok:
        reason = _short(output.error) or "Falha na coleta."
        if output.denied:
            return Status.NOT_VERIFIED, "—", "Acesso negado: exige administrador. " + reason
        return Status.ERROR, "—", reason
    if not isinstance(output.data, dict):
        return Status.NOT_VERIFIED, "—", "A coleta não trouxe dados para avaliar."

    values = dict(check.defaults)
    values.update({key: value for key, value in output.data.items() if value is not None})
    observed = render(check.observed, values)

    if check.applicable_if:
        missing = _missing(check.applicable_if, values)
        if missing:
            return Status.NOT_VERIFIED, observed, f"Campo ausente na coleta: {missing}."
        if not all(matches(condition, values) for condition in check.applicable_if):
            return Status.NOT_APPLICABLE, observed, "Não se aplica a esta máquina."

    for conditions, status in (
        (check.passing, Status.OK),
        (check.warning, Status.WARN),
        (check.failing, Status.FAIL),
    ):
        if not conditions:
            continue
        missing = _missing(conditions, values)
        if missing:
            return Status.NOT_VERIFIED, observed, f"Campo ausente na coleta: {missing}."
        if all(matches(condition, values) for condition in conditions):
            return status, observed, ""
    return check.otherwise, observed, ""


def matches(condition: Condition, values: dict[str, Any]) -> bool:
    if condition.op not in OPERATORS:
        raise ValueError(f"Operador desconhecido: {condition.op}")
    actual = values[condition.field]
    expected = condition.value
    if condition.op == "eq":
        return _same(actual, expected)
    if condition.op == "ne":
        return not _same(actual, expected)
    if condition.op == "in":
        return any(_same(actual, item) for item in expected)
    if condition.op == "not_in":
        return not any(_same(actual, item) for item in expected)
    if not (_number(actual) and _number(expected)):
        return False
    if condition.op == "lt":
        return bool(actual < expected)
    if condition.op == "lte":
        return bool(actual <= expected)
    if condition.op == "gt":
        return bool(actual > expected)
    return bool(actual >= expected)  # gte


def render(template: str, values: dict[str, Any]) -> str:
    """Fill {Field} placeholders. Only plain names: no attribute or index access."""

    def replace(match: re.Match[str]) -> str:
        value = values.get(match.group(1))
        if value is None:
            return "?"
        if isinstance(value, bool):
            return "sim" if value else "não"
        if isinstance(value, list):
            return ", ".join(str(item) for item in value[:10]) or "nenhum"
        return str(value)

    return _short(_PLACEHOLDER.sub(replace, template), 160)


def _missing(conditions: tuple[Condition, ...], values: dict[str, Any]) -> str:
    return ", ".join(sorted({c.field for c in conditions if c.field not in values}))


def _same(actual: Any, expected: Any) -> bool:
    # bool is a subclass of int in Python: never let True == 1 pass silently.
    if isinstance(actual, bool) or isinstance(expected, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual is expected
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.casefold() == expected.casefold()
    return bool(actual == expected)


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _short(text: str, limit: int = _MAX_REASON) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
