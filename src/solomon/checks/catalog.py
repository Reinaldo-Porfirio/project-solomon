"""Loads and validates the TOML check catalog shipped with the package."""

import re
import tomllib
from collections.abc import Iterable
from importlib import resources
from typing import Any

from .model import OPERATORS, CheckDefinition, Condition, Severity, Status

ID_PATTERN = re.compile(r"^(WIN|LNX)-[A-Z]{2,5}-\d{3}$")
FIELD_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
PLATFORMS = frozenset({"windows", "linux"})
COLLECTORS = frozenset({"powershell", "sh"})
CATEGORIES = frozenset({"protecao", "sistema", "atualizacoes", "rede", "contas"})
OTHERWISE = {"fail": Status.FAIL, "warn": Status.WARN, "not_verified": Status.NOT_VERIFIED}

REQUIRED = {
    "id",
    "title",
    "category",
    "severity",
    "platform",
    "collector",
    "collect",
    "pass",
    "expected",
    "observed",
    "why",
    "fix_steps",
}
OPTIONAL = {
    "requires_admin",
    "warn",
    "fail",
    "applicable_if",
    "otherwise",
    "defaults",
    "fix_command",
    "fix_requires_admin",
    "references",
    "limitations",
}


class CatalogError(ValueError):
    pass


def load_catalog(platform: str | None = None) -> list[CheckDefinition]:
    """Every check in the bundled catalog, optionally only for one platform."""
    folder = resources.files("solomon.checks") / "catalog"
    entries: list[tuple[str, dict[str, Any]]] = []
    for item in sorted(folder.iterdir(), key=lambda entry: entry.name):
        if item.name.endswith(".toml"):
            data = tomllib.loads(item.read_text(encoding="utf-8"))
            entries.extend((item.name, raw) for raw in data.get("check", []))
    checks = parse_entries(entries)
    return [check for check in checks if platform is None or check.platform == platform]


def parse_entries(entries: Iterable[tuple[str, dict[str, Any]]]) -> list[CheckDefinition]:
    checks: list[CheckDefinition] = []
    seen: set[str] = set()
    for source, raw in entries:
        check = parse_check(raw, source)
        if check.id in seen:
            raise CatalogError(f"{source}: ID duplicado {check.id}")
        seen.add(check.id)
        checks.append(check)
    return checks


def parse_check(raw: dict[str, Any], source: str = "catálogo") -> CheckDefinition:
    where = f"{source}: {raw.get('id', '?')}"
    keys = set(raw)
    if missing := REQUIRED - keys:
        raise CatalogError(f"{where}: campos obrigatórios ausentes {sorted(missing)}")
    if unknown := keys - REQUIRED - OPTIONAL:
        raise CatalogError(f"{where}: campos desconhecidos {sorted(unknown)}")
    if not ID_PATTERN.match(str(raw["id"])):
        raise CatalogError(f"{where}: ID fora do padrão")
    _choice(raw["platform"], PLATFORMS, where, "platform")
    _choice(raw["collector"], COLLECTORS, where, "collector")
    _choice(raw["category"], CATEGORIES, where, "category")
    try:
        severity = Severity(raw["severity"])
    except ValueError as exc:
        raise CatalogError(f"{where}: severity inválida") from exc
    otherwise = raw.get("otherwise", "fail")
    if otherwise not in OTHERWISE:
        raise CatalogError(f"{where}: otherwise inválido")
    for text_key in ("title", "collect", "expected", "observed", "why"):
        if not isinstance(raw[text_key], str) or not raw[text_key].strip():
            raise CatalogError(f"{where}: {text_key} precisa ser texto não vazio")
    passing = _conditions(raw["pass"], where, "pass")
    if not passing:
        raise CatalogError(f"{where}: pass precisa de ao menos uma condição")
    defaults = raw.get("defaults", {})
    if not isinstance(defaults, dict) or any(not FIELD_PATTERN.match(k) for k in defaults):
        raise CatalogError(f"{where}: defaults inválido")
    return CheckDefinition(
        id=raw["id"],
        title=raw["title"].strip(),
        category=raw["category"],
        severity=severity,
        platform=raw["platform"],
        collector=raw["collector"],
        collect=raw["collect"].strip(),
        passing=passing,
        warning=_conditions(raw.get("warn", []), where, "warn"),
        failing=_conditions(raw.get("fail", []), where, "fail"),
        applicable_if=_conditions(raw.get("applicable_if", []), where, "applicable_if"),
        otherwise=OTHERWISE[otherwise],
        defaults=dict(defaults),
        expected=raw["expected"].strip(),
        observed=raw["observed"].strip(),
        why=raw["why"].strip(),
        fix_steps=_strings(raw["fix_steps"], where, "fix_steps"),
        fix_command=str(raw.get("fix_command", "")).strip(),
        fix_requires_admin=bool(raw.get("fix_requires_admin", True)),
        requires_admin=bool(raw.get("requires_admin", False)),
        references=_strings(raw.get("references", []), where, "references"),
        limitations=str(raw.get("limitations", "")).strip(),
    )


def _choice(value: Any, allowed: frozenset[str], where: str, name: str) -> None:
    if value not in allowed:
        raise CatalogError(f"{where}: {name} inválido ({value!r})")


def _strings(value: Any, where: str, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise CatalogError(f"{where}: {name} precisa ser lista de textos")
    return tuple(item.strip() for item in value)


def _conditions(value: Any, where: str, name: str) -> tuple[Condition, ...]:
    if not isinstance(value, list):
        raise CatalogError(f"{where}: {name} precisa ser lista")
    result = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"field", "op", "value"}:
            raise CatalogError(f"{where}: condição de {name} precisa de field, op e value")
        if not FIELD_PATTERN.match(str(item["field"])):
            raise CatalogError(f"{where}: campo inválido em {name}")
        if item["op"] not in OPERATORS:
            raise CatalogError(f"{where}: operador desconhecido {item['op']!r}")
        if item["op"] in ("in", "not_in") and not isinstance(item["value"], list):
            raise CatalogError(f"{where}: {item['op']} exige lista")
        result.append(Condition(item["field"], item["op"], item["value"]))
    return tuple(result)
