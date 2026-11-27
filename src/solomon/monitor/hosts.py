"""The list of monitored hosts, kept in ``hosts.toml`` next to the config.

The file is written by the dashboard too, so every value is validated on the way
in and on the way out, and writes are atomic (temp file + replace).
"""

import ipaddress
import os
import re
import tomllib
from collections.abc import Sequence
from pathlib import Path

from .model import HostConfig

MAX_HOSTS = 32
NAME_PATTERN = re.compile(r"^[\w .()-]{1,40}$", re.UNICODE)
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
KEY_PATTERN = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class HostError(ValueError):
    pass


def validate(name: str, address: str, latency_ms: int = 100) -> HostConfig:
    name = " ".join(str(name).split())
    address = str(address).strip().lower()
    if not NAME_PATTERN.match(name):
        raise HostError(
            "Nome inválido: use até 40 letras, números, espaço, ponto, hífen ou parênteses."
        )
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        ip = None
        if not HOSTNAME_PATTERN.match(address):
            raise HostError("Endereço inválido: use um IPv4 ou um nome de host.") from None
    if ip is not None and ip.version != 4:
        raise HostError("Nesta versão só há suporte a IPv4.")
    if ip is not None and (ip.is_unspecified or ip.is_multicast):
        raise HostError("Endereço não monitorável.")
    if (
        isinstance(latency_ms, bool)
        or not isinstance(latency_ms, int)
        or not 1 <= latency_ms <= 10_000
    ):
        raise HostError("Limite de latência precisa estar entre 1 e 10000 ms.")
    return HostConfig(name=name, address=address, latency_ms=latency_ms)


def load_hosts(path: Path) -> list[HostConfig]:
    if not path.exists():
        return []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    hosts: list[HostConfig] = []
    for raw in data.get("host", [])[:MAX_HOSTS]:
        if not isinstance(raw, dict):
            continue
        try:
            host = validate(raw.get("name", ""), raw.get("address", ""), raw.get("latency_ms", 100))
        except HostError:
            continue  # a hand-edited bad entry must not stop monitoring of the others
        if all(h.address != host.address for h in hosts):
            hosts.append(host)
    return hosts


def save_hosts(path: Path, hosts: Sequence[HostConfig]) -> None:
    lines = ["# Hosts monitorados pelo Solomon. Pode editar à mão ou pelo painel.", ""]
    for host in hosts:
        checked = validate(host.name, host.address, host.latency_ms)
        lines += [
            "[[host]]",
            f'name = "{checked.name}"',
            f'address = "{checked.address}"',
            f"latency_ms = {checked.latency_ms}",
            "",
        ]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text("\n".join(lines), encoding="utf-8")
    os.replace(temporary, path)


def add_host(path: Path, host: HostConfig) -> list[HostConfig]:
    hosts = load_hosts(path)
    if any(h.address == host.address for h in hosts):
        raise HostError("Esse endereço já está sendo monitorado.")
    if len(hosts) >= MAX_HOSTS:
        raise HostError(f"Limite de {MAX_HOSTS} hosts atingido.")
    hosts.append(host)
    save_hosts(path, hosts)
    return hosts


def remove_host(path: Path, address: str) -> list[HostConfig]:
    hosts = load_hosts(path)
    remaining = [h for h in hosts if h.address != address]
    if len(remaining) == len(hosts):
        raise HostError("Host não encontrado.")
    save_hosts(path, remaining)
    return remaining
