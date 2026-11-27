"""Small read-only network facts from Windows."""

import ipaddress

from solomon.platform.base.subprocess import SafeSubprocess

from .powershell_runner import powershell_executable

GATEWAY_SCRIPT = (
    "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
    "Sort-Object RouteMetric | Select-Object -First 1).NextHop"
)


def default_gateway() -> str | None:
    """IPv4 default gateway of the best route, or None."""
    executable = powershell_executable()
    if executable is None:
        return None
    result = SafeSubprocess(timeout=15).run(
        [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", GATEWAY_SCRIPT]
    )
    candidate = result.stdout.strip().splitlines()[0].strip() if result.stdout.strip() else ""
    try:
        address = ipaddress.IPv4Address(candidate)
    except ValueError:
        return None
    return None if address.is_unspecified else str(address)
