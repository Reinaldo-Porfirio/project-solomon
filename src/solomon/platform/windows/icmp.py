"""ICMP echo through the Windows IP Helper API (IcmpSendEcho).

Unlike raw sockets, IcmpSendEcho works for a standard user, so monitoring never
needs administrator rights. The call releases the GIL, so hosts can be probed in
parallel threads. IPv4 only in this version.
"""

import ctypes
import socket
import time
from ctypes import wintypes

from solomon.monitor.model import PingResult

IP_SUCCESS = 0
PAYLOAD = b"solomon-icmp-probe-0123456789abc"  # 32 bytes, like the Windows ping tool


class IpOptionInformation(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class IcmpEchoReply(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.ULONG),
        ("Status", wintypes.ULONG),
        ("RoundTripTime", wintypes.ULONG),
        ("DataSize", wintypes.USHORT),
        ("Reserved", wintypes.USHORT),
        ("Data", ctypes.c_void_p),
        ("Options", IpOptionInformation),
    ]


def _api():
    iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)  # type: ignore[attr-defined]
    iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
    iphlpapi.IcmpCreateFile.argtypes = []
    iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL
    iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    iphlpapi.IcmpSendEcho.restype = wintypes.DWORD
    iphlpapi.IcmpSendEcho.argtypes = [
        wintypes.HANDLE,
        wintypes.ULONG,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    return iphlpapi


def resolve_ipv4(address: str) -> str:
    """IPv4 literal as-is; host names resolved once per probe."""
    try:
        socket.inet_aton(address)
        if address.count(".") == 3:
            return address
    except OSError:
        pass
    infos = socket.getaddrinfo(address, None, socket.AF_INET, socket.SOCK_RAW)
    return str(infos[0][4][0])


class WindowsIcmpProber:
    def __init__(self, pause_ms: int = 200):
        self.api = _api()
        self.pause_ms = pause_ms

    def ping(self, address: str, count: int = 4, timeout_ms: int = 1000) -> PingResult:
        try:
            ip = resolve_ipv4(address)
        except OSError:
            return PingResult(sent=count, error="Nome não resolvido.")
        destination = wintypes.ULONG.from_buffer_copy(socket.inet_aton(ip)).value
        request = ctypes.create_string_buffer(PAYLOAD, len(PAYLOAD))
        reply_size = ctypes.sizeof(IcmpEchoReply) + len(PAYLOAD) + 8 + 32
        reply = ctypes.create_string_buffer(reply_size)
        handle = self.api.IcmpCreateFile()
        if not handle or handle == wintypes.HANDLE(-1).value:
            return PingResult(sent=count, error="IcmpCreateFile falhou.")
        rtts: list[float] = []
        try:
            for attempt in range(count):
                replies = self.api.IcmpSendEcho(
                    handle, destination, request, len(PAYLOAD), None, reply, reply_size, timeout_ms
                )
                if replies:
                    echo = IcmpEchoReply.from_buffer(reply)
                    if echo.Status == IP_SUCCESS:
                        rtts.append(float(echo.RoundTripTime))
                if attempt < count - 1 and self.pause_ms:
                    time.sleep(self.pause_ms / 1000)
        finally:
            self.api.IcmpCloseHandle(handle)
        return PingResult(sent=count, rtts=tuple(rtts))
