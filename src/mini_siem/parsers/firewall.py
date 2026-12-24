"""Lector de conexiones bloqueadas por el cortafuegos UFW (Linux)."""

import re
from datetime import datetime
from ipaddress import ip_address

from mini_siem.domain.models import Event, EventType

_LINE = re.compile(
    r"^(?P<time>\S+) \S+ kernel: (?:\[\s*[\d.]+\] )?\[UFW BLOCK\] (?P<fields>.*)$"
)
_SOURCE = re.compile(r"\bSRC=(\S+)")
_PROTOCOL = re.compile(r"\bPROTO=(\S+)")
_PORT = re.compile(r"\bDPT=(\d{1,5})\b")


def parse_line(line: str) -> Event | None:
    """Convierte una línea en evento, o devuelve None si no es un bloqueo TCP/UDP."""
    match = _LINE.match(line)
    if match is None:
        return None
    source = _SOURCE.search(match["fields"])
    protocol = _PROTOCOL.search(match["fields"])
    port = _PORT.search(match["fields"])
    # Solo TCP y UDP tienen puertos.
    if not (source and protocol and port) or protocol[1] not in ("TCP", "UDP"):
        return None
    try:
        timestamp = datetime.fromisoformat(match["time"])
        source_ip = str(ip_address(source[1]))
    except ValueError:
        return None
    if timestamp.tzinfo is None or int(port[1]) > 65535:
        return None
    return Event(
        timestamp=timestamp,
        type=EventType.CONNECTION_BLOCKED,
        source_ip=source_ip,
        port=int(port[1]),
        raw=line,
    )
