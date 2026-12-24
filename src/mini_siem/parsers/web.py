"""Lector de registros web en formato Common/Combined (Apache y Nginx)."""

import re
from datetime import datetime
from ipaddress import ip_address

from mini_siem.domain.models import Event, EventType

_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"[A-Z]+ (?P<path>\S+) HTTP/[\d.]+" (?P<status>\d{3}) '
)
_MONTHS = {
    name: number
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}


def _parse_time(value: str) -> datetime:
    # %b depende del idioma del sistema, así que el mes se traduce a mano.
    day, month, rest = value.split("/", 2)
    return datetime.strptime(f"{day}/{_MONTHS[month]}/{rest}", "%d/%m/%Y:%H:%M:%S %z")


def parse_line(line: str) -> Event | None:
    """Convierte una línea en evento, o devuelve None si no es una petición válida."""
    match = _LINE.match(line)
    if match is None:
        return None
    try:
        timestamp = _parse_time(match["time"])
        source_ip = str(ip_address(match["ip"]))
    except (ValueError, KeyError):
        return None
    return Event(
        timestamp=timestamp,
        type=EventType.WEB_REQUEST,
        source_ip=source_ip,
        path=match["path"],
        status=int(match["status"]),
        raw=line,
    )
