"""Lector de registros de OpenSSH con fecha ISO 8601."""

import re
from datetime import datetime
from ipaddress import ip_address

from mini_siem.domain.models import Event, EventType

# El usuario lo escribe el atacante y puede contener " from 1.2.3.4". Por eso `user`
# es codicioso y la línea se ancla al final: solo vale la última IP, la que pone sshd.
_LINE = re.compile(
    r"^(?P<time>\S+) \S+ sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


def parse_line(line: str) -> Event | None:
    """Convierte una línea en evento, o devuelve None si no es un acceso SSH válido."""
    match = _LINE.match(line)
    if match is None:
        return None
    try:
        timestamp = datetime.fromisoformat(match["time"])
        source_ip = str(ip_address(match["ip"]))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        return None
    failed = match["result"] == "Failed"
    return Event(
        timestamp=timestamp,
        type=EventType.LOGIN_FAILED if failed else EventType.LOGIN_SUCCESS,
        source_ip=source_ip,
        user=match["user"],
        raw=line,
    )
