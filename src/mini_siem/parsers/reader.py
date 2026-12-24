"""Lee archivos de registro y elige el lector adecuado para cada línea."""

from dataclasses import dataclass, field
from pathlib import Path

from mini_siem.domain.models import Event
from mini_siem.parsers import firewall, ssh, web

MAX_LINE_LENGTH = 8192
_PARSERS = (ssh.parse_line, web.parse_line, firewall.parse_line)


@dataclass
class ReadResult:
    events: list[Event] = field(default_factory=list)
    ignored_lines: int = 0


def parse_line(line: str) -> Event | None:
    # Una línea enorme puede ser un intento de agotar CPU: no se analiza.
    if len(line) > MAX_LINE_LENGTH:
        return None
    for parser in _PARSERS:
        event = parser(line)
        if event is not None:
            return event
    return None


def read_files(paths: list[Path]) -> ReadResult:
    """Lee los archivos y devuelve los eventos en orden cronológico."""
    result = ReadResult()
    for path in paths:
        with path.open(encoding="utf-8", errors="replace") as file:
            for raw_line in file:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                event = parse_line(line)
                if event is None:
                    result.ignored_lines += 1
                else:
                    result.events.append(event)
    result.events.sort(key=lambda event: event.timestamp)
    return result
