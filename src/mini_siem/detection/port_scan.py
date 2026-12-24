"""Detecta una IP que prueba muchos puertos distintos en poco tiempo."""

from collections import defaultdict
from datetime import datetime, timedelta

from mini_siem.domain.models import Alert, Event, EventType, Severity


class PortScanRule:
    def __init__(self, threshold: int = 10, window: timedelta = timedelta(minutes=1)) -> None:
        self._threshold = threshold
        self._window = window
        # Por IP: puerto -> último intento, del más antiguo al más reciente.
        self._ports: dict[str, dict[int, datetime]] = defaultdict(dict)
        self._alerted: set[str] = set()

    def process(self, event: Event) -> Alert | None:
        if event.type is not EventType.CONNECTION_BLOCKED or event.port is None:
            return None

        ip = event.source_ip
        ports = self._ports[ip]
        while ports:
            oldest = next(iter(ports))
            if event.timestamp - ports[oldest] <= self._window:
                break
            del ports[oldest]
        if not ports:
            self._alerted.discard(ip)

        # Se quita y se vuelve a añadir para que quede al final, como el más reciente.
        ports.pop(event.port, None)
        ports[event.port] = event.timestamp

        if len(ports) < self._threshold or ip in self._alerted:
            return None
        self._alerted.add(ip)
        return Alert(
            event.timestamp, "escaneo_de_puertos", Severity.MEDIUM, ip,
            "T1046", "Network Service Discovery",
            f"{len(ports)} puertos distintos probados en poco tiempo",
        )
