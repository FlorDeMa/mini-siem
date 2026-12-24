"""Detecta patrones de inyección SQL en las URL."""

import re
from urllib.parse import unquote_plus

from mini_siem.domain.models import Alert, Event, EventType, Severity

_PATTERNS = {
    "UNION SELECT": re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    "condición siempre verdadera": re.compile(
        r"\b(?:or|and)\s+(['\"]?)(\w+)\1\s*=\s*\1\2\b", re.I
    ),
    "consulta apilada": re.compile(r";\s*(?:drop|delete|insert|update|alter)\s", re.I),
    "retardo de tiempo": re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(|\bwaitfor\s+delay\b", re.I),
    "lectura del esquema": re.compile(r"\binformation_schema\b", re.I),
}


class SqlInjectionRule:
    """Alerta por cada petición sospechosa. No demuestra que el ataque funcionara."""

    def process(self, event: Event) -> Alert | None:
        if event.type is not EventType.WEB_REQUEST or event.path is None:
            return None
        # Se decodifica dos veces porque la doble codificación es una evasión habitual.
        path = unquote_plus(unquote_plus(event.path))
        for name, pattern in _PATTERNS.items():
            if pattern.search(path):
                return Alert(
                    event.timestamp, "inyeccion_sql", Severity.HIGH, event.source_ip,
                    "T1190", "Exploit Public-Facing Application",
                    f"Patrón '{name}' en {path[:120]} (HTTP {event.status})",
                )
        return None
