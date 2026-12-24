"""Motor: pasa cada evento por todas las reglas."""

from collections.abc import Iterable
from typing import Protocol

from mini_siem.domain.models import Alert, Event


class Rule(Protocol):
    """Contrato de una regla. Para añadir una nueva basta con cumplirlo."""

    def process(self, event: Event) -> Alert | None: ...


def analyze(events: Iterable[Event], rules: Iterable[Rule]) -> list[Alert]:
    """Analiza eventos en orden cronológico y devuelve las alertas."""
    rules = list(rules)
    alerts = []
    for event in events:
        for rule in rules:
            alert = rule.process(event)
            if alert is not None:
                alerts.append(alert)
    return alerts
