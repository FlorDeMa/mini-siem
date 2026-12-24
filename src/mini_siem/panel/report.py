"""Prepara los datos del panel: agrupa las alertas en casos, uno por IP."""

from collections import defaultdict
from datetime import datetime, timedelta, tzinfo

from mini_siem.domain.models import Alert, Event, EventType, Severity

BUCKETS = 144
MAX_EVENTS_PER_CASE = 200
_CONTEXT = timedelta(minutes=10)
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
_LOGIN = {EventType.LOGIN_FAILED, EventType.LOGIN_SUCCESS}

# Por regla: título, qué hacer y qué eventos sirven de evidencia.
_RULES = {
    "acceso_tras_fuerza_bruta": (
        "Contraseña adivinada",
        "Cierra la sesión, cambia la contraseña y revisa qué se hizo desde la cuenta.",
        _LOGIN,
    ),
    "fuerza_bruta": (
        "Fuerza bruta contra una cuenta",
        "Bloquea la IP y permite el acceso solo con clave SSH.",
        _LOGIN,
    ),
    "password_spraying": (
        "Intentos contra muchas cuentas",
        "Bloquea la IP y comprueba que ninguna de esas cuentas use una contraseña común.",
        _LOGIN,
    ),
    "inyeccion_sql": (
        "Inyección SQL en la web",
        "Revisa que esa página use consultas parametrizadas y busca errores en la base de datos.",
        {EventType.WEB_REQUEST},
    ),
    "escaneo_de_puertos": (
        "Escaneo de puertos",
        "Comprueba que solo estén abiertos los puertos necesarios y vigila esta IP.",
        {EventType.CONNECTION_BLOCKED},
    ),
    "acceso_fuera_de_horario": (
        "Acceso fuera de horario",
        "Pregunta a la persona si fue ella. Si no, cierra la sesión y cambia la contraseña.",
        _LOGIN,
    ),
}


def _target(event: Event) -> str:
    """Lo que la IP intentaba alcanzar: un puerto, una cuenta o una página."""
    if event.type is EventType.CONNECTION_BLOCKED:
        return str(event.port)
    return (event.user if event.type in _LOGIN else event.path) or ""


def build_report(
    events: list[Event],
    alerts: list[Alert],
    schedule: tuple[int, int],
    zone: tzinfo | None,
    simulated: bool,
) -> dict:
    """Devuelve datos listos para JSON. Los eventos deben estar en orden cronológico."""
    if not events:
        raise ValueError("no hay eventos reconocibles en los archivos")

    # Los instantes se guardan como segundos desde la medianoche del primer día. Así el
    # panel muestra la hora del servidor y no la del navegador de quien lo visita.
    first = events[0].timestamp.astimezone(zone)
    origin = first.replace(hour=0, minute=0, second=0, microsecond=0)
    days = int((events[-1].timestamp - origin).total_seconds() // 86400) + 1

    def seconds(moment: datetime) -> int:
        return int((moment - origin).total_seconds())

    activity = [0] * BUCKETS
    for event in events:
        activity[seconds(event.timestamp) * BUCKETS // (days * 86400)] += 1

    alerts_by_ip: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        alerts_by_ip[alert.source_ip].append(alert)
    events_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source_ip in alerts_by_ip:
            events_by_ip[event.source_ip].append(event)

    cases = []
    for ip, ip_alerts in alerts_by_ip.items():
        main = min(ip_alerts, key=lambda alert: _SEVERITY_ORDER.index(alert.severity))
        title, advice, _ = _RULES[main.rule]
        types = set().union(*(_RULES[alert.rule][2] for alert in ip_alerts))
        evidence = [
            event for event in events_by_ip[ip]
            if event.type in types
            and any(abs(event.timestamp - alert.timestamp) <= _CONTEXT for alert in ip_alerts)
        ]
        cases.append({
            "ip": ip,
            "title": title,
            "advice": advice,
            "severity": main.severity.name.lower(),
            "summary": main.description,
            "time": seconds(main.timestamp),
            "alerts": [
                {
                    "time": seconds(alert.timestamp),
                    "severity": alert.severity.name.lower(),
                    "description": alert.description,
                    "technique": alert.technique_id,
                    "techniqueName": alert.technique_name,
                }
                for alert in ip_alerts
            ],
            "eventCount": len(evidence),
            "events": [
                {
                    "time": seconds(event.timestamp),
                    "type": event.type.value,
                    "target": _target(event)[:300],
                    "status": event.status,
                }
                for event in evidence[:MAX_EVENTS_PER_CASE]
            ],
        })
    order = [severity.name.lower() for severity in _SEVERITY_ORDER]
    cases.sort(key=lambda case: (order.index(case["severity"]), case["time"]))

    return {
        "simulated": simulated,
        "date": origin.date().isoformat(),
        "days": days,
        "schedule": list(schedule),
        "eventCount": len(events),
        "alertCount": len(alerts),
        "activity": activity,
        "cases": cases,
    }
