"""Prepara los datos del panel: agrupa las alertas en casos, uno por IP."""

from collections import defaultdict
from datetime import datetime, timedelta, tzinfo

from mini_siem.domain.models import Alert, Event, EventType, Severity

MAX_LINES = 100
MAX_LINE_LENGTH = 500
_CONTEXT = timedelta(minutes=10)
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
_LOGIN = {EventType.LOGIN_FAILED, EventType.LOGIN_SUCCESS}

# Por regla: título, qué pasó, qué hacer y qué eventos sirven de prueba.
_RULES = {
    "acceso_tras_fuerza_bruta": (
        "Entraron en la cuenta {user}",
        "Desde {ip} fallaron la contraseña varias veces seguidas y al final entraron como {user}.",
        "Cierra la sesión, cambia la contraseña y revisa qué se hizo desde la cuenta.",
        _LOGIN,
    ),
    "fuerza_bruta": (
        "Intentaron entrar en la cuenta {user}",
        "Desde {ip} fallaron la contraseña muchas veces en poco tiempo.",
        "Bloquea la IP y permite el acceso solo con clave SSH.",
        _LOGIN,
    ),
    "password_spraying": (
        "Probaron muchas cuentas",
        "Desde {ip} intentaron entrar en varias cuentas distintas, una tras otra.",
        "Bloquea la IP y comprueba que ninguna de esas cuentas use una contraseña común.",
        _LOGIN,
    ),
    "inyeccion_sql": (
        "Intento de inyección SQL",
        "Desde {ip} enviaron código SQL en la dirección de una página web. "
        "El registro no dice si funcionó.",
        "Revisa que esa página use consultas parametrizadas y busca errores en la base de datos.",
        {EventType.WEB_REQUEST},
    ),
    "escaneo_de_puertos": (
        "Escanearon los puertos",
        "Desde {ip} probaron un puerto tras otro para ver cuáles respondían. "
        "El cortafuegos bloqueó estos intentos.",
        "Comprueba que solo estén abiertos los puertos necesarios y vigila esta IP.",
        {EventType.CONNECTION_BLOCKED},
    ),
    "acceso_fuera_de_horario": (
        "{user} entró fuera de horario",
        "El acceso llegó desde {ip} cuando nadie suele trabajar.",
        "Pregunta a la persona si fue ella. Si no, cierra la sesión y cambia la contraseña.",
        _LOGIN,
    ),
}


def _short(text: str, length: int) -> str:
    return text if len(text) <= length else text[: length - 1] + "…"


def _build_case(ip: str, alerts: list[Alert], events: list[Event], zone: tzinfo | None) -> dict:
    main = min(alerts, key=lambda alert: _SEVERITY_ORDER.index(alert.severity))
    title, what, advice, _ = _RULES[main.rule]
    types = set().union(*(_RULES[alert.rule][3] for alert in alerts))
    evidence = [
        event for event in events
        if event.type in types
        and any(abs(event.timestamp - alert.timestamp) <= _CONTEXT for alert in alerts)
    ]
    user = next((e.user for e in evidence if e.timestamp == main.timestamp and e.user), "")
    values = {"ip": ip, "user": _short(user, 60)}
    techniques = {alert.technique_id: alert.technique_name for alert in alerts}
    return {
        # Hora del servidor, sin zona: el panel la muestra igual en cualquier navegador.
        "time": main.timestamp.astimezone(zone).replace(tzinfo=None).isoformat(),
        "severity": main.severity.name.lower(),
        "title": title.format(**values),
        "what": what.format(**values),
        "advice": advice,
        "techniques": [{"id": key, "name": name} for key, name in techniques.items()],
        "log": [
            {"line": _short(event.raw, MAX_LINE_LENGTH), "entered": event.type is EventType.LOGIN_SUCCESS}
            for event in evidence[:MAX_LINES]
        ],
        "truncated": len(evidence) > MAX_LINES,
    }


def build_report(
    events: list[Event], alerts: list[Alert], zone: tzinfo | None, simulated: bool
) -> dict:
    """Devuelve datos listos para JSON. Los eventos deben estar en orden cronológico."""
    if not events:
        raise ValueError("no hay eventos reconocibles en los archivos")

    def day(moment: datetime) -> str:
        return moment.astimezone(zone).date().isoformat()

    alerts_by_ip: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        alerts_by_ip[alert.source_ip].append(alert)
    events_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source_ip in alerts_by_ip:
            events_by_ip[event.source_ip].append(event)

    cases = [
        _build_case(ip, ip_alerts, events_by_ip[ip], zone)
        for ip, ip_alerts in alerts_by_ip.items()
    ]
    order = [severity.name.lower() for severity in _SEVERITY_ORDER]
    cases.sort(key=lambda case: (order.index(case["severity"]), case["time"]))
    return {
        "simulated": simulated,
        "firstDay": day(events[0].timestamp),
        "lastDay": day(events[-1].timestamp),
        "cases": cases,
    }
