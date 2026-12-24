"""Prepara los datos del panel: agrupa las alertas en casos, uno por IP."""

from collections import defaultdict
from datetime import datetime, timedelta, tzinfo

from mini_siem.domain.models import Alert, Event, EventType, Severity

MAX_LINES = 100
MAX_ALERT_STEPS = 20
MAX_LINE_LENGTH = 500
_CONTEXT = timedelta(minutes=10)
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
_LOGIN = {EventType.LOGIN_FAILED, EventType.LOGIN_SUCCESS}

# Por regla: título, qué pasó, tareas y qué eventos sirven de prueba.
_RULES = {
    "acceso_tras_fuerza_bruta": (
        "Entraron en la cuenta {user}",
        "Fallaron la contraseña varias veces seguidas y al final entraron.",
        ("Cerrar la sesión", "Cambiar la contraseña", "Revisar qué se hizo desde la cuenta"),
        _LOGIN,
    ),
    "fuerza_bruta": (
        "Intentaron entrar en la cuenta {user}",
        "Fallaron la contraseña muchas veces en poco tiempo. No consta que entraran.",
        ("Bloquear la IP", "Permitir el acceso solo con clave SSH"),
        _LOGIN,
    ),
    "password_spraying": (
        "Probaron muchas cuentas",
        "Intentaron entrar en varias cuentas distintas, una tras otra.",
        ("Bloquear la IP", "Comprobar que esas cuentas no usen una contraseña común"),
        _LOGIN,
    ),
    "inyeccion_sql": (
        "Intento de inyección SQL",
        "Enviaron código SQL en la dirección de una página web. "
        "El registro no dice si funcionó.",
        ("Revisar que la página use consultas parametrizadas", "Buscar errores en la base de datos"),
        {EventType.WEB_REQUEST},
    ),
    "escaneo_de_puertos": (
        "Escanearon los puertos",
        "Probaron un puerto tras otro para ver cuáles respondían. "
        "El cortafuegos bloqueó estos intentos.",
        ("Dejar abiertos solo los puertos necesarios", "Vigilar esta IP"),
        {EventType.CONNECTION_BLOCKED},
    ),
    "acceso_fuera_de_horario": (
        "{user} entró fuera de horario",
        "El acceso fue correcto, pero llegó cuando nadie suele trabajar.",
        ("Preguntar a la persona si fue ella", "Si no fue ella, cerrar la sesión y cambiar la contraseña"),
        _LOGIN,
    ),
}


def _short(text: str, length: int) -> str:
    return text if len(text) <= length else text[: length - 1] + "…"


def _local(moment: datetime, zone: tzinfo | None) -> str:
    """Hora del servidor, sin zona: el panel la muestra igual en cualquier navegador."""
    return moment.astimezone(zone).replace(tzinfo=None, microsecond=0).isoformat()


def _build_steps(alerts: list[Alert], evidence: list[Event], zone: tzinfo | None) -> list[dict]:
    """Cuenta el ataque en orden: cuándo empezó, qué alertas saltaron y cuándo acabó."""
    steps = [
        {
            "time": _local(alert.timestamp, zone),
            "text": alert.description,
            "severity": alert.severity.name.lower(),
            "technique": {"id": alert.technique_id, "name": alert.technique_name},
        }
        for alert in alerts[:MAX_ALERT_STEPS]
    ]
    first, last = evidence[0].timestamp, evidence[-1].timestamp
    if first < alerts[0].timestamp:
        steps.insert(0, {"time": _local(first, zone), "text": "Empieza la actividad"})
    if last > alerts[-1].timestamp:
        steps.append({"time": _local(last, zone), "text": "Última actividad"})
    return steps


def _build_case(ip: str, alerts: list[Alert], events: list[Event], zone: tzinfo | None) -> dict:
    main = min(alerts, key=lambda alert: _SEVERITY_ORDER.index(alert.severity))
    title, what, tasks, _ = _RULES[main.rule]
    types = set().union(*(_RULES[alert.rule][3] for alert in alerts))
    evidence = [
        event for event in events
        if event.type in types
        and any(abs(event.timestamp - alert.timestamp) <= _CONTEXT for alert in alerts)
    ]
    user = next((e.user for e in evidence if e.timestamp == main.timestamp and e.user), "")
    return {
        "time": _local(main.timestamp, zone),
        "severity": main.severity.name.lower(),
        "ip": ip,
        "rule": main.rule,
        "title": title.format(user=_short(user, 60)),
        "what": what,
        "tasks": list(tasks),
        "steps": _build_steps(alerts, evidence, zone),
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
