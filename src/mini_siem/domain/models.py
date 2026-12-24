"""Modelos comunes. No dependen de ningún otro módulo del proyecto."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class EventType(Enum):
    LOGIN_FAILED = "login_failed"
    LOGIN_SUCCESS = "login_success"
    WEB_REQUEST = "web_request"
    CONNECTION_BLOCKED = "connection_blocked"


class Severity(Enum):
    LOW = "BAJA"
    MEDIUM = "MEDIA"
    HIGH = "ALTA"
    CRITICAL = "CRÍTICA"


@dataclass(frozen=True)
class Event:
    """Un hecho del registro, ya en un formato común a todas las fuentes."""

    timestamp: datetime
    type: EventType
    source_ip: str
    user: str | None = None
    path: str | None = None
    status: int | None = None
    port: int | None = None
    raw: str = ""  # línea original, sirve de prueba


@dataclass(frozen=True)
class Alert:
    """Un posible ataque, clasificado con una técnica de MITRE ATT&CK."""

    timestamp: datetime
    rule: str
    severity: Severity
    source_ip: str
    technique_id: str
    technique_name: str
    description: str
