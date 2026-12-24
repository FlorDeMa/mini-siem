"""Fuerza bruta, password spraying y acceso conseguido tras los intentos."""

from collections import defaultdict, deque
from datetime import datetime, timedelta

from mini_siem.domain.models import Alert, Event, EventType, Severity


class BruteForceRule:
    """Cuenta los fallos de cada IP dentro de una ventana de tiempo deslizante."""

    def __init__(
        self,
        threshold: int = 5,
        spraying_users: int = 4,
        window: timedelta = timedelta(minutes=5),
    ) -> None:
        self._threshold = threshold
        self._spraying_users = spraying_users
        self._window = window
        self._failures: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)
        self._alerted: set[str] = set()

    def process(self, event: Event) -> Alert | None:
        if event.type not in (EventType.LOGIN_FAILED, EventType.LOGIN_SUCCESS):
            return None

        ip = event.source_ip
        failures = self._failures[ip]
        while failures and event.timestamp - failures[0][0] > self._window:
            failures.popleft()
        if not failures:
            self._alerted.discard(ip)

        if event.type is EventType.LOGIN_SUCCESS:
            count = len(failures)
            # Un acceso correcto cierra la serie y libera la memoria de esa IP.
            del self._failures[ip]
            self._alerted.discard(ip)
            if count < self._threshold:
                return None
            return Alert(
                event.timestamp, "acceso_tras_fuerza_bruta", Severity.CRITICAL, ip,
                "T1078", "Valid Accounts",
                f"Acceso correcto como '{event.user}' tras {count} intentos fallidos",
            )

        failures.append((event.timestamp, event.user or ""))
        # Una alerta por serie, para no repetir el mismo aviso en cada intento.
        if len(failures) < self._threshold or ip in self._alerted:
            return None
        self._alerted.add(ip)

        users = {user for _, user in failures}
        if len(users) >= self._spraying_users:
            return Alert(
                event.timestamp, "password_spraying", Severity.HIGH, ip,
                "T1110.003", "Password Spraying",
                f"{len(failures)} fallos contra {len(users)} cuentas distintas",
            )
        return Alert(
            event.timestamp, "fuerza_bruta", Severity.HIGH, ip,
            "T1110.001", "Password Guessing",
            f"{len(failures)} intentos de acceso fallidos en poco tiempo",
        )
