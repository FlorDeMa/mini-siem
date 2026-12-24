"""Detecta accesos correctos fuera del horario de trabajo."""

from datetime import date, tzinfo

from mini_siem.domain.models import Alert, Event, EventType, Severity


class OffHoursRule:
    """El horario va de `start` (incluida) a `end` (excluida) y puede cruzar medianoche.

    Los servidores suelen registrar en UTC, así que la hora se convierte a `timezone`.
    Con None se usa la zona horaria del equipo.
    """

    def __init__(self, start: int = 7, end: int = 20, timezone: tzinfo | None = None) -> None:
        if not (0 <= start <= 23 and 0 <= end <= 24) or start == end:
            raise ValueError("horario no válido")
        self._start = start
        self._end = end
        self._timezone = timezone
        self._alerted: set[tuple[str, str | None, date]] = set()

    def _is_working_hour(self, hour: int) -> bool:
        if self._start < self._end:
            return self._start <= hour < self._end
        return hour >= self._start or hour < self._end

    def process(self, event: Event) -> Alert | None:
        if event.type is not EventType.LOGIN_SUCCESS:
            return None
        local_time = event.timestamp.astimezone(self._timezone)
        if self._is_working_hour(local_time.hour):
            return None
        # Una alerta al día por IP y usuario, para no repetir el aviso.
        key = (event.source_ip, event.user, local_time.date())
        if key in self._alerted:
            return None
        self._alerted.add(key)
        return Alert(
            event.timestamp, "acceso_fuera_de_horario", Severity.MEDIUM, event.source_ip,
            "T1078", "Valid Accounts",
            f"Acceso de «{event.user}» a las {local_time:%H:%M} (UTC{local_time:%z})",
        )
