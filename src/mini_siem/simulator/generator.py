"""Genera registros ficticios. No envía tráfico: solo escribe texto.

Las IP externas son de los rangos reservados para documentación (RFC 5737).
"""

import random
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

BRUTE_FORCE_IP = "203.0.113.50"
SPRAYING_IP = "203.0.113.77"
SQLI_IP = "198.51.100.23"
_USERS = ("ana", "luis", "marta", "diego")
_PATHS = ("/", "/productos", "/contacto", "/buscar?q=union+europea", "/login")
_SQLI = ("1' OR '1'='1", "1 UNION SELECT usuario,clave FROM usuarios", "1; DROP TABLE pedidos")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _ssh(time: datetime, result: str, user: str, ip: str) -> str:
    return (
        f"{time.isoformat()} servidor sshd[1200]: "
        f"{result} password for {user} from {ip} port 50022 ssh2"
    )


def _web(time: datetime, ip: str, path: str, status: int) -> str:
    stamp = f"{time.day:02}/{_MONTHS[time.month - 1]}/{time:%Y:%H:%M:%S %z}"
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "Mozilla/5.0"'


def generate(start: datetime, seed: int = 7) -> tuple[list[str], list[str]]:
    """Devuelve (líneas SSH, líneas web) con actividad normal y tres ataques."""
    rng = random.Random(seed)
    ssh: list[tuple[datetime, str]] = []
    web: list[tuple[datetime, str]] = []

    for _ in range(40):
        time = start + timedelta(seconds=rng.randrange(3600))
        ssh.append((time, _ssh(time, "Accepted", rng.choice(_USERS), f"192.0.2.{rng.randint(10, 40)}")))
    for _ in range(150):
        time = start + timedelta(seconds=rng.randrange(3600))
        web.append((time, _web(time, f"192.0.2.{rng.randint(10, 40)}", rng.choice(_PATHS), 200)))

    # Ataque 1: muchos intentos contra una cuenta, y al final entra.
    for attempt in range(12):
        time = start + timedelta(minutes=10, seconds=attempt * 5)
        ssh.append((time, _ssh(time, "Failed", "root", BRUTE_FORCE_IP)))
    time = start + timedelta(minutes=11, seconds=10)
    ssh.append((time, _ssh(time, "Accepted", "root", BRUTE_FORCE_IP)))

    # Ataque 2: pocos intentos contra muchas cuentas.
    for index in range(8):
        time = start + timedelta(minutes=25, seconds=index * 10)
        ssh.append((time, _ssh(time, "Failed", f"empleado{index}", SPRAYING_IP)))

    # Ataque 3: inyección SQL.
    for index, payload in enumerate(_SQLI):
        time = start + timedelta(minutes=40, seconds=index * 4)
        web.append((time, _web(time, SQLI_IP, f"/producto?id={quote(payload)}", 500)))

    return [line for _, line in sorted(ssh)], [line for _, line in sorted(web)]


def write_logs(directory: Path, start: datetime, seed: int = 7) -> list[Path]:
    """Escribe los registros simulados y devuelve sus rutas."""
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, lines in zip(("ssh_simulado.log", "web_simulado.log"), generate(start, seed)):
        path = directory / name
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths.append(path)
    return paths
