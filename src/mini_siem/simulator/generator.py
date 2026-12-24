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
SCAN_IP = "203.0.113.99"
OFF_HOURS_IP = "198.51.100.88"
_USERS = ("ana", "luis", "marta", "diego")
_PATHS = ("/", "/productos", "/contacto", "/buscar?q=union+europea", "/login")
_SQLI = ("1' OR '1'='1", "1 UNION SELECT usuario,clave FROM usuarios", "1; DROP TABLE pedidos")
_SCANNED_PORTS = (21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 3306, 3389, 8080)
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _ssh(time: datetime, result: str, user: str, ip: str) -> str:
    return (
        f"{time.isoformat()} servidor sshd[1200]: "
        f"{result} password for {user} from {ip} port 50022 ssh2"
    )


def _web(time: datetime, ip: str, path: str, status: int) -> str:
    stamp = f"{time.day:02}/{_MONTHS[time.month - 1]}/{time:%Y:%H:%M:%S %z}"
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 512 "-" "Mozilla/5.0"'


def _firewall(time: datetime, ip: str, port: int) -> str:
    return (
        f"{time.isoformat()} servidor kernel: [UFW BLOCK] IN=eth0 OUT= SRC={ip} "
        f"DST=192.0.2.1 LEN=44 PROTO=TCP SPT=50022 DPT={port} WINDOW=1024 SYN"
    )


def generate(start: datetime, seed: int = 7) -> dict[str, list[str]]:
    """Devuelve las líneas de cada archivo, con actividad normal y ataques.

    Simula un día completo a partir de `start`, que debe ser medianoche.
    """
    rng = random.Random(seed)
    ssh: list[tuple[datetime, str]] = []
    web: list[tuple[datetime, str]] = []
    firewall: list[tuple[datetime, str]] = []

    for _ in range(60):
        time = start + timedelta(seconds=rng.randrange(8 * 3600, 19 * 3600))
        ssh.append((time, _ssh(time, "Accepted", rng.choice(_USERS), f"192.0.2.{rng.randint(10, 40)}")))
    for _ in range(600):
        # Más visitas a media tarde y pocas de madrugada.
        time = start + timedelta(seconds=int(rng.triangular(0, 86399, 15 * 3600)))
        web.append((time, _web(time, f"192.0.2.{rng.randint(10, 40)}", rng.choice(_PATHS), 200)))
    for _ in range(60):
        time = start + timedelta(seconds=rng.randrange(86400))
        ip = f"192.0.2.{rng.randint(10, 40)}"
        firewall.append((time, _firewall(time, ip, rng.choice((22, 80, 443, 3389)))))

    # Ataque 1: muchos intentos contra una cuenta, y al final entra.
    for attempt in range(12):
        time = start + timedelta(hours=14, minutes=10, seconds=attempt * 5)
        ssh.append((time, _ssh(time, "Failed", "root", BRUTE_FORCE_IP)))
    time = start + timedelta(hours=14, minutes=11, seconds=10)
    ssh.append((time, _ssh(time, "Accepted", "root", BRUTE_FORCE_IP)))

    # Ataque 2: pocos intentos contra muchas cuentas.
    for index in range(8):
        time = start + timedelta(hours=9, minutes=25, seconds=index * 10)
        ssh.append((time, _ssh(time, "Failed", f"empleado{index}", SPRAYING_IP)))

    # Ataque 3: inyección SQL.
    for index, payload in enumerate(_SQLI):
        time = start + timedelta(hours=18, minutes=40, seconds=index * 4)
        web.append((time, _web(time, SQLI_IP, f"/producto?id={quote(payload)}", 500)))

    # Ataque 4: escaneo de puertos.
    for index, port in enumerate(_SCANNED_PORTS):
        time = start + timedelta(hours=2, minutes=40, seconds=index)
        firewall.append((time, _firewall(time, SCAN_IP, port)))

    # Ataque 5: acceso de madrugada con una cuenta válida.
    time = start.replace(hour=3, minute=12)
    ssh.append((time, _ssh(time, "Accepted", "marta", OFF_HOURS_IP)))

    sources = {"ssh": ssh, "web": web, "cortafuegos": firewall}
    return {
        f"{name}_simulado.log": [line for _, line in sorted(entries)]
        for name, entries in sources.items()
    }


def write_logs(directory: Path, start: datetime, seed: int = 7) -> list[Path]:
    """Escribe los registros simulados y devuelve sus rutas."""
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, lines in generate(start, seed).items():
        path = directory / name
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths.append(path)
    return paths
