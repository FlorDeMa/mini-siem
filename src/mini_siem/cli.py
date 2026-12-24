"""Interfaz de línea de comandos: conecta el lector, las reglas y la salida."""

import argparse
import sys
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path

from mini_siem.detection.brute_force import BruteForceRule
from mini_siem.detection.engine import analyze
from mini_siem.detection.off_hours import OffHoursRule
from mini_siem.detection.port_scan import PortScanRule
from mini_siem.detection.sql_injection import SqlInjectionRule
from mini_siem.domain.models import Alert
from mini_siem.panel.report import build_report
from mini_siem.panel.site import serve, write_site
from mini_siem.parsers.reader import ReadResult, read_files
from mini_siem.simulator.generator import write_logs


def _safe(text: str) -> str:
    """Quita caracteres de control: un registro podría traer órdenes para la terminal."""
    return "".join(char if char.isprintable() else "?" for char in text)


def _schedule(value: str) -> tuple[int, int]:
    try:
        start, end = (int(part) for part in value.split("-"))
        OffHoursRule(start, end)
    except ValueError:
        raise argparse.ArgumentTypeError("usa el formato INICIO-FIN, por ejemplo 7-20") from None
    return start, end


def _utc_offset(value: str) -> timezone:
    try:
        return timezone(timedelta(hours=float(value)))
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError("usa las horas de diferencia, por ejemplo -5") from None


def _detect(
    paths: list[Path], schedule: tuple[int, int], zone: tzinfo | None
) -> tuple[ReadResult, list[Alert]]:
    result = read_files(paths)
    rules = [
        BruteForceRule(), SqlInjectionRule(), PortScanRule(), OffHoursRule(*schedule, zone),
    ]
    return result, analyze(result.events, rules)


def _simulate(directory: Path) -> tuple[list[Path], tzinfo | None]:
    # El día de ayer completo, para no simular fechas futuras.
    yesterday = datetime.now().astimezone() - timedelta(days=1)
    start = yesterday.replace(hour=0, minute=0, second=0, microsecond=0)
    return write_logs(directory, start), start.tzinfo


def _print_report(paths: list[Path], schedule: tuple[int, int], zone: tzinfo | None) -> None:
    result, alerts = _detect(paths, schedule, zone)
    print(f"Eventos: {len(result.events)} | Líneas ignoradas: {result.ignored_lines} "
          f"| Alertas: {len(alerts)}\n")
    for alert in alerts:
        print(f"[{alert.severity.value}] {alert.timestamp:%Y-%m-%d %H:%M:%S %z} {alert.source_ip}")
        print(f"  {_safe(alert.description)}")
        print(f"  MITRE ATT&CK: {alert.technique_id} {alert.technique_name}\n")


def _create_panel(args: argparse.Namespace) -> None:
    paths, zone = args.archivos, args.utc
    simulated = not paths
    if simulated:
        paths, zone = _simulate(Path("data"))
    result, alerts = _detect(paths, args.horario, zone)
    write_site(build_report(result.events, alerts, args.horario, zone, simulated), args.salida)
    print(f"Panel creado en {args.salida}")
    if not simulated:
        print("Contiene datos de tus registros: no lo publiques en internet.")
    if args.servir:
        serve(args.salida, args.puerto)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mini_siem", description="Mini-SIEM educativo")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="simula ataques y los analiza")
    demo.add_argument("--dir", type=Path, default=Path("data"), help="carpeta de salida")
    analyze_command = commands.add_parser("analizar", help="analiza archivos de registro")
    analyze_command.add_argument("archivos", type=Path, nargs="+")
    panel = commands.add_parser("panel", help="crea el panel web")
    panel.add_argument("archivos", type=Path, nargs="*", help="sin archivos, usa la demo")
    panel.add_argument("--salida", type=Path, default=Path("site"), help="carpeta de salida")
    panel.add_argument("--servir", action="store_true", help="abre el panel en este equipo")
    panel.add_argument("--puerto", type=int, default=8000)
    for command in (analyze_command, panel):
        command.add_argument(
            "--horario", type=_schedule, default=(7, 20), metavar="INICIO-FIN",
            help="horario laboral (por defecto, 7-20)",
        )
        command.add_argument(
            "--utc", type=_utc_offset, metavar="HORAS",
            help="zona horaria, por ejemplo -5 (por defecto, la del equipo)",
        )
    args = parser.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        if args.command == "demo":
            paths, zone = _simulate(args.dir)
            _print_report(paths, (7, 20), zone)
        elif args.command == "panel":
            _create_panel(args)
        else:
            _print_report(args.archivos, args.horario, args.utc)
    except OSError as error:
        print(f"Error de archivo: {error}", file=sys.stderr)
        return 1
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0
