"""Interfaz de línea de comandos: conecta el lector, las reglas y la salida."""

import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from mini_siem.detection.brute_force import BruteForceRule
from mini_siem.detection.engine import analyze
from mini_siem.detection.port_scan import PortScanRule
from mini_siem.detection.sql_injection import SqlInjectionRule
from mini_siem.domain.models import Alert
from mini_siem.parsers.reader import read_files
from mini_siem.simulator.generator import write_logs


def _safe(text: str) -> str:
    """Quita caracteres de control: un registro podría traer órdenes para la terminal."""
    return "".join(char if char.isprintable() else "?" for char in text)


def _print_report(paths: list[Path]) -> None:
    result = read_files(paths)
    rules = [BruteForceRule(), SqlInjectionRule(), PortScanRule()]
    alerts: list[Alert] = analyze(result.events, rules)
    print(f"Eventos: {len(result.events)} | Líneas ignoradas: {result.ignored_lines} "
          f"| Alertas: {len(alerts)}\n")
    for alert in alerts:
        print(f"[{alert.severity.value}] {alert.timestamp:%Y-%m-%d %H:%M:%S %z} {alert.source_ip}")
        print(f"  {_safe(alert.description)}")
        print(f"  MITRE ATT&CK: {alert.technique_id} {alert.technique_name}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mini_siem", description="Mini-SIEM educativo")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="simula ataques y los analiza")
    demo.add_argument("--dir", type=Path, default=Path("data"), help="carpeta de salida")
    analyze_command = commands.add_parser("analizar", help="analiza archivos de registro")
    analyze_command.add_argument("archivos", type=Path, nargs="+")
    args = parser.parse_args(argv)

    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        if args.command == "demo":
            # Una hora completa ya pasada, para no simular fechas futuras.
            now = datetime.now(timezone.utc).replace(microsecond=0)
            start = now - timedelta(hours=1)
            paths = write_logs(args.dir, start)
        else:
            paths = args.archivos
        _print_report(paths)
    except OSError as error:
        print(f"Error de archivo: {error}", file=sys.stderr)
        return 1
    return 0
