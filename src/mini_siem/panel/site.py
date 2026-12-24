"""Crea el panel como sitio estático y permite verlo en este equipo."""

import json
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_ASSETS = Path(__file__).parent / "assets"


def write_site(report: dict, directory: Path) -> None:
    """Copia la página y guarda los datos en `directory`."""
    directory.mkdir(parents=True, exist_ok=True)
    for asset in _ASSETS.iterdir():
        (directory / asset.name).write_bytes(asset.read_bytes())
    data = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    (directory / "datos.json").write_text(data, encoding="utf-8")


def serve(directory: Path, port: int) -> None:
    """Sirve el panel solo en este equipo (127.0.0.1), nunca en la red."""
    handler = partial(SimpleHTTPRequestHandler, directory=str(directory))
    with ThreadingHTTPServer(("127.0.0.1", port), handler) as server:
        print(f"Panel en http://127.0.0.1:{port} (Ctrl+C para salir)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
