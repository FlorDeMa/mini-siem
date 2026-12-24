# Mini-SIEM

Herramienta educativa que analiza registros, detecta ataques y genera alertas
clasificadas con [MITRE ATT&CK](https://attack.mitre.org/). Usa solo la biblioteca
estándar de Python, sin dependencias externas.

**[Ver la demo](https://flordema.github.io/mini-siem/)**, con datos simulados.

![Panel web con el menú por estado, la lista de avisos y el detalle del más grave](docs/panel.jpg)

## Qué detecta

| Ataque | Cómo | Técnica |
|---|---|---|
| Fuerza bruta | 5 fallos de una IP en 5 minutos | T1110.001 |
| Password spraying | Esos fallos afectan a 4 cuentas o más | T1110.003 |
| Acceso tras fuerza bruta | Acceso correcto después de 5 fallos o más | T1078 |
| Inyección SQL | Patrones conocidos en la URL | T1190 |
| Escaneo de puertos | 10 puertos distintos bloqueados a una IP en 1 minuto | T1046 |
| Acceso fuera de horario | Acceso correcto fuera de 7:00-20:00 (configurable) | T1078 |

## Uso (PowerShell, Python 3.13)

```powershell
$env:PYTHONPATH = "src"
python -m mini_siem panel --servir   # abre http://127.0.0.1:8000
python -m mini_siem demo             # las mismas alertas, en la terminal
python -m mini_siem analizar data\ssh_simulado.log data\web_simulado.log data\cortafuegos_simulado.log
python -m mini_siem analizar data\ssh_simulado.log --horario 8-18 --utc -5
python -m unittest discover -s tests -t .
```

`--utc` indica la zona horaria del horario laboral. Sin esa opción se usa la del equipo.

`panel` crea un sitio estático en `site/`. Sin archivos usa datos simulados; con archivos
tuyos, el resultado contiene datos reales y no debe publicarse.

La demo crea registros ficticios en `data/`. No envía tráfico a ningún sistema.

## Limitaciones

- Lee OpenSSH y UFW con fecha ISO 8601, y registros web Common/Combined.
- El escaneo solo se ve en conexiones que UFW bloquea y registra. UFW limita cuántas
  anota, así que un escaneo puede quedar incompleto en el registro.
- El horario laboral es igual todos los días: no distingue fines de semana ni festivos.
- La inyección SQL solo se busca en la URL: el cuerpo de las peticiones no aparece en
  estos registros. Una alerta indica un intento, no que haya funcionado.
- Un ataque lento o repartido entre muchas IP puede no superar el umbral.
- Analiza archivos completos en memoria; todavía no vigila en tiempo real.

## Próximos pasos

- [x] Escaneo de puertos y accesos fuera de horario
- [ ] Almacenamiento de alertas
- [x] Panel web
- [x] Publicar la demo en la web
- [ ] Informe en PDF

## Documentación

- [Arquitectura](docs/arquitectura.md)
- [Flujo de trabajo con Git](docs/flujo-de-trabajo.md)
- [Seguridad](SECURITY.md)
