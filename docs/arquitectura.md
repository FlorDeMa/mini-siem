# Arquitectura

```text
archivo .log -> parsers -> Event -> detection -> Alert -> cli
                  ^
simulator --------+  (crea archivos .log ficticios)
```

| Carpeta | Responsabilidad |
|---|---|
| `domain/` | Define `Event` y `Alert`. No depende de nada más. |
| `parsers/` | Traduce cada formato de registro a `Event`. |
| `detection/` | Reglas que reciben un `Event` y pueden devolver un `Alert`. |
| `simulator/` | Genera registros de prueba. |
| `cli.py` | Une las piezas y muestra el resultado. |

Las reglas no saben de qué archivo viene un evento, y los lectores no saben qué es un
ataque. Así se añade una fuente o una regla sin tocar las demás.

## Decisiones

- **Ventana deslizante:** se guardan los fallos recientes de cada IP y se descartan los
  que tienen más de 5 minutos. Detecta ráfagas sin castigar errores sueltos.
- **Una alerta por serie:** evita la fatiga de alertas en fuerza bruta y escaneos.
- **Puertos distintos, no conexiones:** repetir el mismo puerto suele ser un servicio mal
  configurado; probar muchos distintos indica un escaneo.
- **Horario en hora local:** los servidores suelen registrar en UTC. Sin convertir la
  hora, un acceso de las 18:00 en Lima parecería hecho a las 23:00.
- **El registro no es de confianza:** el atacante controla el usuario y la URL. Se
  valida la IP, se limita la longitud de línea y se eliminan los caracteres de control
  antes de mostrar texto en la terminal.
- **Sin dependencias:** reduce el riesgo en la cadena de suministro.

## Añadir una regla

1. Crea una clase en `detection/` con `process(self, event) -> Alert | None`.
2. Añádela a la lista de reglas de `cli.py`.
3. Prueba un caso que deba alertar y otro que no.
