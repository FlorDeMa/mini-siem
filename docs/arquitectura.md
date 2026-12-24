# Arquitectura

```text
archivo .log -> parsers -> Event -> detection -> Alert -+-> cli   (terminal)
     ^                                                  +-> panel (web)
     |
simulator (crea archivos .log ficticios)
```

| Carpeta | Responsabilidad |
|---|---|
| `domain/` | Define `Event` y `Alert`. No depende de nada más. |
| `parsers/` | Traduce cada formato de registro a `Event`. |
| `detection/` | Reglas que reciben un `Event` y pueden devolver un `Alert`. |
| `simulator/` | Genera registros de prueba. |
| `panel/` | Agrupa las alertas en casos y crea el sitio web estático. |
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
- **Panel estático:** Python genera HTML, CSS, JavaScript y un JSON. Al publicarlo no hay
  servidor propio, base de datos ni contraseñas que atacar.
- **Publicación automática:** al actualizar `main`, GitHub Actions ejecuta las pruebas,
  crea la demo con datos simulados y la publica en GitHub Pages. Si una prueba falla, no se
  publica. Solo ese paso tiene permiso para escribir en Pages.
- **Trabajo en el navegador:** el estado y las tareas de cada aviso se guardan en
  `localStorage`. No salen del equipo ni se comparten con otras personas.
- **Menú por estado:** separa lo pendiente de lo ya resuelto, que es el orden en que se
  trabaja una cola de avisos. La lista y el detalle comparten pantalla para no perder el
  contexto al pasar de un aviso a otro.
- **La prueba es el registro:** cada caso muestra sus líneas originales, para poder
  comprobar la alerta sin fiarse solo del resumen.
- **Protección contra XSS:** un atacante puede escribir HTML en el nombre de usuario. El
  panel lo inserta siempre como texto, y una Content Security Policy solo permite los
  archivos del propio sitio.
- **Letra propia:** Instrument Sans está dentro del proyecto, con su licencia abierta (SIL
  OFL 1.1). Cargarla desde Google obligaría a relajar la CSP y le daría la IP de cada
  visitante.
- **Sin dependencias:** reduce el riesgo en la cadena de suministro.

## Añadir una regla

1. Crea una clase en `detection/` con `process(self, event) -> Alert | None`.
2. Añádela a la lista de reglas de `cli.py`.
3. Añade su texto en `panel/report.py`.
4. Prueba un caso que deba alertar y otro que no.
