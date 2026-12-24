# Flujo de trabajo con Git

## Ramas

| Rama | Para qué |
|---|---|
| `main` | Versiones estables, marcadas con una etiqueta (`v0.1.0`) |
| `develop` | Integra el trabajo terminado |
| `feature/...`, `docs/...`, `chore/...` | Una tarea concreta |

## Una tarea, paso a paso

```powershell
git switch develop
git switch -c feature/escaneo-de-puertos
# ...editar y probar...
git status
git diff
git add src/mini_siem/detection/port_scan.py tests/test_detection.py
git commit -m "feat(detection): detectar escaneo de puertos"
git switch develop
git merge --no-ff feature/escaneo-de-puertos
```

`--no-ff` conserva en el historial qué commits formaron cada tarea.

## Commits

Formato: `tipo(ámbito): descripción`. Un commit contiene un solo cambio lógico.

| Tipo | Uso |
|---|---|
| `feat` | Función nueva |
| `fix` | Corrección |
| `docs` | Documentación |
| `test` | Pruebas |
| `refactor` | Reorganizar sin cambiar el comportamiento |
| `chore`, `ci`, `build` | Mantenimiento y automatización |

## Controles locales

Tras clonar el repositorio hay que activarlos una vez:

```powershell
git config --local core.hooksPath .githooks
```

- `pre-commit` bloquea commits directos en `main` y `develop`, y posibles secretos.
- `commit-msg` exige el formato anterior y rechaza coautores.

Son una ayuda, no una garantía: se pueden saltar y solo reconocen patrones conocidos.
Si un secreto llega a publicarse, hay que revocarlo; borrarlo del código no basta.
