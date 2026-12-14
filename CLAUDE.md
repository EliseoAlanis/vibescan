# ciber: escáner defensivo de seguridad web

`vibescan` (en `scanner/`) es una CLI en Python que revisa la seguridad de apps web, sobre todo
apps vibecodeadas, y genera un reporte en español con cómo arreglar cada hallazgo. Es defensiva:
solo apunta a objetivos autorizados.

## Reglas de alcance

- La allowlist es `scanner/targets.yaml` y la aplica el código (`vibescan/allowlist.py`).
  `scan` se niega a correr contra cualquier host que no esté ahí.
- **lab:** `localhost`, `127.0.0.1` y `::1` (siempre permitidos). Apps en Docker publicadas solo en
  127.0.0.1: OWASP Juice Shop, crAPI, VAmPI, DVWA, WebGoat, los benchmarks de XBOW y apps
  vibecodeadas propias con fallas plantadas.
- **sitio-de-prueba:** sitios públicos cuyos dueños permiten escanearlos, con la fuente del
  permiso. Solo chequeos pasivos y pocos pedidos, salvo que el dueño publique una política que
  permita pruebas activas: `permiso_activo` con su URL y la fecha de revisión (detalle en
  `scanner/lab/README.md`), con los mismos topes y sin `--ataque` ni Fase 3. Por ahora no hay
  ninguno cargado: los revisados y el motivo están en `scanner/lab/README.md`.
- **autorizado:** autorización escrita del dueño, con la evidencia en `scanner/autorizaciones/`
  (fuera de git: datos personales). Con chequeos activos exige además el token de `init`
  publicado por el dueño. Por ahora no hay ninguno.
- Nada de escanear terceros sin permiso ni de contactarlos. No agregues un host a `targets.yaml`
  sin una fuente de permiso verificable, ni aflojes `allowlist.py` para que algo pase.
- Los chequeos activos corren solo contra lab, contra autorizados con `chequeos: activo` o contra
  un sitio-de-prueba con `permiso_activo`.
- Los secretos siempre van enmascarados: nunca se usan, validan ni guardan completos.
- Los repos de terceros (apps de prueba) se clonan solo con `vibescan guard`, se corren en Docker
  con puertos en 127.0.0.1 y sin conexión al backend real de su dueño. No se abren con agentes ni
  editores antes de revisar sus configs (`.claude/`, `.cursor/`, `.vscode/`, `CLAUDE.md`).


## Comandos

Python se invoca con `py`, no con `python`. Desde `scanner/`:

```powershell
py -m pip install -r requirements.txt
py -m pytest -q
py -m vibescan scan localhost:3000
py -m vibescan init <dominio>
py -m vibescan guard https://github.com/<dueño>/<repo>
py -m vibescan herramientas preparar
py -m vibescan scan localhost:3000 --herramientas nuclei,zap
docker compose -f lab/docker-compose.yml up -d juice-shop
```

`scan` contra un sitio de prueba de `targets.yaml` necesita a veces `--scheme http`: ver
`scanner/lab/README.md`.

## Commits

- Los mensajes van en español, sin `Co-Authored-By: Claude` ni ninguna mención o firma de Claude o
  Anthropic (tampoco en PRs).
- Se trabaja directo en `main`. El remote es privado por ahora (`EliseoAlanis/vibescan`) y CI corre
  `pytest` en cada push.
- Nada que nombre fallas de repos ajenos: en git van con alias, y el detalle queda en
  `scanner/lab/corpus-privado.md`.

## Estructura

- `scanner/`: el paquete `vibescan`, `tests/`, `targets.yaml`, `lab/` (docker-compose y tabla de
  apps y sitios), `autorizaciones/` (evidencia, fuera de git) y `examples/` (reporte de ejemplo
  contra el fixture local).
- `README.md` (raíz): presentación, demo, métricas medidas y decisiones de seguridad.

## Fases

1. Hecha: chequeos pasivos (solo GET y TLS), secretos enmascarados y reporte en español.
2. Hecha: ZAP baseline + plantillas de exposición de Nuclei en Docker, con salida solo por un
   proxy con alcance; full scan de ZAP (`--ataque`) solo contra el lab.
3. Hecha: pruebas con usuarios de prueba en solo lectura: RLS e IDOR de Supabase y reglas de
   Firestore (Firebase solo contra el emulador).
4. Liviana hecha: un LLM que prioriza los hallazgos y redacta el reporte, sin atacar nada.

Orden actual: las Fases 1, 2, 3 y 4 liviana ya están hechas. Lo que sigue sale de las mediciones
(roadmap del `README.md` de la raíz).
Una sesión principal por fase. Las partes independientes que tocan otros archivos (por ejemplo,
el lab) pueden ir en sesiones aparte, con el modelo y el esfuerzo que pidan: comparten esta
carpeta, tocan solo sus archivos, no cambian de rama y no commitean; commitea la sesión principal.
Cada chequeo nuevo declara `mode` (pasivo o activo); ante la duda, activo.
Pedir rutas que un visitante normal no pide (`/.env`, `/.git`) ya cuenta como activo. Las
herramientas externas reciben solo el host autorizado y el límite de ritmo, y sus pedidos van al log.

## Agentes

Usá subagentes cuando hagan falta: búsquedas que recorren muchos archivos (el código, el corpus,
documentación externa), tareas independientes que pueden ir en paralelo (por ejemplo, medir varias
apps del lab) y una revisión del diseño o del código antes de commitear que no arrastre lo que ya
decidiste. Lo chico (una lectura puntual, un cambio en un archivo) se hace directo. Los subagentes
siguen las mismas reglas de alcance: nunca apuntan a hosts fuera de `targets.yaml`.
