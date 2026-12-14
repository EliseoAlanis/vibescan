# vibescan

[![tests](https://github.com/EliseoAlanis/vibescan/actions/workflows/tests.yml/badge.svg)](https://github.com/EliseoAlanis/vibescan/actions/workflows/tests.yml)
[![secrets](https://github.com/EliseoAlanis/vibescan/actions/workflows/secrets.yml/badge.svg)](https://github.com/EliseoAlanis/vibescan/actions/workflows/secrets.yml)

Escáner defensivo de seguridad web para apps **vibecodeadas** (hechas con Lovable, Bolt, Cursor y
similares), con un reporte en español que explica cada hallazgo y cómo arreglarlo.

Las herramientas de IA permiten publicar una app en una tarde, pero quien la publica muchas veces
no sabe que una clave en una variable `VITE_` termina en el JavaScript que descarga cualquier
visitante, ni qué headers faltan. vibescan revisa lo que el sitio le sirve a un navegador y lo
explica para alguien que no es de seguridad, con un prompt listo para pegar en la herramienta con
la que se hizo la app.

**Para quién:** quien hizo una app con IA y quiere saber qué tiene expuesto, y quien la revisa por
encargo, con autorización escrita del dueño.

**Solo corre contra objetivos autorizados.** `scan` se niega a escanear cualquier host que no esté en
la allowlist ([`scanner/targets.yaml`](scanner/targets.yaml)). `localhost`, `127.0.0.1` y `::1`
siempre se permiten como lab.

## Demo

### 1. Escaneo pasivo contra OWASP Juice Shop en 127.0.0.1

```powershell
docker compose -f lab/docker-compose.yml up -d juice-shop
```

```powershell
py -m vibescan scan localhost:3000 --out examples/juice-shop
```

```text
Autorizado: localhost (lab; chequeos: activo y pasivo).
Escaneando http://localhost:3000 a 1 pedidos/seg...
Hallazgos: Crítica: 0, Alta: 0, Media: 2, Baja: 2, Informativa: 0
Pedidos realizados: 9
Reporte: examples\juice-shop\reporte.md
         examples\juice-shop\reporte.html
Log de pedidos: examples\juice-shop\requests.jsonl
```

Corrida del 2026-12-07 contra Juice Shop 20.5.0, con los mismos hallazgos que la medición del
2026-12-05. Todo lo que generó está en [`scanner/examples/juice-shop/`](scanner/examples/juice-shop/):
el reporte técnico, `findings.json` y el log de cada pedido. Con 9 pedidos GET (la página, el CSS y los
7 JS que referencia), los 4 hallazgos son:

| Severidad | Hallazgo |
|---|---|
| Media | Falta la política de seguridad de contenido (CSP) |
| Media | Posible secreto en el código: `testingPassword = IamU...ng (17 caracteres)` en el JS principal |
| Baja | La página principal permite CORS desde cualquier sitio |
| Baja | Falta Referrer-Policy |

El secreto sale enmascarado: el escáner nunca guarda, usa ni valida un valor completo. Cada hallazgo
del reporte técnico trae qué significa, cómo arreglarlo y un prompt para Lovable/Cursor.

### 2. Reporte en palabras simples (Fase 4)

```powershell
py -m vibescan report scan-output/<carpeta-del-scan>
```

Un LLM (`claude-opus-5-5`) lee el `findings.json` del escaneo, prioriza y redacta un reporte para
alguien no técnico. No hace ningún pedido al sitio. Este fragmento es de
[`scanner/examples/reporte-simple.md`](scanner/examples/reporte-simple.md), generado sobre el
**sitio de prueba local de los tests** (`scanner/tests/fixture_site/`), que tiene claves **falsas**
plantadas a propósito. No es un hallazgo de Juice Shop ni de ninguna app real:

> ### 1. La clave maestra de tu base de datos Supabase está a la vista
>
> **Qué pasa:** En el archivo app.js encontramos la clave service_role de Supabase. Es la clave con
> permisos totales: se saltea todas las reglas de acceso (RLS, las reglas que dicen qué filas puede
> ver cada usuario). [...]
>
> **Por qué importa:** Cualquiera que abra tu sitio puede copiar la service_role y leer, cambiar o
> borrar toda tu base de datos, incluidos los datos de todos tus usuarios.
>
> **Qué hacer:** 1) Rotá la clave ya en Supabase > Project Settings > API (si tu proyecto usa claves
> JWT, rotá el JWT secret). 2) En el frontend dejá solo la clave anon/publishable. 3) Lo que necesite
> permisos especiales, movelo a una Edge Function que lea la clave service_role de los secretos del
> servidor. [...]
>
> _Respaldo en el reporte técnico: F5: Clave service_role de Supabase expuesta (severidad Crítica);
> F21: Clave anon/publishable de Supabase (pública por diseño) (severidad Informativa)._

Cada punto cita los ids del reporte técnico (F1, F2...) que lo respaldan, y el código rechaza ids
que no existen: el LLM no puede inventar hallazgos.

El reporte simple de Juice Shop que se evaluó está en
[`scanner/examples/juice-shop/reporte-simple.md`](scanner/examples/juice-shop/reporte-simple.md). Se
generó sobre la corrida del 2026-12-05, que tiene los mismos 4 hallazgos con los mismos ids.

### 3. Pruebas con usuarios contra una app propia con fallas plantadas (Fase 3)

[`vibenotas`](scanner/lab/vibenotas/) es una app chica hecha para el lab, sobre un Supabase local
publicado solo en 127.0.0.1, con fallas típicas de una app vibecodeada: una tabla sin RLS, una policy
que deja leer lo de otros y dos funciones con IDOR. vibescan entra con dos usuarios de prueba y sin
sesión, solo lee, y reporta qué ve cada uno:

```powershell
py -m vibescan scan 127.0.0.1:4180 --pruebas lab/vibenotas/vibescan-pruebas.yaml
```

```text
Autorizado: 127.0.0.1 (lab; chequeos: activo y pasivo).
Pruebas con usuarios (Fase 3): backend http://127.0.0.1:54321 (lab), hasta 60 pedidos.
Escaneando http://127.0.0.1:4180 a 1 pedidos/seg...
Hallazgos: Crítica: 3, Alta: 1, Media: 2, Baja: 3, Informativa: 2
Pedidos realizados: 33
```

| Severidad | Hallazgo |
|---|---|
| Crítica | Tabla notas: cualquiera, sin cuenta, puede leer los datos de los usuarios |
| Crítica | Detalle de factura: cualquiera, sin cuenta, puede ver datos de otro usuario cambiando el id |
| Crítica | Buscar factura: lo mismo, con la otra función |
| Alta | Tabla diario: un usuario puede leer las filas de otro |

Las tablas con RLS bien hecha y la ruta protegida salen en "lo que está bien". Los otros hallazgos son
los de la Fase 1 (headers del nginx local y la clave anon, pública por diseño).

## Métricas medidas

Todo se midió en 127.0.0.1. Para cada app se escribió primero lo esperado, leyendo el código, y
después cada hallazgo se verificó a mano. Detalle y método en
[`scanner/lab/medicion-fase1.md`](scanner/lab/medicion-fase1.md),
[`scanner/lab/medicion-fase2.md`](scanner/lab/medicion-fase2.md),
[`scanner/lab/medicion-fase3.md`](scanner/lab/medicion-fase3.md) y
[`scanner/lab/evaluacion-fase4.md`](scanner/lab/evaluacion-fase4.md). En la Fase 2, Benchmark y
VulnerableApp se puntuaron con `lab/puntaje_fase2.py` contra sus resultados esperados, y lo esperado
de DVWA salió de la documentación del proyecto, no de su código.

| Qué | Resultado |
|---|---|
| Juice Shop (Fase 1) | **4 de 4** detectados de lo que la Fase 1 puede ver, **0 falsos positivos**. De los 117 desafíos, ninguno más cae en lo que miran los chequeos pasivos |
| 3 apps vibecodeadas reales, sin backend (Fase 1) | **0 falsos positivos en secretos** en 3 bundles reales. Un script de terceros sin SRI, detectado desde que se sumó ese chequeo, y sin falsos positivos por la hoja de estilos de Google Fonts de otra app. 1 no detectado: una clave de ofuscación fija (discutible: no es una credencial) |
| OWASP Benchmark, ZAP full scan (Fase 2) | **60 de 266** fallas reales y **1 falso positivo en 215** casos que parecen vulnerables, en una carpeta de hasta 80 casos por categoría. Por categoría: XSS 46%, SQLi 35%, cmdi 33%, cookie sin `Secure` 14%; path traversal, XPath y LDAP, 0 |
| OWASP VulnerableApp, ZAP full scan (Fase 2) | **16 a 18 de 150** según la corrida (18 a 20 contando CWE-78 como CWE-77; dos veces cada número en cuatro corridas) y **0 falsos positivos en 31** casos seguros, con URLs semilla que traen los parámetros que arma el JavaScript (sin semillas: 0 de 150). Falta: los 35 niveles POST, path traversal y algunos filtros de XSS y SQLi |
| DVWA, ZAP full scan con sesión (Fase 2) | **6 de 6** fallas esperadas (SQLi, SQLi ciega, XSS reflejado y persistente, inyección de comandos e inclusión de archivos), más SQLi en `brute` y XSS en `csp`. Sin sesión, 0. **Falsos positivos** de 90037 (inyección de comandos por tiempo) en 2 de 3 corridas (2 y 7), y uno de 40018 en `xss_s` en la última. CSRF sin medir: su página se excluye para no cambiar la contraseña |
| Juice Shop y DVWA, baseline y Nuclei (Fase 2) | En Juice Shop, `/metrics`, Swagger, CSP y CORS; en DVWA, cabeceras, cookies, un `README.md` expuesto y, con las plantillas propias de Nuclei, `config/config.inc.php.dist` y su `.bak`. **0 falsos positivos confirmados**, también de las plantillas propias en la SPA de Juice Shop |
| vibenotas, app propia con Supabase (Fase 3) | **4 de 4** fallas plantadas detectadas, **0 falsos positivos** y 4 de 4 controles negativos bien. **Solo lectura comprobado:** los datos de la app quedan iguales (conteos y huella md5); lo único que se escribe es la sesión del login |
| 3 apps reales con Supabase (Fase 3) | **3 de 4** fallas de lectura detectadas (una como posible IDOR, media), **24 de 24** controles bien, **0 falsos positivos** altos o críticos después de los arreglos |
| 2 apps reales con Firebase (Fase 3) | **3 de 5** fallas de lectura con la severidad esperada y 2 subestimadas (datos personales con nombres de campo genéricos), **0 falsos positivos** de Firestore y control negativo bien |
| Reporte simple (Fase 4) | En Juice Shop y en una app real: se entiende sin saber de seguridad y **no inventa hallazgos**. Las 3 respuestas pasaron la validación al primer intento |
| Costo de la Fase 4 | **USD 0,06 a 0,15 por reporte** (de 4 a 21 hallazgos) |

Lo que estas métricas **no** dicen:

- **Se ejercitó poco.** El 4 de 4 es de una sola app. Solo la regla genérica de secretos tuvo un caso
  positivo: las reglas por proveedor (Stripe, AWS, OpenAI...) no tuvieron ninguno real. Ninguna app
  mandó cookies y TLS no corrió (todo es HTTP local). El 0 de falsos positivos en las apps reales
  significa que no marcó nada en tres bundles que no tienen claves.
- **En local, los headers son del servidor de desarrollo.** En las apps estáticas, los 5 o 6
  hallazgos de headers y CORS por app vienen de `vite preview`, no del hosting donde se publican: no
  cuentan como aciertos ni como falsos positivos. El reporte lo avisa y la Fase 4 los manda siempre a
  "Para confirmar en el sitio publicado".
- **Fase 3:** la app es propia y las fallas son conocidas: muestra que los chequeos funcionan, no
  cuánto encuentran en apps reales. Con las 3 apps reales del corpus que usan Supabase: 3 de 4 fallas
  de lectura detectadas (una como posible IDOR, de severidad media) y 0 falsos positivos altos o
  críticos después de los arreglos (ver `medicion-fase3.md`). Con las 2 que usan Firebase, contra el
  emulador: 3 de 5 con la severidad esperada. Las escrituras abiertas, que eran lo más grave de casi
  todas, no se ven en solo lectura, y Firebase se prueba solo contra emuladores locales.
- **Fase 2:** las muestras de Benchmark son chicas (hasta 80 casos por categoría), cada categoría
  corrió solo sus reglas activas, y las 4 categorías que no se ven desde afuera (criptografía, hash,
  aleatoriedad, límites de confianza) no se corrieron. Lo que ZAP no reporta no quiere decir que no
  esté. Los full scan no son deterministas: repetida, VulnerableApp dio 16 o 18 (dos veces cada
  uno en cuatro corridas), y en DVWA aparecieron falsos positivos por tiempo en dos de tres corridas
  (2 y 7).
- **Fase 4:** una sola corrida por reporte (no se midió cuánto varía), la lectura de "se entiende" la
  hizo alguien que sabe de seguridad, y la defensa contra prompt injection está probada con un cliente
  falso en los tests, no contra el modelo real.

## Decisiones de seguridad

- **Allowlist aplicada por código.** [`targets.yaml`](scanner/targets.yaml) es la lista de hosts
  permitidos y [`allowlist.py`](scanner/vibescan/allowlist.py) rechaza cualquier otro antes del
  primer pedido. Cada entrada declara categoría (lab, sitio de prueba o autorizado), qué chequeos
  admite y la fuente del permiso. Las autorizaciones vencidas se rechazan y, para chequeos activos
  sobre un sitio autorizado, el dueño tiene que publicar un token (DNS TXT o `/.well-known/`).
- **Chequeos pasivos y activos.** Cada chequeo declara `mode`; sin declararlo se trata como activo.
  Pedir una ruta que un visitante normal no pide (`/.env`, `/.git`) ya cuenta como activo. Los activos
  corren solo en el lab, con autorización para activo o en un sitio de prueba cuyo dueño publica una
  política que los permite (URL y fecha de revisión en `targets.yaml`, con los mismos topes y sin
  ataques ni usuarios de prueba). Un chequeo pasivo ni siquiera recibe un cliente que pueda hacer GET:
  lee lo que ya bajó el crawl.
- **Alcance de un host exacto, con ritmo y tope de pedidos.** Solo GET, sin seguir redirecciones a
  otros hosts, sin headers que cambien el host o la ruta, y cada pedido queda en `requests.jsonl`.
  Fuera del lab no se aceptan IP privadas ni de metadata. Un escaneo incompleto (la página principal
  no respondió, falló un chequeo) sale con código 3, no con un reporte "limpio".
- **Secretos enmascarados.** Se reportan como `sk-proj-...GHIJ (58 caracteres)`: nunca se usan, se
  validan contra el proveedor ni se guardan completos. Las URLs se loguean sin query string.
- **Guard para repos ajenos.** `vibescan guard` clona con git endurecido (sin checkout inicial,
  submódulos, symlinks, LFS ni hooks) y revisa el repo sin ejecutar nada: scripts de instalación,
  IOCs de gusanos de npm, configs de editores y agentes (que renombra a `*.untrusted`), Docker
  peligroso, código ofuscado y apps que apuntan al backend real de su dueño. Las apps se corren con
  un Dockerfile propio, `npm ci --ignore-scripts` y puertos solo en 127.0.0.1.
- **El contenido del sitio son datos, no instrucciones.** El LLM recibe una proyección de
  `findings.json` con los secretos ya enmascarados (y vueltos a filtrar antes de enviar), dentro de un
  bloque delimitado con un nonce y con `<` y `>` escapados. Devuelve JSON con esquema fijo, y el código
  valida los ids y pone los títulos y las severidades.
- **Pruebas con usuarios en solo lectura.** Solo GET a la API (PostgREST corre cada GET en una
  transacción de solo lectura) y un único POST permitido: el login de los usuarios de prueba. Las
  rutas de IDOR solo pueden ser `/rest/v1/<tabla>` o `/rest/v1/rpc/<función>`, sin seguir
  redirecciones, y un 5xx o un 429 cuenta como "no concluyente", nunca como "negado". Sus
  contraseñas y tokens salen de variables de entorno y nunca llegan al reporte ni al log; se rechazan
  las claves `service_role`. El backend se autoriza aparte y exige permiso para chequeos activos.
- **CI:** `pytest` y gitleaks sobre toda la historia en cada push, con las actions fijadas por SHA.

## Roadmap

- **Fase 2 (hecha):** ZAP baseline y plantillas de exposición de Nuclei, medidos contra Juice Shop y
  DVWA, y full scan de ZAP solo contra el lab, medido contra OWASP Benchmark y VulnerableApp. Ya están
  las URLs semilla (VulnerableApp), el escaneo con sesión (DVWA) y plantillas propias de Nuclei para
  configs de ejemplo o de respaldo expuestas. Quedan mejoras: semillas para formularios POST y los
  pedidos de Nuclei que se quedan sin respuesta por timeouts en la red de Docker Desktop (todos
  llegan al proxy desde que se agrandaron las colas, y el reporte avisa cuántos fallaron).
- **Fase 3 (hecha):** RLS e IDOR de Supabase y reglas de Firestore, en solo lectura, medidos contra
  una app propia y 5 apps reales del corpus. Quedan mejoras: Storage, Realtime Database y backends en
  la nube con autorización del dueño.
- **Chequeos que salieron de la medición:** lectura estática de la config de deploy (`vercel.json`,
  `netlify.toml`, `_headers`) y dependencias con OSV-Scanner. El de scripts de otros dominios sin
  `integrity` (SRI) ya está.
- **Sitios reales, solo con autorización escrita del dueño** y la evidencia guardada fuera de git.

## Uso y documentación

Desde `scanner/`, con Python 3.13 (en Windows, `py`):

```powershell
py -m pip install -r requirements.txt
```

```powershell
py -m pytest -q
```

- [`scanner/README.md`](scanner/README.md): instalación, opciones, alcance, guard, pruebas con
  usuarios (Fase 3), Fase 4 y cómo agregar chequeos.
- [`scanner/lab/README.md`](scanner/lab/README.md): el lab local, los benchmarks y cómo correr una
  app de terceros de forma segura.
- [`scanner/lab/medicion-fase1.md`](scanner/lab/medicion-fase1.md): medición de la Fase 1.
- [`scanner/lab/medicion-fase2.md`](scanner/lab/medicion-fase2.md): medición de la Fase 2 contra
  OWASP Benchmark, VulnerableApp, Juice Shop y DVWA.
- [`scanner/lab/medicion-fase3.md`](scanner/lab/medicion-fase3.md): medición de la Fase 3 contra
  vibenotas y las apps reales del corpus.
- [`scanner/lab/evaluacion-fase4.md`](scanner/lab/evaluacion-fase4.md): evaluación del reporte
  simple y su costo.
- [`scanner/examples/`](scanner/examples/): reporte técnico y reporte simple de ejemplo contra el
  sitio de prueba local, y en `juice-shop/` la corrida contra Juice Shop.

Las apps reales del corpus se nombran con alias (App A, B y C) y se describen solo por categoría, como
en un reporte de divulgación responsable: no se publican sus nombres ni nada que permita
encontrarlas. Lo que cualquiera puede reproducir es Juice Shop, vibenotas y el sitio de prueba de los tests.

## Licencia

[GNU AGPL v3](LICENSE) (`AGPL-3.0-only`). Podés usar, estudiar y modificar vibescan. Si distribuís
una versión modificada o la ofrecés como servicio por la red, tenés que publicar su código bajo la
misma licencia. Se entrega sin garantía: usalo solo contra objetivos que tengas autorización para
escanear.
