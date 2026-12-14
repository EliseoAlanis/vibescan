# vibescan: escáner defensivo para apps vibecodeadas (Fases 1, 3 y 4)

CLI en Python que revisa lo que un sitio le sirve a cualquier navegador y genera un
reporte en español con un prompt listo para pegar en Lovable/Cursor por cada hallazgo.

**Solo corre contra objetivos autorizados.** `scan` se niega a escanear cualquier host que no
esté en [`targets.yaml`](targets.yaml) (localhost, 127.0.0.1 y ::1 siempre están permitidos como
lab). Ver [Alcance y autorización](#alcance-y-autorización).

## Instalación

En Windows, `python` suele ser el atajo de la Microsoft Store; usá el launcher `py`:

```powershell
cd scanner
py -3.13 -m pip install -r requirements.txt
```

## Uso

```powershell
py -3.13 -m vibescan scan localhost:3000
```

Opciones de `scan`:

| Opción | Default | Qué hace |
|---|---|---|
| `--rps` | `10` en el lab, `1` en sitios remotos | Pedidos por segundo (máximo 5 en sitios remotos). |
| `--max-requests` | `60` | Tope de pedidos totales del escaneo (incluye el handshake TLS). |
| `--max-assets` | `25` | Máximo de JS/CSS a descargar. |
| `--timeout` | `10` | Segundos por pedido. |
| `--out` | `scan-output/<host>-<fecha>` | Carpeta de salida. |
| `--scheme` | `https` (`http` en localhost) | Esquema a usar. |
| `--targets` | `targets.yaml` | Allowlist a usar. |
| `--pruebas` | | Config de las pruebas con usuarios (Fase 3). Ver [Pruebas con usuarios](#pruebas-con-usuarios-fase-3). |
| `--max-requests-pruebas` | `60` | Tope de pedidos al backend de las pruebas con usuarios. |

Salida: `reporte.md`, `reporte.html`, `findings.json` (para la fase del LLM) y
`requests.jsonl` (log de cada pedido: hora, método, URL, status, bytes).

Código de salida: 0 si el escaneo terminó; **3 si quedó incompleto** (la página principal no
respondió, redirige a otro host o devolvió un error) **o falló algún chequeo**: no es un resultado
limpio. 2 si no está autorizado o los argumentos son inválidos. Reusar `--out` no mezcla corridas:
`requests.jsonl` empieza de cero y un `reporte-simple.*` anterior queda como `reporte-simple.anterior.*`.

## Alcance y autorización

La allowlist es [`targets.yaml`](targets.yaml) y la aplica el código (`vibescan/allowlist.py`):

- Cualquier host que no esté listado se rechaza antes de hacer un solo pedido.
- `localhost`, `127.0.0.1` y `::1` siempre se permiten como **lab** (pasivo y activo).
- Cada entrada tiene `categoria` (`lab` | `sitio-de-prueba` | `autorizado`), `chequeos`
  (`pasivo` | `activo`) y `autorizacion` (fuente, quién autorizó, fecha, alcance, vencimiento,
  evidencia). Las autorizaciones vencidas se rechazan.
- Cada chequeo declara `mode` (pasivo o activo) y el engine solo corre los que la entrada permite.
  Los que quedan afuera aparecen como aviso en el reporte.
- `sitio-de-prueba` solo admite pasivo, salvo que la entrada tenga en `permiso_activo` la URL https
  de la política publicada por el dueño, con la fecha de lectura en `permiso_activo_revisado` (y el
  detalle en `lab/README.md`). Aun así se recortan el ritmo y los pedidos (1 pedido/seg y 30
  pedidos, o los `limites` de la entrada), y no se permiten `--ataque` ni las pruebas con usuarios.
- Fuera de `lab` no se aceptan IP que no sean públicas (loopback, red privada, link-local,
  metadata de la nube). Una entrada cubre cualquier puerto y esquema de su host.
- `autorizado` exige el archivo de evidencia dentro de `autorizaciones/` (carpeta excluida de
  git). Con `chequeos: activo` exige además un token publicado por el dueño:

```powershell
py -3.13 -m vibescan init miapp.com
```

  `init` genera el token y no hace ningún pedido. El token se pone en
  `autorizacion.token_verificacion`. El dueño lo publica en un registro DNS TXT
  `_scanner-verify.miapp.com` o en `https://miapp.com/.well-known/scanner-verify.txt`. `scan` lo
  verifica antes de cada escaneo activo.

Para los sitios públicos de prueba verificados y el lab local, ver [`lab/README.md`](lab/README.md).

### Guard para repos de terceros

```powershell
py -3.13 -m vibescan guard https://github.com/<dueño>/<repo>
```

Clona con git endurecido: sin checkout al principio, sin submódulos, symlinks, LFS ni hooks, y se
niega con versiones de git vulnerables. Revisa el árbol antes de bajar los archivos y después
analiza el repo sin ejecutar nada:

- scripts de instalación y dependencias fuera de npm;
- IOCs de los gusanos de npm de 2025-2026;
- configs de editores y agentes;
- Docker o devcontainers peligrosos;
- código ofuscado, Trojan Source y binarios;
- secretos (enmascarados);
- apps que apuntan al backend real de su dueño.

Sale con código 3 si algo se bloquea (`vibescan/repoguard.py`).

### Alcance de cada escaneo

- El alcance es **un host exacto** (mismo esquema y puerto): `www.miapp.com` es otro host.
  Si la página redirige a otro host, el escáner no lo sigue y lo avisa.
- Todo pasa por el mismo limitador y log: el handshake TLS y los GET.
- Las URLs se muestran y se loguean sin query string (`?[query oculta]`), porque suelen llevar
  claves (por ejemplo `?key=AIza...` de Google Maps).
- Si la página principal redirige a otro host, el escaneo queda marcado como **incompleto** y no
  se analizan los headers ni las cookies de esa redirección.
- Lo mismo si la página principal responde con error (4xx/5xx), por ejemplo cuando un firewall o
  una protección anti-bots bloquea el pedido, si no responde (host caído, timeout) o si entra en un
  bucle de redirecciones. El escáner no intenta evadir esos bloqueos.
- Un JS o CSS que no se pudo bajar (error, 4xx/5xx) va a "Recursos no analizados" y no cuenta como
  revisado; uno que se cortó por tamaño queda con un aviso. En los dos casos no sale el pase de "no se
  encontraron secretos".
- Ningún pedido lleva headers que cambien el host o la ruta (`Host`, `X-Original-URL`,
  `X-Rewrite-URL`, nombres con `_`): ni los del escáner ni los de las herramientas.

## Pruebas con usuarios (Fase 3)

```powershell
py -m vibescan scan 127.0.0.1:4180 --pruebas lab/vibenotas/vibescan-pruebas.yaml
```

Con `--pruebas`, además de lo pasivo, vibescan entra a la API de Supabase con **dos usuarios de prueba**
(A y B) y sin sesión, y mira qué puede leer cada uno:

- **RLS (`supabase-rls`):** lee cada tabla como A, como B y sin sesión. Una tabla que deja leer filas
  de usuarios sin sesión es **crítica**; una en la que B lee las de A (o al revés), **alta**. Las tablas
  públicas a propósito (planes, perfiles públicos) se listan en `publicas` y salen como informativas.
  - **Lectura parcial (`rls-cross-user-partial`, media):** si cada uno ve solo algunas filas del otro,
    lo más común es algo compartido a propósito (un grupo, un chat). El hallazgo dice cómo distinguirlo
    de una fuga: dale a cada usuario de prueba al menos una fila privada. Si B ve todas las filas de A,
    ve filas de A que A no ve como suyas, o la lectura quedó cortada por el tope de filas, sigue siendo
    alta.
  - **Tablas sin columna de usuario** (el acceso depende de otra tabla, como los participantes de un
    chat): se comparan las filas por su `id`. Si A y B ven filas distintas y sin sesión no se ve ninguna,
    sale bien. Si ven las mismas, o la tabla no tiene columna `id`, sale un aviso.
- **IDOR (`idor`):** pide las rutas declaradas en la config con ids de filas de A, como B y sin sesión.
  Si devuelven la fila de A, es un IDOR (crítico sin sesión, alto entre usuarios). Solo se prueban las
  rutas declaradas, nunca se adivinan. Usa ids de filas de A que B no ve al leer la tabla (las que ve
  suelen ser compartidas).
  - **Comparación por contenido:** hay funciones que responden con datos derivados ("ciudad del último
    login de este email") y no repiten el id ni la fila. Para esas, B pide también con su propio valor y
    A pide dos veces (hasta dos pedidos más): los textos estables que A recibe y B no son las marcas. Si B,
    o alguien sin sesión, pidiendo con el valor de A recibe esas marcas, hay IDOR. Si alguna es un dato de
    las filas de A, con la severidad de siempre; si no, `idor-posible` (media), porque puede ser algo
    público a propósito. Solo cuentan textos: si la respuesta es un número o un booleano, o si el pedido
    de control de B falla, queda no concluyente. Este camino nunca da "bien".

Cada hallazgo trae, como los demás, qué significa, cómo arreglarlo y un prompt para Lovable/Cursor. Lo
que no se pudo comprobar (por ejemplo, una tabla en la que los usuarios no tienen filas propias) sale
como aviso de "no concluyente", nunca como "bien".

### Solo lectura

- **Solo GET a la API.** PostgREST corre cada GET en una transacción de solo lectura: una función que
  intente escribir falla con 405 sin escribir nada. Por eso las rutas de IDOR solo pueden ser de
  PostgREST: `/rest/v1/<tabla>` o `/rest/v1/rpc/<función>`, nada más (ni `..` codificado, ni subrutas). Las
  Edge Functions y los endpoints propios se rechazan, porque ahí un GET puede escribir, y la Fase 3 no
  sigue redirecciones: un gateway delante de PostgREST no puede llevar el token de prueba a otra ruta.
- **Qué cuenta como "le negó los datos" en IDOR:** 401, 403, 404, un 2xx con JSON sin la fila, o un 400
  con el código `P0001` (un `raise exception` de la función). Un 5xx, un 429, un error de red o
  cualquier otra respuesta queda como "no concluyente", nunca como "bien".
- **El único POST es el login** de los dos usuarios (`/auth/v1/token?grant_type=password`), y el
  transporte rechaza cualquier otro. El login sí escribe algo: Supabase guarda la sesión
  (`auth.sessions`). Para no escribir nada, en vez de email y contraseña se puede dar un `token` de cada
  usuario.
- Medido contra la app de lab `vibenotas`: los datos de la app quedan iguales antes y después (conteos
  y huella md5). Detalle en [`lab/medicion-fase3.md`](lab/medicion-fase3.md).

### La config

```yaml
backend: supabase
api: http://127.0.0.1:54321          # origen de la API de Supabase
env_file: .env.local                 # relativo a este archivo, fuera de git
clave_publica: env:VITE_SUPABASE_ANON_KEY

usuarios:
  a: {email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}
  b: {email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}
  # o, sin login: a: {token: env:PRUEBA_A_TOKEN}

tablas: [notas, diario, facturas]    # se suman las del bundle y las del listado OpenAPI
publicas: [planes]                   # legibles sin cuenta a propósito

idor:
  - nombre: Detalle de factura
    ruta: /rest/v1/rpc/ver_factura?factura_id={id}
    ids_de: facturas.id              # de dónde salen los ids (filas propias de A)
```

- **Secretos solo desde `env:`.** Contraseñas y tokens se leen del `env_file` o del entorno; escritos
  en el YAML, la config se rechaza. Nunca aparecen completos en el reporte, el log ni lo que va al LLM,
  y las URLs del log no muestran el query string (donde van los ids).
- **Solo la clave pública.** Se rechazan la `service_role` y las claves `sb_secret_`: con ellas no hay
  RLS que probar y no corresponde tenerlas.
- **Contraseñas de 12 caracteres o más**, al azar, de usuarios creados para la prueba.

### Autorización

El backend se autoriza aparte del sitio: su host tiene que estar en `targets.yaml` con
`chequeos: activo` (127.0.0.1 siempre lo está, como lab), y si no es local tiene que ser https porque el
login manda la contraseña. Hoy solo se usa contra el lab: un proyecto en `*.supabase.co` no puede
publicar el token de `init`, así que todavía no hay forma de verificar a su dueño. Para levantar
Supabase en local, ver [`lab/supabase-local/README.md`](lab/supabase-local/README.md).

**No hace:** escrituras (no prueba si se puede insertar o borrar sin permiso), funciones que solo aceptan
POST, Edge Functions ni endpoints propios.

### Firebase (Firestore)

Con `backend: firebase`, el chequeo activo `firebase-rules` hace lo mismo con las reglas de Firestore:
lee cada colección como A, como B y sin sesión.

| Regla | Severidad | Cuándo |
|---|---|---|
| `firestore-anon-read` | Crítica | Sin sesión se leen documentos de los usuarios de prueba |
| `firestore-anon-secret-fields` | Crítica | Sin sesión se leen campos con nombre de secreto (hash de contraseña, token) |
| `firestore-anon-personal-data` | Alta | Sin sesión se leen campos con nombre de dato personal. Se mira solo el nombre del campo: `name` o `number` no alcanzan |
| `firestore-cross-user-read` | Alta | B lee los documentos de A (listando o por id) |
| `firestore-public-collection` | Informativa | Colecciones legibles sin cuenta y sin datos de A ni de B |

```yaml
backend: firebase
env_file: .env.local
proyecto: env:VITE_FIREBASE_PROJECT_ID   # siempre demo-*
clave_publica: env:VITE_FIREBASE_API_KEY
auth: http://127.0.0.1:9099              # emulador de Auth
api: http://127.0.0.1:8085               # emulador de Firestore

usuarios:
  a: {email: env:PRUEBA_A_EMAIL, password: env:PRUEBA_A_PASSWORD}
  b: {email: env:PRUEBA_B_EMAIL, password: env:PRUEBA_B_PASSWORD}

colecciones: [posts, "usuarios/{uid}/notas"]   # {uid} se reemplaza por el de cada usuario
documentos: [pedidos/a1]                       # documentos de A para leer por id
publicas: [planes]
```

- **Solo emuladores locales.** En la nube, Auth y Firestore son hosts de Google compartidos por todos
  los proyectos y la allowlist autoriza por host: vibescan rechaza `auth` o `api` que no sean locales.
- **Solo lectura.** Lecturas con GET (`runQuery` es POST y no se usa) y un único POST: el login a
  `accounts:signInWithPassword`, con la API key en el header. Se rechazan las credenciales de service
  account y `Bearer owner` (el token del emulador que se saltea las reglas).
- **Las reglas no son filtros.** Con una regla por dueño, listar la colección da 403 también al dueño.
  Para confirmar que una regla así está bien, declará rutas `{uid}` o `documentos`; si no, la colección
  queda "no concluyente".
- **Colecciones:** se toman de la config y del bundle. En un bundle minificado los nombres no aparecen,
  así que conviene declararlas.
- **No hace:** Realtime Database, Storage ni escrituras. Si la app usa Storage o Realtime Database, sale
  un aviso.

El emulador del lab y cómo sembrarlo: [`lab/firebase-emulador/`](lab/firebase-emulador/) (ver el
encabezado de su `docker-compose.yml` y de `sembrar.py`). Medición contra dos apps reales en
[`lab/medicion-fase3.md`](lab/medicion-fase3.md).

## ZAP y Nuclei (Fase 2)

Son opcionales y activos: solo corren contra el lab o contra autorizados con `chequeos: activo`.
Necesitan Docker. Una vez, con red (baja las imágenes fijadas por digest, arma el relay y deja las
plantillas de Nuclei en un volumen de Docker):

```powershell
py -m vibescan herramientas preparar
```

```powershell
py -m vibescan scan localhost:3000 --herramientas nuclei,zap
```

```powershell
py -m vibescan scan 127.0.0.1:9191 --herramientas zap --herramientas-inicio /VulnerableApp/ --ataque --herramientas-max-pedidos 100000 --herramientas-timeout 20
```

VulnerableApp va con `127.0.0.1` y no con `localhost`: su `sitemap.xml` usa ese host y ZAP no sigue
los enlaces a otro. El full scan manda decenas de miles de pedidos. Lo limita
`--herramientas-timeout`, que ZAP respeta (corta el escaneo activo y deja reporte). El tope de
pedidos tiene que alcanzar: al llegar, el proxy no deja pasar nada más y lo que quede es lo que ZAP
haya visto hasta ahí.

- **`nuclei`:** las plantillas `http/exposures` de nuclei-templates v10.5.4 (`.env`, `.git`,
  `/metrics`, backups, logs, tokens en rutas conocidas).
- **`zap`:** `zap-baseline.py`, spider más reglas pasivas, sin ataques. Las alertas que ya cubre la
  Fase 1 (headers, cookies, CORS, SRI) se descartan.
- **`--ataque`:** `zap-full-scan.py`, que manda payloads (SQLi, XSS...) y puede escribir datos.
  **Solo lab**: la CLI y el engine lo rechazan contra cualquier otro host.
- **`--herramientas-inicio`:** dónde arranca el spider, para apps que no viven en `/`. El alcance
  sigue siendo el host entero.
- **`--herramientas-alcance /carpeta/`:** solo ZAP. Limita los pedidos a esa carpeta (más la ruta de
  inicio): el proxy rechaza el resto y ZAP la recibe como exclusión global, para no intentarlo.
  Sirve para medir una muestra, como una carpeta de casos de OWASP Benchmark.
- **`--herramientas-reglas 40018,40019`:** con `--ataque`, solo esas reglas activas de ZAP (por id).
  El reporte dice cuáles quedaron activas y cuáles no existen en esta versión. Sirve para medir una
  categoría sin correr todas: la carpeta `sqli-00` de Benchmark pasó de más de 50 minutos (sin terminar) a 21, y las otras
  categorías tardan menos.
- **`--herramientas-semillas ARCHIVO`:** con `--ataque`, URLs que ZAP pide al arrancar, con sus
  parámetros, antes del spider. Hacen falta cuando los parámetros los arma el JS: el spider llega a
  la ruta, pero no sabe qué parámetros lleva, y el escaneo activo no tiene qué atacar.
  - Formato: una por línea, absoluta del mismo origen o una ruta que empieza con `/`; `#` comenta.
  - Se validan como `--herramientas-inicio`: mismo host, ruta sin `//` ni `..`, query sin comillas,
    `\`, `<>` ni espacios, dentro de `--herramientas-alcance` y fuera de las rutas excluidas de la
    sesión.
  - Ejemplo: [`lab/semillas-vulnerableapp.txt`](lab/semillas-vulnerableapp.txt), generado con GET
    contra el lab por `lab/semillas_vulnerableapp.py`.
- **`--herramientas-sesion ARCHIVO`:** con `--ataque` y solo contra el lab por http. ZAP escanea con
  la sesión de un usuario de prueba.
  - vibescan inicia la sesión por su propio proxy: lee el formulario y su token anti-CSRF, hace el
    POST y verifica una página que solo responde con sesión.
  - A ZAP le pasa solo la cookie, que el hook fija en cada pedido; la contraseña no entra al
    contenedor.
  - La config dice las rutas que no se piden nunca (logout, reseteo de la base, cambio de
    contraseña). ZAP las recibe como exclusión y el proxy las rechaza igual.
  - La contraseña sale de una variable (`env:NOMBRE`, como en la Fase 3), y la cookie se tapa en el
    log y en el reporte.
  - Al terminar, el reporte dice si la sesión seguía activa.
  - Ejemplo: [`lab/dvwa-sesion.yaml`](lab/dvwa-sesion.yaml).

```powershell
$env:VIBESCAN_DVWA_PASSWORD = "password"
```

```powershell
py -m vibescan scan 127.0.0.1:4280 --herramientas zap --ataque --herramientas-sesion lab/dvwa-sesion.yaml --herramientas-timeout 60
```

- **Límites:** `--herramientas-rps` (default 10), `--herramientas-max-pedidos` (default 5000, entre
  todas las herramientas), `--herramientas-minutos` (spider, default 2) y `--herramientas-timeout`
  (default 30 minutos). Con un objetivo de `targets.yaml`, su tope es del escaneo entero: a las
  herramientas les queda lo que no usa la Fase 1.
- **`py -m vibescan herramientas limpiar`:** borra contenedores, redes y carpetas de trabajo que
  hayan quedado de una corrida cortada a la fuerza (todo lo que crea vibescan en Docker lleva la
  etiqueta `vibescan.herramienta`).
- **`herramientas-instancias.jsonl`:** además del reporte, que muestra hasta 10 ubicaciones por
  hallazgo, el escaneo deja cada instancia con regla, CWE, método, URL filtrada y parámetro, sin
  evidencia. Es lo que usa `lab/puntaje_fase2.py` para medir contra el lab.

Las herramientas corren en una red interna de Docker sin salida. Su único camino es un relay hacia
un proxy dentro de vibescan, que solo deja pasar pedidos al objetivo, con los métodos del nivel
(GET y HEAD sin `--ataque`), el ritmo y el tope. Todo queda en `requests.jsonl` con la nota
`proxy:<herramienta>`, incluido lo que rechazó. El diseño y las pruebas están en
[`herramientas/README.md`](herramientas/README.md). Los textos de ZAP y Nuclei salen en inglés.
Lo que copian pasa por un filtro antes del reporte: de lo que extrae Nuclei quedan solo el tipo y
el largo, y en las URLs y la evidencia se tapan la query, las credenciales, los valores de claves
con nombre de secreto, los secretos con formato conocido y las tiras largas y aleatorias. Es un
filtro por patrones: un token corto (menos de 24 caracteres en una ruta) o con forma de palabra
puede pasar, así que el reporte de la Fase 2 no se comparte sin leerlo.

## Reporte simple con un LLM (Fase 4)

```powershell
py -m vibescan key guardar
```

```powershell
py -m vibescan report scan-output/<carpeta-del-scan>
```

**API key:** `key guardar` la pide sin mostrarla y la guarda en el almacén de credenciales del sistema
(en Windows, el Administrador de credenciales, cifrado con tu login), bajo el servicio `vibescan`.
Así no queda en texto plano en ningún archivo, ni en el historial de la terminal, ni la heredan los
procesos hijos (por ejemplo, un agente que liste las variables de entorno). `report` la busca en este
orden y dice de cuál la tomó, sin mostrarla:

1. `VIBESCAN_ANTHROPIC_API_KEY` en el entorno (CI, o para pisarla en una corrida).
2. El almacén de credenciales (`key guardar`).
3. `ANTHROPIC_API_KEY` en el entorno, lo estándar.

Es una variable propia y un servicio propio para no cruzarse con Claude Code, que también lee
`ANTHROPIC_API_KEY`. `key estado` dice de dónde la tomaría y `key borrar` la saca del almacén.
Conviene usar una key solo para vibescan, en un workspace propio de la consola de Anthropic con un
límite de gasto mensual: cada reporte cuesta entre USD 0,06 y 0,12. Nunca va en el repo, un log ni
un reporte.

Un LLM (por defecto `claude-opus-5-5`) lee el `findings.json` del escaneo, prioriza los hallazgos y
redacta `reporte-simple.md` para alguien que no sabe de seguridad. Se guarda junto al reporte
técnico, con `reporte-simple.json` (respuesta validada, tokens y costo estimado).

- **No ataca nada:** no hace pedidos al sitio. El LLM recibe solo una proyección de `findings.json`
  (sin los prompts para Lovable/Cursor, sin datos de autorización y sin la lista de recursos).
  Eso sí sale hacia la API de Anthropic: con un sitio `autorizado`, que el dueño lo sepa.
- **Secretos:** llegan enmascarados del escaneo y, antes de enviar, se vuelven a pasar por los
  detectores de secretos por si algún campo trajera un valor completo.
- **Prompt injection:** todo lo que viene del escaneo (que incluye texto del sitio) va como JSON en
  un bloque delimitado con un nonce y con `<` y `>` escapados, así que no se puede cerrar desde
  adentro. El prompt dice que son datos y no instrucciones, y pide anotar en "Advertencias sobre los
  datos" cualquier texto que intente dar órdenes.
- **No inventa hallazgos:** el LLM devuelve JSON con un esquema fijo y cada punto cita ids de
  `findings.json` (F1, F2...). El código rechaza ids inexistentes y puntos sin id, reintenta una vez
  con el error y, si sigue mal, no escribe nada. Títulos y severidades los pone el código. Lo que el
  LLM no cite aparece igual en "Otros hallazgos".
- **Objetivo local:** con `localhost`, los headers y el CORS pueden ser del servidor de desarrollo
  (`vite preview`) y no del hosting. Esos hallazgos van siempre en "Para confirmar en el sitio
  publicado", lo diga o no el LLM. Si la app tiene su propio servidor (Express, como Juice Shop),
  `--servidor-propio` los trata como reales. El reporte técnico también lo avisa.

Opciones: `--modelo` (default `claude-opus-5-5`), `--esfuerzo` (`low` a `max`, default `high`) y
`--servidor-propio`. El ejemplo y las 2 apps de la evaluación se corren con
`lab/fase4-evaluar.ps1`, que usa la key guardada (o la pide sin mostrarla si no hay). El resultado está en
`lab/evaluacion-fase4.md`.

## Qué revisa (Fase 1)

Solo GET de la página principal y de los JS/CSS que ella referencia, en el mismo host.

- **TLS:** versión negociada y vencimiento del certificado (un solo handshake, sin sondeos).
- **Headers:** CSP, HSTS, X-Frame-Options / frame-ancestors, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, X-Powered-By.
- **Cookies:** Secure, HttpOnly y SameSite. El valor de la cookie nunca se copia al reporte.
- **CORS:** según los headers recibidos (no se envía `Origin`).
- **Secretos** en HTML/JS/CSS: Stripe, OpenAI, Anthropic, AWS, GitHub, Slack, SendGrid,
  clave privada PEM, Supabase (`service_role` vía JWT, `sb_secret_`), clave de Google/Firebase,
  JWT genéricos y un filtro de entropía para variables con nombre de secreto. Se reportan
  **enmascarados**, con archivo, línea y columna. Nunca se usan, validan ni envían a ningún lado.
  La anon key de Supabase se reporta como informativa, con la recomendación de verificar RLS.

**No hace** (sin `--herramientas`): rutas ocultas (`/.env`, `/.git`), fuzzing, inyecciones, LLMs, ni descarga de
chunks JS cargados dinámicamente con `import()`. Las pruebas con usuarios son aparte, con `--pruebas`
(Fase 3).

## Pruebas

```powershell
py -3.13 -m pytest -q
```

Los tests levantan `tests/fixture_site/` en `127.0.0.1` con un puerto libre
(`tests/fixture_server.py`, una subclase de `http.server` que agrega una cookie sin flags,
CORS permisivo y `X-Powered-By`). El sitio tiene claves **falsas** con formato válido. Los
tests verifican que:

- se detecta todo lo plantado y no se marcan los negativos (placeholder, valor de baja
  entropía, hash `integrity`);
- el objetivo se limita a un host exacto y se respetan el ritmo y el tope de pedidos;
- solo se hacen GET al host del fixture: el script de otro host y la redirección externa no se siguen;
- ningún secreto completo aparece en el reporte, el JSON ni el log.

`tests/test_allowlist.py` cubre la allowlist: host no listado, autorización vencida, chequeo
activo bloqueado en un sitio de prueba, localhost permitido, evidencia y token (con DNS y HTTP falsos).

`tests/test_pruebas.py` cubre la Fase 3 contra un Supabase falso en 127.0.0.1
(`tests/fake_supabase.py`, con claves y tokens generados al correr): detección, veredictos no
concluyentes, que solo los logins sean POST, el tope de pedidos y que ningún secreto llegue a la salida.

Los tests no hacen pedidos a sitios públicos: el chequeo TLS sobre HTTPS se prueba con un
handshake simulado.

En GitHub, `.github/workflows/tests.yml` corre la misma suite (Python 3.13 en Ubuntu) en cada
push y PR a `main`. Tiene solo permiso de lectura y las actions están fijadas por SHA.
`.github/workflows/secrets.yml` corre gitleaks (binario oficial con checksum fijado, log con
`--redact`) sobre toda la historia de git. No valida las claves contra los proveedores. Las únicas
excepciones son las claves FALSAS de los tests y están en `.gitleaks.toml`, en la raíz.

## Reporte de ejemplo

`examples/` se generó con una corrida real contra el sitio de prueba local:

```powershell
py -3.13 tests/fixture_server.py --port 8765
```

```powershell
py -3.13 -m vibescan scan 127.0.0.1:8765 --rps 5 --out examples
```

`examples/reporte-simple.md` es el reporte de la Fase 4 sobre ese escaneo. Como el fixture pone sus
propios headers (simula una app con servidor), se generó con
`py -m vibescan report examples --servidor-propio`.

`examples/juice-shop/` es una corrida contra OWASP Juice Shop 20.5.0 en 127.0.0.1 (lab de
[`lab/README.md`](lab/README.md)):

```powershell
py -m vibescan scan localhost:3000 --out examples/juice-shop
```

Su `reporte-simple.md` es el que se evaluó en [`lab/evaluacion-fase4.md`](lab/evaluacion-fase4.md),
generado con `--servidor-propio` sobre la corrida del 2026-12-05, que tiene los mismos 4 hallazgos con
los mismos ids.

## Cómo agregar chequeos

```
vibescan/
  target.py       host objetivo y alcance exacto
  allowlist.py    targets.yaml: qué hosts se pueden escanear y con qué modos
  verify.py       token de verificación de dominio (init + chequeo DNS/.well-known)
  http_client.py  Transport (ritmo + log + topes) y ScopedClient (GET y el login de Fase 3, solo el host)
  crawl.py        página principal + JS/CSS referenciados -> SiteSnapshot
  checks/         un módulo por chequeo; registro en checks/__init__.py
  pruebas.py      Fase 3: config de pruebas, usuarios de prueba, lecturas y filtro de secretos
  engine.py       corre los chequeos -> ScanResult
  report.py       Markdown, HTML y JSON en español
  llm_report.py   Fase 4: findings.json -> LLM -> reporte-simple.md (valida ids, sin pedidos al sitio)
  apikey.py       Fase 4: dónde se busca la API key (entorno o almacén de credenciales)
```

1. Crear `vibescan/checks/<nombre>.py` con una subclase de `Check` (`id`, `name`, `phase`,
   `mode`) que implemente `run(ctx) -> list[Finding]`. `mode` es `PASIVO` o `ACTIVO`: sin
   declararlo se trata como activo y solo corre en lab o en sitios autorizados para activo.
2. Toda la red pasa por `ctx.client`, nunca por `requests` directo. Un chequeo `PASIVO` recibe un
   cliente que solo hace el handshake TLS: lo demás ya está en el snapshot del crawl. Uno `ACTIVO`
   recibe el `ScopedClient` (GET y el login de Fase 3, solo el host).
3. Registrarlo en `default_checks()` de `vibescan/checks/__init__.py`.
4. Cada `Finding` lleva explicación simple, cómo arreglarlo y un prompt. Si maneja secretos,
   enmascaralos antes de crear el `Finding`.

Las herramientas externas (ZAP, Nuclei) no usan `ctx.client`: corren con `ctx.herramientas`, que
les arma un `ScopedProxy` y una red de Docker sin otra salida (ver `checks/zap.py`).
