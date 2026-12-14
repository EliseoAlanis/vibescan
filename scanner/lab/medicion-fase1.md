# Medición de la Fase 1 contra el lab (Hito 1)

Fecha: 2026-12-05. Todo en 127.0.0.1, con `py -m vibescan scan` y los parámetros por defecto
(1 pedido/seg, hasta 60 pedidos y 25 recursos).

Método:

1. Para cada app se escribe primero **lo esperado**, leyendo el código y no los patrones del
   escáner. La sección de cada app quedó en este archivo antes de escanearla.
2. Se escanea y cada hallazgo se verifica a mano contra el código y la respuesta real.
3. Cada fila del resultado cae en un solo grupo:
   - **Detectado (VP):** estaba en lo esperado y el escáner lo encontró.
   - **Falso positivo (FP):** el escáner lo reporta, pero no es un problema real.
   - **No detectado:** estaba en lo esperado y el escáner no lo vio. Se separa por causa: no llega
     al build, está en un chunk que el crawler no descarga (solo baja lo que referencia
     `index.html`) o la regla no lo reconoce.
   - **No visible en local:** depende del hosting (headers, CORS de las apps estáticas) y en
     127.0.0.1 se ve el servidor de desarrollo (`vite preview`). Esos hallazgos son artefactos del
     servidor local: no cuentan como VP ni como FP.

Las tres apps reales se nombran con alias (App A, B y C). Cuál es cada una está en
`corpus-privado.md`, que está fuera de git.

## Juice Shop

Imagen `bkimminich/juice-shop:latest`, que resolvió a la versión 20.5.0. A diferencia de las apps
estáticas, acá los headers, el CORS y las cookies los pone la propia app (Express, en
`build/server.js`), así que **sí son visibles en local**.

Fuentes: `build/server.js`, `frontend/dist/frontend/` y `data/static/challenges.yml`, copiados del
contenedor con `docker cp`.

### Esperado (escrito antes de escanear)

| # | Qué | Por qué se espera | Lo debería ver la Fase 1 |
|---|---|---|---|
| J1 | Falta CSP | `server.js` usa solo `helmet.noSniff()` y `helmet.frameguard()`: no hay `contentSecurityPolicy`. La única CSP es la de una página legacy (desafío *CSP Bypass*, desactivado en Docker) | Sí |
| J2 | Falta Referrer-Policy | Nadie la setea en `server.js` | Sí |
| J3 | CORS `*` en todas las respuestas | `app.use(cors())` sin opciones ("Allow everything!"). Sin `credentials`, así que no manda `Access-Control-Allow-Credentials` | Sí, como CORS `*` en la página principal (baja) |
| J4 | Credenciales de prueba hardcodeadas en el cliente | Desafío *Exposed Credentials*: el componente de login trae `testingUsername` y `testingPassword` en `main.js`, que `index.html` carga | Sí: es un string fijo asignado a una variable con nombre de password |
| J5 | Clickjacking cubierto | `helmet.frameguard()` pone `X-Frame-Options: SAMEORIGIN` | No debería reportarse |
| J6 | nosniff, Permissions-Policy y sin X-Powered-By | `helmet.noSniff()`, un middleware que pone `Permissions-Policy: payment=(self)` y `app.disable('x-powered-by')` | No debería reportarse |
| J7 | Cookies | `GET /` no setea cookies: `i18n` solo lee la cookie `language`. El token de sesión lo guarda el JS del navegador después del login, así que su falta de HttpOnly no se ve con un GET pasivo | Nada que reportar (límite: la cookie de sesión no es visible) |
| J8 | HSTS y TLS | Se sirve por HTTP en local | No aplica |
| J9 | *Leaked API Key* | Según sus pistas, la clave está en un proceso fuera de la web app | No: fuera del alcance de la Fase 1 |
| J10 | Exposiciones por rutas (`/ftp`, `/metrics`, archivos de infraestructura) | Hay que pedir rutas que la página no referencia, y eso es un chequeo activo | No: es Fase 2 |

Lo que puede dar falso positivo: los chunks de web3 traen constantes de curvas elípticas
(`0x…` de 64 dígitos hexadecimales), pero están en chunks que el crawler no descarga.

### Resultado

`py -m vibescan scan localhost:3000`: 9 pedidos (la página, `styles.css` y 7 JS referenciados por
`index.html`). Hallazgos: 2 medios y 2 bajos. Verificado a mano con `curl -I` y leyendo `main.js`.

| Esperado | Hallazgo de vibescan | Grupo | Verificación |
|---|---|---|---|
| J1 Falta CSP | `csp-missing` (media) | Detectado (VP) | La respuesta no trae `Content-Security-Policy` |
| J2 Falta Referrer-Policy | `referrer-missing` (baja) | Detectado (VP) | La respuesta no trae `Referrer-Policy` |
| J3 CORS `*` | `cors-wildcard` (baja) | Detectado (VP) | `Access-Control-Allow-Origin: *`, sin credenciales |
| J4 Credenciales de prueba | `generic-high-entropy` (media), `testingPassword` en `main.js` | Detectado (VP) | Es el desafío *Exposed Credentials*. El escáner lo enmascaró y no lo usó |
| J5 / J6 Clickjacking, nosniff, Permissions-Policy | Pasaron | Sin hallazgo (correcto) | `X-Frame-Options: SAMEORIGIN`, `nosniff` y `Permissions-Policy` presentes |
| J7 Cookies | Sin cookies | Sin hallazgo (correcto) | `GET /` no trae `Set-Cookie` |
| J9 / J10 API key filtrada y rutas expuestas | — | Fuera de alcance de la Fase 1 | No se cuentan |

**Juice Shop: 4 de 4 detectados, 0 falsos positivos.** Lo único que se le escapa por diseño es la
cookie de sesión (la crea el JS después del login) y lo que exige pedir rutas no referenciadas.
Detalle menor: el usuario de prueba (`testingUsername`) no se reporta aparte, pero va en la misma
línea que el password.

Después del escaneo se recorrieron los 117 desafíos de `challenges.yml` (nombre y categoría), no solo
los que salían buscando palabras clave. Ninguno más cae dentro de lo que mira la Fase 1 (headers,
CORS, cookies de `Set-Cookie`, TLS y secretos en el código que carga `index.html`). Los más cercanos
necesitan otra cosa: rutas ocultas del SPA (*Score Board*, *Admin Section*, *Web3 Sandbox*), pedir
rutas no referenciadas (*Confidential Document*, *Exposed Metrics*, *Misplaced IaC Files*), análisis de
dependencias (*Vulnerable Library*, *Frontend Typosquatting*) o mandar un `Origin` (*Email Leak*).
La tabla de esperados no cambia.

## Las tres apps reales (App A, B y C)

Las tres son SPAs sin backend propio, de licencia MIT, hechas con builders de IA. Se clonaron con
`vibescan guard` y se corrieron sin modificar (salvo lo que pidió el guard), en Docker, con
`vite preview` y el puerto en 127.0.0.1. Ninguna trae `.env`, y no se plantó nada para hacerlas
"detectables": lo que no se ve en local queda anotado como tal.

Para no exponer a sus dueños, acá van solo las categorías. El detalle por app (archivos, variables,
versiones y lo que había en cada repo) está en `corpus-privado.md`, fuera de git, tal como se
escribió antes de escanear.

Lo esperado se sacó leyendo el código por intención (variables de entorno, `.env*` commiteados,
strings fijos cerca de llamadas a APIs, `localStorage`, `document.cookie`, `index.html` y config de
deploy), no con los patrones del escáner.

Común a las tres:

- **Headers y CORS: no visibles en local.** Los pone el hosting. En 127.0.0.1 se ve `vite preview`,
  que no manda headers de seguridad. Lo que reporte el escáner sobre eso es un artefacto del servidor
  local. Se anota si coincide con la config de deploy del repo, cuando la hay.
- **Cookies:** ninguna setea cookies desde un servidor. La única la crea el JS de un componente de UI
  y no es sensible.
- **Imports dinámicos:** ninguna usa `lazy()` ni `import()`, así que todo el código propio queda en el
  bundle que referencia `index.html`, que el crawler descarga.

### Esperado (resumen de lo escrito antes de escanear)

| App | Qué es | Esperado visible para la Fase 1 | Esperado fuera del alcance o no visible en local |
|---|---|---|---|
| A | SPA con datos solo en el navegador | Nada: línea de base para falsos positivos | Headers (sin config de deploy). Una dependencia con avisos de seguridad |
| B | SPA que llama a APIs externas con claves que trae el usuario | Nada: no hay claves en el código | Claves del usuario en `localStorage`, "protegidas" con una ofuscación reversible cuya clave va en el bundle (sin nombre de secreto: se espera que la regla genérica no la marque). Headers (sin config de deploy) |
| C | SPA que llama a APIs externas | Nada: las variables de entorno con claves solo las lee la config de build (Node), no llegan al navegador | Claves del usuario en `localStorage`. Una API y un CORS `*` que solo existen en `vite dev`. Headers: su config de deploy no define ninguno. Un script de terceros sin SRI |

### Cómo se corrieron

| App | Imagen | Puerto | Build |
|---|---|---|---|
| A | `lab/Dockerfile.app` (`npm ci --ignore-scripts`) | 127.0.0.1:4173 | Al primer intento |
| B | `lab/Dockerfile.app` | 127.0.0.1:4174 | Al primer intento |
| C | `lab/Dockerfile.app-yarn` (`yarn install --frozen-lockfile --ignore-scripts`) | 127.0.0.1:4175 | Su lockfile principal no coincide con `package.json` y la instalación con `--frozen-lockfile` falla. Otro lockfile del repo (`yarn.lock`) sí coincide, y con ese construyó |

Guard: lo que bloqueó se corrigió a mano en el clon, sin abrirlo con agentes ni editores, y la
segunda pasada salió limpia. Hubo además un aviso de caracteres de ancho cero que era un falso
positivo del guard (el ZWJ dentro de emojis compuestos), corregido con su test.

Cada escaneo hizo 3 pedidos (la página, el JS y el CSS). Para verificar se copió `dist/` de cada
contenedor y se leyó el bundle, y los headers se compararon con `curl -I`.

### Resultado

| App | Hallazgos de vibescan | Grupo | Verificación |
|---|---|---|---|
| A | Ningún secreto | Sin hallazgo (correcto) | El bundle no trae claves, tokens ni URLs de backends |
| A | `csp-missing`, `clickjacking` (medias); `nosniff-missing`, `referrer-missing`, `permissions-missing` (bajas) | No visible en local (artefacto) | `vite preview` no manda headers de seguridad. Sin config de deploy no se sabe qué pone el hosting |
| A | `cors-wildcard` (baja) | No visible en local (artefacto) | Lo pone `vite preview`: según la versión de vite 5.4.x, responde `Access-Control-Allow-Origin: *` (la de A) o no (las de B y C). No es de la app |
| B | Ningún secreto | Sin hallazgo (correcto) | Solo aparecen las URLs de los proveedores, sin claves |
| B | — (clave de ofuscación fija) | No detectado: la regla no lo cubre | Está en el bundle como valor por defecto de un parámetro minificado, sin nombre de secreto. Es ofuscación y no una credencial, así que no marcarlo es defendible. El problema de fondo (claves en `localStorage`) no es visible para la Fase 1 |
| B | Los mismos 5 headers que A | No visible en local (artefacto) | `vite preview` |
| C | Ningún secreto | Sin hallazgo (correcto) | El bundle no trae claves ni nombres de variables de entorno |
| C | Los mismos 5 headers que A | No visible en local, pero **coincide con la config de deploy** | Esa config no define headers de seguridad, así que en producción tampoco los pondría la app |
| C | `third-party-script` (baja), desde el reescaneo del 2026-12-07 | Detectado (VP) | Es el script de la plataforma con la que se hizo la app, sin versión fija: el proveedor lo actualiza, así que el consejo es sacarlo si no hace falta en producción (SRI no aplica). En la corrida del 2026-12-05 no había chequeo y quedó como no detectado |

**Reescaneo del 2026-12-07 con el chequeo de SRI** (`vibescan/checks/sri.py`). Mismas imágenes,
puertos y parámetros; cada app hizo de nuevo 3 pedidos, sin ninguno a otros hosts. Lo único que
cambió es la fila de App C de arriba:

| App | Chequeo de SRI | Grupo | Verificación |
|---|---|---|---|
| A | Nada: "no carga scripts de otros dominios" | Sin hallazgo (correcto) | Su `index.html` no referencia nada de otro host |
| B | Nada: "no carga scripts de otros dominios" | Sin hallazgo (correcto) | Solo carga una hoja de estilos de Google Fonts, que el chequeo ignora a propósito: cambia según el navegador y no admite SRI |
| C | `third-party-script` | Detectado (VP) | Ver la fila de arriba |

Ese mismo día se sumó al chequeo la regla `third-party-script-runtime`: busca, en el HTML y los JS ya
descargados, las URLs de cargadores conocidos de scripts de terceros (Stripe.js, Google Tag Manager,
Maps, reCAPTCHA, etc.), que el código agrega mientras corre y no aparecen como `<script src>`. Se
volvieron a escanear Juice Shop, App A, B y C: **ninguna cambió**. Ninguna referencia a esos
cargadores en su código (el script de plataforma de App C ya está en el HTML y no se repite). La regla
solo tiene casos positivos en el fixture: falta medirla contra una app real que la use.

## Resumen

| App | Esperados visibles en la Fase 1 | Detectados | Falsos positivos | No detectados (causa) | Artefactos de `vite preview` |
|---|---|---|---|---|---|
| Juice Shop | 4 | 4 | 0 | 0 | — (los headers son de la app) |
| App A | 0 | 0 | 0 | 0 | 6 (5 headers y CORS) |
| App B | 0 | 0 | 0 | 1 discutible: la clave de ofuscación (la regla no lo cubre) | 5 |
| App C | 1 (desde el 2026-12-07) | 1: script de terceros sin versión | 0 | 0 (el 2026-12-05 fue 1: no había chequeo de SRI) | 5 (coinciden con la config de deploy) |

Qué dice esto, y qué no:

- **Lo que se ejercitó es poco.** Recall de 4 de 4 en una sola app. Solo la regla genérica de
  secretos tuvo un caso positivo (las reglas por proveedor no tuvieron ninguno). Ninguna app mandó
  `Set-Cookie`, así que el chequeo de cookies no se probó de verdad, y TLS no corrió (todo es HTTP
  local). En las apps reales, 0 falsos positivos en secretos significa que no marcó nada en tres
  bundles reales sin claves.
- **El ruido real son los headers en local:** en las apps estáticas, todos los hallazgos (5 o 6 por
  app) hablan de `vite preview` y no de la app. El reporte debería decirlo cuando el objetivo es
  local, o leer la config de deploy (`vercel.json`, `netlify.toml`, `_headers`), que es la
  idea 2 de abajo. En App C esa lectura hubiera confirmado los headers faltantes.
- **Las apps reales sin backend casi no tienen superficie para la Fase 1:** no meten claves en el
  bundle (el usuario trae las suyas, o las lee código de servidor). Lo que se encontró a mano (claves
  de usuario en `localStorage`, scripts de terceros sin SRI, una dependencia con avisos) caía fuera
  de los chequeos. Desde el 2026-12-07 el script de terceros ya lo detecta el chequeo de SRI; lo
  demás sigue afuera.

Ideas que salen de la medición, sin implementar:

1. Avisar en el reporte que, con un objetivo local, los headers son los del servidor de desarrollo.
2. Chequeo estático de la config de deploy del repo.
3. Chequeo pasivo de scripts de otros dominios sin `integrity` (sale del mismo `index.html`). Hecho
   el 2026-12-07: `vibescan/checks/sri.py`, ver el reescaneo en el resultado de arriba.
4. Escaneo de dependencias con OSV-Scanner sobre el lockfile (paso opcional del lab).

## Cambios que pidió la medición

- **Guard:** el chequeo de caracteres de ancho cero ya no marca el ZWJ (U+200D) entre emojis
  (con o sin selector de variación antes). Sigue marcándolo en cualquier otro lugar, igual que el
  resto de los invisibles. Tests: `test_zero_width_joiner_inside_emoji_is_not_flagged`.
- **Guard, dos huecos que salieron al correrlo:**
  - No reconocía la config de Bolt (`.bolt/`, que trae una de las apps). Ahora se marca para revisar y se
    renombra a `*.untrusted`.
  - Después del rename, la regla de config de agente peligrosa ya no miraba `.claude.untrusted`, así
    que una segunda pasada salía limpia aunque el archivo siguiera ahí. Ahora la revisa igual, y la
    carpeta renombrada figura como INFO (`config-neutralizada`).
  - Tests: `test_bolt_config_is_flagged_for_review` y
    `test_neutralized_agent_config_is_still_checked`, más un caso nuevo en
    `test_agent_configs_are_neutralized`.
- **Docker:** `lab/Dockerfile.app` quedó probado. Se sumaron `lab/Dockerfile.app-yarn` (usado en App
  C) y `lab/Dockerfile.app-bun`. Este último instala con bun y valida el lockfile, pero todavía no
  terminó un build con un repo real. Los tres usan su propio
  `.dockerignore`, que deja afuera `.git`, `node_modules`, `dist`, `.env` y las configs `*.untrusted`.
