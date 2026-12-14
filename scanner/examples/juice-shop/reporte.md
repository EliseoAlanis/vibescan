# Reporte de seguridad: localhost:3000

- **Objetivo:** `http://localhost:3000`
- **Fecha:** 2026-12-07T20:02:29+00:00 (UTC)
- **Pedidos realizados:** 9 (detalle en `requests.jsonl`)
- **Archivos analizados:** 9

## Resumen

Encontramos 4 problema(s) a corregir, ninguno de prioridad alta o crítica.

| Severidad | Cantidad |
|---|---|
| Crítica | 0 |
| Alta | 0 |
| Media | 2 |
| Baja | 2 |
| Informativa | 0 |

**Avisos:**

- El objetivo es local: los headers de seguridad y el CORS son los que manda el servidor que corre en esta máquina. Si en producción la app es un sitio estático servido por un hosting (Vercel, Netlify, etc.) y en local la sirve un servidor de desarrollo (por ejemplo vite preview), esos hallazgos hablan del servidor local y no del sitio publicado: confirmalos en el sitio real o en la config de deploy (vercel.json, netlify.toml, _headers). Si la app tiene su propio servidor (Express, etc.), sí son los de la app.

## Hallazgos

### Severidad Media

#### Media 1. Falta la política de seguridad de contenido (CSP) (F1)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://localhost:3000/`

**Qué significa:** La CSP le dice al navegador de dónde puede cargar scripts. Sin ella, si alguien logra inyectar código en tu página (XSS), el navegador lo ejecuta sin restricciones.

**Cómo arreglarlo:** Agregá el header Content-Security-Policy. Empezá con algo como "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" y sumá los dominios que tu app realmente usa (Supabase, Stripe, analytics). Probalo primero con Content-Security-Policy-Report-Only.

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá un header Content-Security-Policy a mi app. Revisá el código para listar todos los dominios externos que usa (APIs, Supabase, fuentes, analytics, pagos) y armá una política estricta: default-src 'self', script-src sin 'unsafe-inline' ni 'unsafe-eval', object-src 'none', base-uri 'self', frame-ancestors 'none'. Mi app está desplegada en http://localhost:3000. Si el hosting es Vercel, usá vercel.json (clave "headers"); si es Netlify, netlify.toml o public/_headers; si es otro, decime exactamente dónde se configura. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Media 2. Posible secreto en el código (valor aleatorio con nombre de clave) (F2)

**Dónde:**
- `http://localhost:3000/main.js (línea 6482, columna 4845)`

**Evidencia** (los secretos se muestran enmascarados):

```text
testingPassword = IamU...ng (17 caracteres)
```

**Qué significa:** Encontramos un valor que parece aleatorio asignado a una variable con nombre de secreto (token, password, api key...). Puede ser una clave real que cualquiera ve en el código de tu sitio.

**Cómo arreglarlo:** Confirmá qué es. Si es un secreto, rotalo y movelo al servidor; si es un valor público, podés ignorar este hallazgo.

**Prompt para pegar en Lovable/Cursor:**

```text
En el código del frontend de mi app hay un valor que parece un secreto (aparece en: http://localhost:3000/main.js). No lo copies. Decime qué es y, si es una credencial, movela a una función de servidor que la lea de una variable de entorno secreta, y asegurate de que no quede en el build.
```

### Severidad Baja

#### Baja 1. La página principal permite CORS desde cualquier sitio (F3)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://localhost:3000/`

**Evidencia** (los secretos se muestran enmascarados):

```text
Access-Control-Allow-Origin: *
```

**Qué significa:** Cualquier sitio web puede leer el contenido de tu página principal. Si es contenido público no pasa nada, pero conviene que no sea la configuración por defecto de todo el sitio.

**Cómo arreglarlo:** Limitá Access-Control-Allow-Origin a los orígenes que lo necesiten (o quitalo de las páginas HTML).

**Prompt para pegar en Lovable/Cursor:**

```text
Mi página principal responde con Access-Control-Allow-Origin: *. Buscá en el backend, Edge Functions, middleware o configuración del hosting dónde se setean los headers CORS. Reemplazá el comodín por una lista explícita de los orígenes de mi frontend, y usá Access-Control-Allow-Credentials: true solo si realmente hace falta mandar cookies entre dominios.
```

#### Baja 2. Falta Referrer-Policy (F4)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://localhost:3000/`

**Qué significa:** Cuando un usuario sale de tu sitio, el navegador puede contarle al otro sitio la URL completa desde la que venía (que a veces incluye IDs o tokens).

**Cómo arreglarlo:** Agregá Referrer-Policy: strict-origin-when-cross-origin (o no-referrer).

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá el header Referrer-Policy: strict-origin-when-cross-origin a todas las respuestas de mi app. Mi app está desplegada en http://localhost:3000. Si el hosting es Vercel, usá vercel.json (clave "headers"); si es Netlify, netlify.toml o public/_headers; si es otro, decime exactamente dónde se configura. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

## Lo que está bien

- TLS: no aplica (objetivo local servido por HTTP, sin HTTPS).
- Protección contra clickjacking (X-Frame-Options o frame-ancestors).
- HSTS: no aplica (objetivo local servido por HTTP).
- X-Content-Type-Options: nosniff.
- Permissions-Policy presente.
- No se recibieron cookies en las respuestas analizadas.

## Recursos no analizados

- Ninguno.

## Alcance y límites de este escaneo

- Solo se hicieron pedidos GET a la página principal y a los JS/CSS que ella referencia, en el mismo host.
- No se probaron rutas ocultas (/.env, /.git), formularios, inyecciones ni fuzzing.
- No se inició sesión: lo que está detrás del login no se revisó.
- CORS se evaluó solo con los headers recibidos (sin enviar Origin).
- Los JS que se cargan dinámicamente (chunks de import()) no se descargaron.
- Ninguna clave encontrada se usó ni se validó contra su proveedor.

_Generado por vibescan. Archivos analizados: `http://localhost:3000/`, `http://localhost:3000/styles.css`, `http://localhost:3000/rolldown-runtime-BoHGiXSq.js`, `http://localhost:3000/chunk-DBPdFzgj.js`, `http://localhost:3000/chunk-ChpS9ZCw.js`, `http://localhost:3000/chunk-DUxhVIAN.js`, `http://localhost:3000/polyfills.js`, `http://localhost:3000/scripts.js`, `http://localhost:3000/main.js`_
