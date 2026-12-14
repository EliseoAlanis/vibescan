# Reporte de seguridad: 127.0.0.1:8765

- **Objetivo:** `http://127.0.0.1:8765`
- **Fecha:** 2026-12-14T12:33:52+00:00 (UTC)
- **Pedidos realizados:** 4 (detalle en `requests.jsonl`)
- **Archivos analizados:** 4

## Resumen

Encontramos 13 problema(s) a corregir, 7 de prioridad alta o crítica. Lo más urgente: Clave de API de OpenAI expuesta; Clave privada (PEM) expuesta; Clave secreta de AWS expuesta. Además, 6 hallazgo(s) dependen del hosting: confirmalos en el sitio publicado (mirá el aviso).

| Severidad | Cantidad |
|---|---|
| Crítica | 5 |
| Alta | 2 |
| Media | 4 |
| Baja | 8 |
| Informativa | 2 |

**Avisos:**

- El objetivo es local: los headers de seguridad y el CORS son los que manda el servidor que corre en esta máquina. Si en producción la app es un sitio estático servido por un hosting (Vercel, Netlify, etc.) y en local la sirve un servidor de desarrollo (por ejemplo vite preview), esos hallazgos hablan del servidor local y no del sitio publicado: confirmalos en el sitio real o en la config de deploy (vercel.json, netlify.toml, _headers). Si la app tiene su propio servidor (Express, etc.), sí son los de la app.

## Hallazgos

### Severidad Crítica

#### Crítica 1. Clave de API de OpenAI expuesta (F1)

**Dónde:**
- `http://127.0.0.1:8765/assets/vendor.min.js (línea 1, columna 274)`

**Evidencia** (los secretos se muestran enmascarados):

```text
sk-proj-...GHIJ (58 caracteres)
```

**Qué significa:** Con esta clave cualquiera puede usar tu cuenta de OpenAI y gastar tu crédito. Cualquiera que abra tu sitio puede verla en el código.

**Cómo arreglarlo:** 1) Asumí que la clave ya está comprometida: revocala y generá una nueva en el panel del proveedor. 2) Mové el código que la usa al servidor (Supabase Edge Function, API route o backend) y leela de una variable de entorno secreta del servidor. 3) Nunca la pongas en variables con prefijo VITE_, NEXT_PUBLIC_ o similares: esas terminan en el código que descarga el navegador.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app hay una clave secreta de OpenAI expuesta en el código que se envía al navegador (aparece en: http://127.0.0.1:8765/assets/vendor.min.js). No la copies ni la repitas en tu respuesta. Necesito que: 1) encuentres todos los lugares donde se usa, incluidas variables de entorno con prefijo VITE_, NEXT_PUBLIC_ o similares que terminan en el bundle del frontend; 2) muevas toda llamada que la use a código de servidor (una Supabase Edge Function, una API route o el backend) que la lea de una variable de entorno secreta; 3) cambies el frontend para que llame a ese endpoint, verificando que el usuario esté autenticado y limitando lo que puede hacer; 4) confirmes que la clave ya no aparece en ningún archivo del build. Yo voy a revocar la clave vieja y crear una nueva en el panel de OpenAI.
```

#### Crítica 2. Clave privada (PEM) expuesta (F2)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 16, columna 22)`

**Evidencia** (los secretos se muestran enmascarados):

```text
-----BEGIN RSA PRIVATE KEY-----
```

**Qué significa:** Hay una clave privada criptográfica dentro de un archivo que descarga cualquier visitante. Con ella alguien puede firmar o descifrar en tu nombre (tokens, certificados, accesos SSH, etc.).

**Cómo arreglarlo:** Revocá ese par de claves y generá uno nuevo. La clave privada solo debe vivir en el servidor o en un gestor de secretos, nunca en el frontend.

**Prompt para pegar en Lovable/Cursor:**

```text
En el código que mi app envía al navegador hay una clave privada PEM (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies ni la repitas. Necesito que: 1) me digas para qué se usa (firmar tokens, un certificado, SSH, una cuenta de servicio de Google, etc.); 2) muevas toda operación que la use a código de servidor que la lea de una variable de entorno o gestor de secretos; 3) la elimines de todos los archivos del frontend y del build. Yo voy a revocar ese par de claves y generar uno nuevo.
```

#### Crítica 3. Clave secreta de AWS expuesta (F3)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 6, columna 32)`

**Evidencia** (los secretos se muestran enmascarados):

```text
FAKEfake...0000 (40 caracteres)
```

**Qué significa:** Junto con el ID de acceso, permite usar tu cuenta de AWS con los permisos de esa clave (leer buckets, crear servidores a tu costo). Cualquiera que abra tu sitio puede verla en el código.

**Cómo arreglarlo:** 1) Asumí que la clave ya está comprometida: revocala y generá una nueva en el panel del proveedor. 2) Mové el código que la usa al servidor (Supabase Edge Function, API route o backend) y leela de una variable de entorno secreta del servidor. 3) Nunca la pongas en variables con prefijo VITE_, NEXT_PUBLIC_ o similares: esas terminan en el código que descarga el navegador.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app hay una clave secreta de AWS expuesta en el código que se envía al navegador (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies ni la repitas en tu respuesta. Necesito que: 1) encuentres todos los lugares donde se usa, incluidas variables de entorno con prefijo VITE_, NEXT_PUBLIC_ o similares que terminan en el bundle del frontend; 2) muevas toda llamada que la use a código de servidor (una Supabase Edge Function, una API route o el backend) que la lea de una variable de entorno secreta; 3) cambies el frontend para que llame a ese endpoint, verificando que el usuario esté autenticado y limitando lo que puede hacer; 4) confirmes que la clave ya no aparece en ningún archivo del build. Yo voy a revocar la clave vieja y crear una nueva en el panel de AWS.
```

#### Crítica 4. Clave secreta de Stripe (modo live) expuesta (F4)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 4, columna 28)`

**Evidencia** (los secretos se muestran enmascarados):

```text
sk_live_...Real (44 caracteres)
```

**Qué significa:** Con esta clave alguien puede operar tu cuenta de Stripe: ver clientes, crear cobros y hacer reembolsos. Cualquiera que abra tu sitio puede verla en el código.

**Cómo arreglarlo:** 1) Asumí que la clave ya está comprometida: revocala y generá una nueva en el panel del proveedor. 2) Mové el código que la usa al servidor (Supabase Edge Function, API route o backend) y leela de una variable de entorno secreta del servidor. 3) Nunca la pongas en variables con prefijo VITE_, NEXT_PUBLIC_ o similares: esas terminan en el código que descarga el navegador.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app hay una clave secreta de Stripe expuesta en el código que se envía al navegador (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies ni la repitas en tu respuesta. Necesito que: 1) encuentres todos los lugares donde se usa, incluidas variables de entorno con prefijo VITE_, NEXT_PUBLIC_ o similares que terminan en el bundle del frontend; 2) muevas toda llamada que la use a código de servidor (una Supabase Edge Function, una API route o el backend) que la lea de una variable de entorno secreta; 3) cambies el frontend para que llame a ese endpoint, verificando que el usuario esté autenticado y limitando lo que puede hacer; 4) confirmes que la clave ya no aparece en ningún archivo del build. Yo voy a revocar la clave vieja y crear una nueva en el panel de Stripe.
```

#### Crítica 5. Clave service_role de Supabase expuesta (F5)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 7, columna 36)`

**Evidencia** (los secretos se muestran enmascarados):

```text
eyJhbGci...id00 (220 caracteres)
```

**Qué significa:** La clave service_role se saltea TODAS las políticas RLS. Con ella cualquiera que abra tu sitio puede leer, modificar o borrar toda tu base de datos, incluidos los datos de todos tus usuarios.

**Cómo arreglarlo:** 1) Rotá la clave ya (Supabase > Project Settings > API; si tu proyecto usa claves JWT, rotá el JWT secret). 2) En el frontend usá solo la anon/publishable key. 3) Lo que de verdad necesite privilegios, movelo a una Edge Function que lea SUPABASE_SERVICE_ROLE_KEY de los secretos del servidor. 4) Verificá que todas las tablas tengan RLS activado.

**Prompt para pegar en Lovable/Cursor:**

```text
Mi frontend expone la clave service_role de Supabase (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies ni la repitas. Necesito que: 1) elimines todo uso de la service_role en el código del cliente y uses solo la anon key; 2) muevas a Supabase Edge Functions las operaciones que realmente necesitan privilegios de administrador, leyendo la clave desde los secretos de la función y verificando el usuario que llama; 3) revises que todas las tablas tengan RLS activado con políticas que limiten cada fila a su dueño; 4) confirmes que la clave ya no aparece en el build. Yo voy a rotar la clave en el panel de Supabase.
```

### Severidad Alta

#### Alta 1. Cookie 'session_id' sin flags de seguridad (F6)

**Dónde:**
- `http://127.0.0.1:8765/`

**Evidencia** (los secretos se muestran enmascarados):

```text
Set-Cookie: session_id=<valor oculto>; path=/
```

**Qué significa:** La cookie 'session_id' (parece de sesión): le falta Secure (puede viajar por HTTP sin cifrar); le falta HttpOnly (cualquier script de la página puede leerla); le falta SameSite (se envía en pedidos que vienen de otros sitios). Si es la sesión del usuario, alguien que la robe puede entrar a su cuenta. Nota: el objetivo es local por HTTP; en producción con HTTPS Secure es obligatorio.

**Cómo arreglarlo:** Al crear la cookie 'session_id', agregale: Secure, HttpOnly, SameSite=Lax. HttpOnly solo puede omitirse si tu JavaScript realmente necesita leerla.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app se crea la cookie 'session_id' sin los flags de seguridad necesarios (Secure, HttpOnly, SameSite=Lax). Buscá en el código (backend, middleware, Edge Functions o librería de auth) dónde se setea y configurala con Secure, HttpOnly y SameSite=Lax (o Strict si no rompe el login). Si el JavaScript del frontend la lee, explicame por qué y si se puede evitar.
```

#### Alta 2. ID de clave de acceso de AWS expuesto (F7)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 5, columna 28)`

**Evidencia** (los secretos se muestran enmascarados):

```text
AKIAF...2345 (20 caracteres)
```

**Qué significa:** Por sí solo no alcanza para entrar, pero casi siempre viaja junto a la clave secreta; con las dos, alguien puede usar tu cuenta de AWS. Cualquiera que abra tu sitio puede verla en el código.

**Cómo arreglarlo:** 1) Asumí que la clave ya está comprometida: revocala y generá una nueva en el panel del proveedor. 2) Mové el código que la usa al servidor (Supabase Edge Function, API route o backend) y leela de una variable de entorno secreta del servidor. 3) Nunca la pongas en variables con prefijo VITE_, NEXT_PUBLIC_ o similares: esas terminan en el código que descarga el navegador.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app hay una clave secreta de AWS expuesta en el código que se envía al navegador (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies ni la repitas en tu respuesta. Necesito que: 1) encuentres todos los lugares donde se usa, incluidas variables de entorno con prefijo VITE_, NEXT_PUBLIC_ o similares que terminan en el bundle del frontend; 2) muevas toda llamada que la use a código de servidor (una Supabase Edge Function, una API route o el backend) que la lea de una variable de entorno secreta; 3) cambies el frontend para que llame a ese endpoint, verificando que el usuario esté autenticado y limitando lo que puede hacer; 4) confirmes que la clave ya no aparece en ningún archivo del build. Yo voy a revocar la clave vieja y crear una nueva en el panel de AWS.
```

### Severidad Media

#### Media 1. CORS abierto a cualquier sitio y con credenciales (F8)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Evidencia** (los secretos se muestran enmascarados):

```text
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
```

**Qué significa:** Tu servidor dice que cualquier sitio web puede leer sus respuestas y además habilita credenciales (cookies). Los navegadores bloquean esta combinación exacta, pero suele ser señal de una configuración CORS copiada sin revisar, que en otros endpoints (por ejemplo tu API) puede terminar permitiendo que un sitio malicioso lea datos de tus usuarios.

**Cómo arreglarlo:** Definí una lista explícita de orígenes permitidos y activá credenciales solo para ellos.

**Prompt para pegar en Lovable/Cursor:**

```text
Mi servidor responde con Access-Control-Allow-Origin: * junto con Access-Control-Allow-Credentials: true. Buscá en el backend, Edge Functions, middleware o configuración del hosting dónde se setean los headers CORS. Reemplazá el comodín por una lista explícita de los orígenes de mi frontend, y usá Access-Control-Allow-Credentials: true solo si realmente hace falta mandar cookies entre dominios.
```

#### Media 2. Falta la política de seguridad de contenido (CSP) (F9)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Qué significa:** La CSP le dice al navegador de dónde puede cargar scripts. Sin ella, si alguien logra inyectar código en tu página (XSS), el navegador lo ejecuta sin restricciones.

**Cómo arreglarlo:** Agregá el header Content-Security-Policy. Empezá con algo como "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" y sumá los dominios que tu app realmente usa (Supabase, Stripe, analytics). Probalo primero con Content-Security-Policy-Report-Only.

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá un header Content-Security-Policy a mi app. Revisá el código para listar todos los dominios externos que usa (APIs, Supabase, fuentes, analytics, pagos) y armá una política estricta: default-src 'self', script-src sin 'unsafe-inline' ni 'unsafe-eval', object-src 'none', base-uri 'self', frame-ancestors 'none'. La estoy probando en local (http://127.0.0.1:8765), así que aplicalo en la config del hosting donde se publica: vercel.json (clave "headers") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Media 3. La página puede mostrarse dentro de otro sitio (clickjacking) (F10)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Qué significa:** Otro sitio podría cargar tu app en un marco invisible y engañar a tus usuarios para que hagan clic en botones (borrar, pagar, aceptar) sin darse cuenta.

**Cómo arreglarlo:** Agregá X-Frame-Options: DENY (o SAMEORIGIN) y/o frame-ancestors 'none' en la CSP.

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá a todas las respuestas de mi app los headers X-Frame-Options: DENY y Content-Security-Policy con frame-ancestors 'none' (si ya hay CSP, sumá esa directiva). La estoy probando en local (http://127.0.0.1:8765), así que aplicalo en la config del hosting donde se publica: vercel.json (clave "headers") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Media 4. Posible secreto en el código (valor aleatorio con nombre de clave) (F11)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 14, columna 22)`

**Evidencia** (los secretos se muestran enmascarados):

```text
ADMIN_TOKEN = q8Zr4Lw...c5Je (31 caracteres)
```

**Qué significa:** Encontramos un valor que parece aleatorio asignado a una variable con nombre de secreto (token, password, api key...). Puede ser una clave real que cualquiera ve en el código de tu sitio.

**Cómo arreglarlo:** Confirmá qué es. Si es un secreto, rotalo y movelo al servidor; si es un valor público, podés ignorar este hallazgo.

**Prompt para pegar en Lovable/Cursor:**

```text
En el código del frontend de mi app hay un valor que parece un secreto (aparece en: http://127.0.0.1:8765/assets/app.js). No lo copies. Decime qué es y, si es una credencial, movela a una función de servidor que la lea de una variable de entorno secreta, y asegurate de que no quede en el build.
```

### Severidad Baja

#### Baja 1. Falta Permissions-Policy (F12)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Qué significa:** Este header limita qué funciones del navegador (cámara, micrófono, ubicación) puede usar la página. Sin él, un script inyectado o de terceros podría pedirlas.

**Cómo arreglarlo:** Agregá Permissions-Policy: camera=(), microphone=(), geolocation=() (habilitá solo lo que uses).

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá el header Permissions-Policy a mi app desactivando todo lo que no use, por ejemplo camera=(), microphone=(), geolocation=(), payment=(). Revisá el código por si alguna función realmente las necesita. La estoy probando en local (http://127.0.0.1:8765), así que aplicalo en la config del hosting donde se publica: vercel.json (clave "headers") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Baja 2. Falta Referrer-Policy (F13)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Qué significa:** Cuando un usuario sale de tu sitio, el navegador puede contarle al otro sitio la URL completa desde la que venía (que a veces incluye IDs o tokens).

**Cómo arreglarlo:** Agregá Referrer-Policy: strict-origin-when-cross-origin (o no-referrer).

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá el header Referrer-Policy: strict-origin-when-cross-origin a todas las respuestas de mi app. La estoy probando en local (http://127.0.0.1:8765), así que aplicalo en la config del hosting donde se publica: vercel.json (clave "headers") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Baja 3. Falta X-Content-Type-Options: nosniff (F14)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Qué significa:** Sin este header, el navegador puede 'adivinar' el tipo de un archivo y terminar ejecutando como script algo que no debía.

**Cómo arreglarlo:** Agregá X-Content-Type-Options: nosniff.

**Prompt para pegar en Lovable/Cursor:**

```text
Agregá el header X-Content-Type-Options: nosniff a todas las respuestas de mi app. La estoy probando en local (http://127.0.0.1:8765), así que aplicalo en la config del hosting donde se publica: vercel.json (clave "headers") en Vercel, netlify.toml o public/_headers en Netlify, o el servidor propio si lo tiene; si no sabés cuál es, preguntame. No cambies solo el servidor de desarrollo. Aplicalo a todas las rutas y no rompas nada de lo que ya funciona.
```

#### Baja 4. Clave de API de Google/Firebase visible (F15)

**Dónde:**
- `http://127.0.0.1:8765/ (línea 11, columna 58)`

**Evidencia** (los secretos se muestran enmascarados):

```text
AIzaSyFA...000x (39 caracteres)
```

**Qué significa:** En apps con Firebase esta clave es pública por diseño (identifica tu proyecto). El riesgo es que no esté restringida y alguien la use para APIs pagas (como Maps) a tu costo, o que las reglas de Firestore/Storage estén abiertas.

**Cómo arreglarlo:** En Google Cloud Console restringila por dominio (HTTP referrers) y por API. Revisá que las reglas de seguridad de Firestore y Storage no permitan lectura/escritura pública.

**Prompt para pegar en Lovable/Cursor:**

```text
Mi app tiene una clave de API de Google/Firebase en el frontend (aparece en: http://127.0.0.1:8765/). No la copies. Explicame paso a paso cómo restringirla en Google Cloud Console por dominio y por API, y revisá las reglas de seguridad de Firestore y Storage del proyecto para que nadie pueda leer o escribir sin estar autenticado y autorizado.
```

#### Baja 5. Clave de API de Google/Firebase visible (F16)

**Dónde:**
- `http://127.0.0.1:8765/assets/app.js (línea 10, columna 12)`

**Evidencia** (los secretos se muestran enmascarados):

```text
AIzaSyFA...0000 (39 caracteres)
```

**Qué significa:** En apps con Firebase esta clave es pública por diseño (identifica tu proyecto). El riesgo es que no esté restringida y alguien la use para APIs pagas (como Maps) a tu costo, o que las reglas de Firestore/Storage estén abiertas.

**Cómo arreglarlo:** En Google Cloud Console restringila por dominio (HTTP referrers) y por API. Revisá que las reglas de seguridad de Firestore y Storage no permitan lectura/escritura pública.

**Prompt para pegar en Lovable/Cursor:**

```text
Mi app tiene una clave de API de Google/Firebase en el frontend (aparece en: http://127.0.0.1:8765/assets/app.js). No la copies. Explicame paso a paso cómo restringirla en Google Cloud Console por dominio y por API, y revisá las reglas de seguridad de Firestore y Storage del proyecto para que nadie pueda leer o escribir sin estar autenticado y autorizado.
```

#### Baja 6. Script de un CDN con versión fija y sin integrity (SRI) (F17)

**Dónde:**
- `https://cdn.example.test/npm/chartlib@3.1.0/dist/chartlib.min.js`

**Evidencia** (los secretos se muestran enmascarados):

```text
<script src="https://cdn.example.test/npm/chartlib@3.1.0/dist/chartlib.min.js"> (sin integrity)
```

**Qué significa:** Tu página carga código de otro dominio (un CDN) sin verificar que sea el que esperás. Si ese CDN es atacado o la URL cambia de dueño, el código que recibas puede ser otro, y se ejecuta en tu página con acceso a todo lo que ve el usuario (sesión, formularios, datos). Como el script tiene una versión fija, su contenido no debería cambiar nunca, y el navegador puede comprobarlo con un hash.

**Cómo arreglarlo:** Agregale a cada una de esas etiquetas script el atributo integrity con el hash del archivo y crossorigin="anonymous". cdnjs, jsDelivr y unpkg muestran el valor listo para copiar (o se calcula con: openssl dgst -sha384 -binary archivo.js | openssl base64 -A). Si actualizás la versión, actualizá también el hash. Otra opción: instalar la librería con npm y que entre en tu bundle.

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app se cargan estos scripts de un CDN con versión fija pero sin el atributo integrity: https://cdn.example.test/npm/chartlib@3.1.0/dist/chartlib.min.js. Buscá dónde se agregan (index.html, layout, componente de <head>) y agregales integrity con el hash SHA-384 correcto de esa versión exacta y crossorigin="anonymous". Si la librería se puede instalar con npm e importar desde el código, proponeme esa alternativa.
```

#### Baja 7. Script de un tercero que se actualiza solo (F18)

**Dónde:**
- `https://maps.example.test/maps/api/js?[query oculta]`

**Evidencia** (los secretos se muestran enmascarados):

```text
<script src="https://maps.example.test/maps/api/js?[query oculta]"> (sin integrity)
```

**Qué significa:** Tu página carga código de otro proveedor sin versión fija: el proveedor lo cambia cuando quiere y el navegador ejecuta lo que reciba, con acceso a todo lo que ve el usuario. Acá SRI (el atributo integrity) no aplica: un hash fijo rompería el script en la próxima actualización. Es normal en servicios como Stripe o Google Maps, pero es confianza total en ese proveedor.

**Cómo arreglarlo:** Este proveedor ejecuta código en tu página; si no lo necesitás en producción, sacalo. Si lo necesitás, cargalo solo en las páginas que lo usan y limitá los dominios de scripts con una Content-Security-Policy (script-src).

**Prompt para pegar en Lovable/Cursor:**

```text
En mi app se cargan estos scripts de terceros sin versión fija: https://maps.example.test/maps/api/js?[query oculta]. Para cada uno, decime para qué se usa y si hace falta en producción. Si es una herramienta de desarrollo, de la plataforma con la que hice la app o algo que ya no se usa, sacalo del build de producción. Si hace falta, cargalo solo en las páginas que lo usan. No le agregues integrity: el proveedor lo actualiza y se rompería.
```

#### Baja 8. Tu código referencia 2 scripts de terceros (F19)

**Dónde:**
- `https://www.googletagmanager.com/gtm.js en http://127.0.0.1:8765/ (línea 20, columna 16)`
- `https://js.stripe.com/v3 en http://127.0.0.1:8765/assets/app.js (línea 23, columna 24)`

**Evidencia** (los secretos se muestran enmascarados):

```text
Google Tag Manager: https://www.googletagmanager.com/gtm.js
Stripe.js: https://js.stripe.com/v3
```

**Qué significa:** El código de tu app tiene la dirección del script de Google Tag Manager, Stripe.js. Estos scripts no están en el HTML: los agrega el propio código mientras la página corre (por ejemplo loadStripe() o el fragmento de Google Tag Manager). Es código del proveedor que se ejecuta en tu página con acceso a todo lo que ve el usuario, y el proveedor lo cambia cuando quiere, así que SRI (el atributo integrity) no aplica. Que la dirección esté en el código no garantiza que se cargue siempre: puede depender de la página o de una acción del usuario.

**Cómo arreglarlo:** Este proveedor ejecuta código en tu página; si no lo necesitás en producción, sacalo. Si lo necesitás, cargalo solo en las páginas que lo usan y limitá los dominios de scripts con una Content-Security-Policy (script-src).

**Prompt para pegar en Lovable/Cursor:**

```text
El código de mi app referencia estos scripts de terceros, que se cargan mientras la página corre: https://www.googletagmanager.com/gtm.js (Google Tag Manager), https://js.stripe.com/v3 (Stripe.js). Para cada uno, mostrame dónde se carga (librería, componente o fragmento del HTML), para qué se usa y si hace falta en producción. Si es una herramienta de desarrollo, de la plataforma con la que hice la app o algo que ya no se usa, sacalo del build de producción. Si hace falta, cargalo solo en las páginas que lo usan.
```

### Severidad Informativa

#### Informativa 1. El servidor anuncia su tecnología (X-Powered-By) (F20)

> **Ojo:** Objetivo local: esto lo manda el servidor local. Si en producción la app la sirve un hosting, confirmalo en el sitio publicado antes de tratarlo como real.

**Dónde:**
- `http://127.0.0.1:8765/`

**Evidencia** (los secretos se muestran enmascarados):

```text
X-Powered-By: Express
```

**Qué significa:** No es una vulnerabilidad en sí, pero le ahorra trabajo a un atacante que busca fallas conocidas de esa tecnología.

**Cómo arreglarlo:** Desactivá el header X-Powered-By en el servidor.

**Prompt para pegar en Lovable/Cursor:**

```text
Desactivá el header X-Powered-By en el servidor de mi app (por ejemplo app.disable('x-powered-by') en Express).
```

#### Informativa 2. Clave anon/publishable de Supabase (pública por diseño) (F21)

**Dónde:**
- `http://127.0.0.1:8765/ (línea 26, columna 25)`

**Evidencia** (los secretos se muestran enmascarados):

```text
eyJhbGci...id00 (209 caracteres)
```

**Qué significa:** Esta clave está pensada para estar en el frontend, así que no es un problema en sí. Lo que protege tus datos son las políticas RLS (Row Level Security): si alguna tabla no tiene RLS, cualquiera con esta clave puede leerla o modificarla.

**Cómo arreglarlo:** No hace falta ocultar esta clave. Verificá que TODAS las tablas del esquema public tengan RLS activado y políticas correctas. Probalo con `vibescan scan <host> --pruebas <config>` y dos usuarios de prueba que crees vos (README, sección Pruebas con usuarios): revisa RLS e IDOR en solo lectura.

**Prompt para pegar en Lovable/Cursor:**

```text
Revisá mi proyecto de Supabase: listá todas las tablas del esquema public e indicá cuáles tienen RLS desactivado o políticas demasiado abiertas (por ejemplo USING (true)). Para cada tabla proponé políticas RLS que limiten cada fila a su dueño (auth.uid()) y explicame qué datos quedarían expuestos hoy con la anon key. No cambies la anon key: es pública por diseño.
```

## Lo que está bien

- TLS: no aplica (objetivo local servido por HTTP, sin HTTPS).
- HSTS: no aplica (objetivo local servido por HTTP).
- Cookie 'prefs' con Secure, HttpOnly y SameSite.
- El script https://cdn.example.test/lib.js tiene integrity (SRI).

## Recursos no analizados

- `https://cdn.example.test/lib.js`: otro host o esquema: fuera de alcance
- `https://maps.example.test/maps/api/js?[query oculta]`: otro host o esquema: fuera de alcance
- `https://cdn.example.test/npm/chartlib@3.1.0/dist/chartlib.min.js`: otro host o esquema: fuera de alcance
- `https://fonts.example.test/css2?[query oculta]`: otro host o esquema: fuera de alcance

## Alcance y límites de este escaneo

- Solo se hicieron pedidos GET a la página principal y a los JS/CSS que ella referencia, en el mismo host.
- No se probaron rutas ocultas (/.env, /.git), formularios, inyecciones ni fuzzing.
- No se inició sesión: lo que está detrás del login no se revisó.
- CORS se evaluó solo con los headers recibidos (sin enviar Origin).
- Los JS que se cargan dinámicamente (chunks de import()) no se descargaron.
- Ninguna clave encontrada se usó ni se validó contra su proveedor.

_Generado por vibescan. Archivos analizados: `http://127.0.0.1:8765/`, `http://127.0.0.1:8765/assets/styles.css?[query oculta]`, `http://127.0.0.1:8765/assets/vendor.min.js`, `http://127.0.0.1:8765/assets/app.js`_
