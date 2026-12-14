# Reporte de seguridad en palabras simples: localhost:3000

_Redactado por un LLM (claude-opus-5-5) a partir de `findings.json`, el 2026-12-06. Cada punto dice qué hallazgos del reporte técnico (`reporte.md`) lo respaldan. El LLM no hizo ningún pedido al sitio._

## En resumen

Tu app no muestra problemas graves en este escaneo. Lo más importante es revisar una posible contraseña que quedó escrita en el código que se descarga en el navegador, donde cualquiera puede verla. Además falta una protección del navegador contra código inyectado (CSP) y hay dos ajustes menores de configuración. Varias cosas ya están bien, como la protección contra clickjacking y otros headers básicos.

## Importante

### 1. Posible contraseña visible en el código de tu sitio

**Qué pasa:** En el archivo JavaScript principal que se descarga en el navegador encontramos un valor que parece aleatorio, guardado en una variable con nombre de contraseña. Por el nombre podría ser una contraseña de pruebas, así que puede no ser grave. No la probamos.

**Por qué importa:** Todo lo que está en ese archivo lo puede leer cualquier visitante. Si es una contraseña real (de un usuario, un panel o un servicio), alguien podría usarla para entrar donde no debe. Si es así, tratalo como urgente.

**Qué hacer:** 1) Buscá esa variable en tu código y averiguá qué es. 2) Si es una contraseña real, cambiala ya en el servicio donde se usa. 3) Sacala del código del navegador: los secretos tienen que vivir en el servidor, en variables de entorno. 4) Si era solo un dato de prueba sin uso real, borralo igual del código que se publica, o ignorá este hallazgo.

_Respaldo en el reporte técnico: F2: Posible secreto en el código (valor aleatorio con nombre de clave) (severidad Media)._

### 2. Falta la protección contra código inyectado (CSP)

**Qué pasa:** Tu página no envía la CSP (Content-Security-Policy). Es una instrucción que le dice al navegador de qué sitios puede cargar scripts.

**Por qué importa:** Si alguien logra meter código malicioso en tu página (un ataque llamado XSS), el navegador lo ejecuta sin frenos. Ese código podría robar sesiones o datos de tus usuarios. La CSP no evita el error de origen, pero limita mucho el daño.

**Qué hacer:** Agregá el header Content-Security-Policy. Un buen punto de partida es: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'. Después sumá los dominios que tu app usa de verdad (por ejemplo Supabase, Stripe o analytics). Probalo primero en modo Content-Security-Policy-Report-Only, que solo avisa sin bloquear, para no romper nada.

_Respaldo en el reporte técnico: F1: Falta la política de seguridad de contenido (CSP) (severidad Media)._

## Mejoras recomendadas

### 3. Cualquier sitio puede leer tu página principal (CORS abierto)

**Qué pasa:** Tu página principal le dice al navegador que cualquier otro sitio web puede leer su contenido. Esto se llama CORS (las reglas que deciden qué sitios pueden pedir datos al tuyo).

**Por qué importa:** Si la página es pública, no pasa nada grave. El riesgo es que esta configuración abierta se aplique a todo el sitio y termine incluyendo partes con datos privados.

**Qué hacer:** Limitá el header Access-Control-Allow-Origin solo a los sitios que lo necesiten, o quitalo de las páginas HTML. Si tu herramienta lo puso por defecto en todo el sitio, revisá esa configuración.

_Respaldo en el reporte técnico: F3: La página principal permite CORS desde cualquier sitio (severidad Baja)._

### 4. Falta la política de referencia (Referrer-Policy)

**Qué pasa:** Tu página no le indica al navegador cuánta información compartir cuando un usuario hace clic hacia otro sitio.

**Por qué importa:** Sin esta regla, el otro sitio puede ver la dirección completa desde la que venía el usuario. A veces esas direcciones incluyen IDs o códigos que no deberían salir de tu app.

**Qué hacer:** Agregá el header Referrer-Policy: strict-origin-when-cross-origin (o no-referrer si querés no compartir nada).

_Respaldo en el reporte técnico: F4: Falta Referrer-Policy (severidad Baja)._

## Advertencias sobre los datos

- El escaneo se hizo sobre una versión local (localhost) de la app. Los datos indican que los headers son de la app, pero conviene confirmar que el sitio publicado se comporta igual.
- El escaneo fue limitado: solo revisó la página principal y sus archivos JS/CSS, sin iniciar sesión, sin probar formularios ni rutas ocultas, y sin descargar los JS que se cargan de forma dinámica. Que no aparezcan más problemas no significa que no existan.
- La posible contraseña (F2) no se probó contra ningún servicio, así que no sabemos si es real.

## Qué no revisó este escaneo

- Solo se hicieron pedidos GET a la página principal y a los JS/CSS que ella referencia, en el mismo host.
- No se probaron rutas ocultas (/.env, /.git), formularios, inyecciones ni fuzzing.
- No se inició sesión: lo que está detrás del login no se revisó.
- CORS se evaluó solo con los headers recibidos (sin enviar Origin).
- Los JS que se cargan dinámicamente (chunks de import()) no se descargaron.
- Ninguna clave encontrada se usó ni se validó contra su proveedor.
