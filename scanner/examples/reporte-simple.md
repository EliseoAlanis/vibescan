# Reporte de seguridad en palabras simples: 127.0.0.1:8765

_Redactado por un LLM (claude-opus-5-5) a partir de `findings.json`, el 2026-12-14. Cada punto dice qué hallazgos del reporte técnico (`reporte.md`) lo respaldan. El LLM no hizo ningún pedido al sitio._

## En resumen

Tu app tiene un problema grave: en el código que descarga cualquier visitante hay varias claves secretas a la vista (Supabase con permisos totales, Stripe en modo real, OpenAI, AWS y una clave privada). Con ellas alguien podría leer o borrar tu base de datos, operar tu cuenta de Stripe o gastar tu dinero en OpenAI y AWS. Lo primero es cambiar esas claves hoy y sacarlas del frontend. Después conviene proteger la cookie de sesión y sumar algunas protecciones del navegador.

## Qué arreglar primero

### 1. La clave maestra de tu base de datos Supabase está a la vista

**Qué pasa:** En el archivo app.js encontramos la clave service_role de Supabase. Es la clave con permisos totales: se saltea todas las reglas de acceso (RLS, las reglas que dicen qué filas puede ver cada usuario). También aparece la clave anon, que sí está pensada para ser pública.

**Por qué importa:** Cualquiera que abra tu sitio puede copiar la service_role y leer, cambiar o borrar toda tu base de datos, incluidos los datos de todos tus usuarios.

**Qué hacer:** 1) Rotá la clave ya en Supabase > Project Settings > API (si tu proyecto usa claves JWT, rotá el JWT secret). 2) En el frontend dejá solo la clave anon/publishable. 3) Lo que necesite permisos especiales, movelo a una Edge Function que lea la clave service_role de los secretos del servidor. 4) Verificá que todas las tablas del esquema public tengan RLS activado y políticas correctas, porque eso es lo que realmente protege tus datos cuando usás la clave anon.

_Respaldo en el reporte técnico: F5: Clave service_role de Supabase expuesta (severidad Crítica); F21: Clave anon/publishable de Supabase (pública por diseño) (severidad Informativa)._

### 2. Claves de Stripe, OpenAI y AWS expuestas en el código

**Qué pasa:** En los archivos JavaScript del sitio (app.js y vendor.min.js) hay una clave secreta de Stripe en modo real, una clave de OpenAI y un par de claves de AWS (el ID y la clave secreta).

**Por qué importa:** Con la de Stripe alguien puede ver tus clientes, crear cobros o hacer reembolsos. Con la de OpenAI puede gastar tu crédito. Con las de AWS puede usar tu cuenta con los permisos de esa clave, por ejemplo leer archivos o crear servidores que pagás vos.

**Qué hacer:** 1) Asumí que las claves ya están comprometidas: revocalas y generá nuevas en el panel de Stripe, OpenAI y AWS. 2) Mové el código que las usa al servidor (una Edge Function de Supabase, una API route o tu backend) y leelas de variables de entorno secretas del servidor. 3) Nunca las pongas en variables con prefijo VITE_, NEXT_PUBLIC_ o similares: esas terminan en el código que descarga el navegador. 4) Revisá en cada panel si hubo uso o cobros que no reconocés.

_Respaldo en el reporte técnico: F4: Clave secreta de Stripe (modo live) expuesta (severidad Crítica); F1: Clave de API de OpenAI expuesta (severidad Crítica); F3: Clave secreta de AWS expuesta (severidad Crítica); F7: ID de clave de acceso de AWS expuesto (severidad Alta)._

### 3. Una clave privada está dentro de app.js

**Qué pasa:** En app.js hay una clave privada criptográfica (formato PEM). Es como la llave de una firma digital: sirve para firmar o descifrar en tu nombre.

**Por qué importa:** Quien la tenga puede hacerse pasar por vos o por tu servidor: firmar tokens de acceso, usar certificados o entrar por SSH, según para qué la uses.

**Qué hacer:** Averiguá para qué sirve esa clave, revocá ese par de claves y generá uno nuevo. La clave privada nueva tiene que quedar solo en el servidor o en un gestor de secretos, nunca en el frontend.

_Respaldo en el reporte técnico: F2: Clave privada (PEM) expuesta (severidad Crítica)._

## Importante

### 4. Posible token de administrador en el código

**Qué pasa:** En app.js hay una variable llamada ADMIN_TOKEN con un valor que parece aleatorio. El escáner no puede asegurar que sea un secreto real, por eso hay que confirmarlo.

**Por qué importa:** Si es un token real de administrador, cualquiera que mire el código podría usarlo para hacer acciones de admin en tu app.

**Qué hacer:** Confirmá qué es ese valor. Si es un secreto, cambialo y movelo al servidor como las otras claves. Si es un valor público, podés ignorar este punto.

_Respaldo en el reporte técnico: F11: Posible secreto en el código (valor aleatorio con nombre de clave) (severidad Media)._

### 5. La cookie de sesión no está protegida

**Qué pasa:** La cookie 'session_id', que parece ser la que mantiene a tus usuarios logueados, no tiene tres protecciones: Secure (que solo viaje por conexión cifrada), HttpOnly (que los scripts de la página no puedan leerla) y SameSite (que no se mande en pedidos que vienen de otros sitios).

**Por qué importa:** Si alguien logra robar esa cookie, puede entrar a la cuenta del usuario sin saber su contraseña.

**Qué hacer:** Donde tu servidor crea la cookie 'session_id', agregale Secure, HttpOnly y SameSite=Lax. Solo dejá afuera HttpOnly si tu JavaScript realmente necesita leerla. Tu cookie 'prefs' ya lo hace bien: podés usarla de modelo.

_Respaldo en el reporte técnico: F6: Cookie 'session_id' sin flags de seguridad (severidad Alta)._

### 6. Configuración CORS demasiado abierta

**Qué pasa:** CORS es la regla que dice qué otros sitios pueden leer las respuestas de tu servidor. El tuyo dice que cualquier sitio puede hacerlo y además permite mandar cookies.

**Por qué importa:** Los navegadores bloquean justo esta combinación, así que en esta página puntual el daño es limitado. Pero suele ser una configuración copiada sin revisar, y en otras rutas (como tu API) podría permitir que un sitio malicioso lea datos de tus usuarios.

**Qué hacer:** Definí una lista explícita de los dominios que pueden hablar con tu servidor (por ejemplo, solo tu propio sitio) y activá el envío de cookies solo para ellos.

_Respaldo en el reporte técnico: F8: CORS abierto a cualquier sitio y con credenciales (severidad Media)._

### 7. Faltan protecciones contra código inyectado y páginas falsas

**Qué pasa:** Tu sitio no manda la política de seguridad de contenido (CSP, una lista de dónde puede cargar scripts la página) ni ninguna protección para impedir que otro sitio muestre tu app dentro de un marco.

**Por qué importa:** Sin CSP, si alguien logra meter código en tu página, el navegador lo ejecuta sin freno. Sin protección de marcos, otro sitio podría poner tu app invisible encima de la suya y engañar a tus usuarios para que hagan clic en botones como pagar o borrar.

**Qué hacer:** 1) Agregá el header Content-Security-Policy. Empezá con algo como "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" y sumá los dominios que tu app realmente usa (Supabase, Stripe, Google Tag Manager, mapas). 2) Probala primero en modo Content-Security-Policy-Report-Only para no romper nada. 3) Agregá también X-Frame-Options: DENY.

_Respaldo en el reporte técnico: F9: Falta la política de seguridad de contenido (CSP) (severidad Media); F10: La página puede mostrarse dentro de otro sitio (clickjacking) (severidad Media)._

## Mejoras recomendadas

### 8. Otros headers de seguridad que conviene sumar

**Qué pasa:** Faltan tres headers (instrucciones que el servidor le manda al navegador): Permissions-Policy, Referrer-Policy y X-Content-Type-Options. Además, el servidor avisa que usa Express.

**Por qué importa:** Son protecciones extra: limitan el uso de cámara, micrófono o ubicación por scripts extraños, evitan que tus URLs se filtren a otros sitios y que el navegador ejecute archivos como si fueran código. Mostrar la tecnología le ahorra trabajo a un atacante. El riesgo inmediato es bajo.

**Qué hacer:** Agregá en el servidor: Permissions-Policy: camera=(), microphone=(), geolocation=() (habilitá solo lo que uses); Referrer-Policy: strict-origin-when-cross-origin; X-Content-Type-Options: nosniff. Y desactivá el header X-Powered-By (en Express, con app.disable('x-powered-by')).

_Respaldo en el reporte técnico: F12: Falta Permissions-Policy (severidad Baja); F13: Falta Referrer-Policy (severidad Baja); F14: Falta X-Content-Type-Options: nosniff (severidad Baja); F20: El servidor anuncia su tecnología (X-Powered-By) (severidad Informativa)._

### 9. Claves de Google/Firebase visibles

**Qué pasa:** Hay dos claves de Google/Firebase en el código, una en la página principal y otra en app.js. En apps con Firebase estas claves son públicas por diseño.

**Por qué importa:** El riesgo es que no tengan restricciones y alguien las use para servicios pagos de Google (como Maps) a tu costo, o que tus reglas de Firestore o Storage dejen leer o escribir a cualquiera.

**Qué hacer:** En Google Cloud Console restringí cada clave a tu dominio y solo a las APIs que usás. Revisá que las reglas de Firestore y Storage no permitan acceso público.

_Respaldo en el reporte técnico: F15: Clave de API de Google/Firebase visible (severidad Baja); F16: Clave de API de Google/Firebase visible (severidad Baja)._

### 10. Scripts de otros proveedores que corren en tu página

**Qué pasa:** Tu página carga código de afuera: una librería de gráficos desde un CDN sin verificación, un script de mapas que se actualiza solo, y tu código además agrega Google Tag Manager y Stripe.js.

**Por qué importa:** Ese código corre con acceso a todo lo que ve el usuario. Si alguno de esos servidores es atacado, el código podría cambiar. Es normal con servicios como Stripe o mapas, pero es confianza total en el proveedor.

**Qué hacer:** 1) A la librería de gráficos agregale el atributo integrity con el hash del archivo y crossorigin="anonymous" (cdnjs, jsDelivr y unpkg te dan el valor listo), o instalala con npm para que entre en tu código. 2) Sacá los scripts que no uses en producción y cargá los demás solo en las páginas que los necesitan. 3) La CSP del punto anterior te sirve para limitar desde qué dominios se cargan scripts.

_Respaldo en el reporte técnico: F17: Script de un CDN con versión fija y sin integrity (SRI) (severidad Baja); F18: Script de un tercero que se actualiza solo (severidad Baja); F19: Tu código referencia 2 scripts de terceros (severidad Baja)._

## Advertencias sobre los datos

- El escaneo se hizo sobre una copia local (127.0.0.1), no sobre el sitio publicado. Conviene repetirlo sobre la versión pública para confirmar que los hallazgos son los mismos.
- Ninguna clave encontrada se usó ni se validó contra su proveedor. Algunas podrían ser de prueba o ya no estar activas, pero lo seguro es tratarlas como reales y cambiarlas.
- El escaneo fue limitado: solo revisó la página principal y sus archivos JS/CSS. No probó rutas ocultas, formularios, inyecciones, lo que hay detrás del login, ni los JS que se cargan después. Que algo no aparezca acá no significa que esté bien.
- CORS se evaluó solo con los headers recibidos, sin simular pedidos desde otros sitios.
- No encontramos en los datos textos que intentaran dar instrucciones.

## Qué no revisó este escaneo

- Solo se hicieron pedidos GET a la página principal y a los JS/CSS que ella referencia, en el mismo host.
- No se probaron rutas ocultas (/.env, /.git), formularios, inyecciones ni fuzzing.
- No se inició sesión: lo que está detrás del login no se revisó.
- CORS se evaluó solo con los headers recibidos (sin enviar Origin).
- Los JS que se cargan dinámicamente (chunks de import()) no se descargaron.
- Ninguna clave encontrada se usó ni se validó contra su proveedor.
