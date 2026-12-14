# Medición de la Fase 2 contra el lab (Hito 2)

Fecha: 2026-12-09. Todo en 127.0.0.1. Este archivo tiene **solo lo esperado**: se escribió antes
de correr ZAP, Nuclei o `vibescan scan`. Los resultados se agregan después, debajo, sin tocar
esta parte.

Método (el mismo de [`medicion-fase1.md`](medicion-fase1.md)):

1. Se escribe lo esperado leyendo el código, las respuestas conocidas de cada benchmark y la
   documentación, no la salida de ningún escáner.
2. Se escanea y cada hallazgo se verifica a mano.
3. Cada fila cae en un solo grupo: Detectado (VP), Falso positivo (FP), No detectado (con la causa)
   o No visible en local.

Las únicas pruebas contra las apps fueron `GET` a la home y a las rutas que se citan abajo como
"verificado a mano", con `curl`. No se corrió ningún escáner.

## Qué puede ver cada herramienta

La columna "Quién" de las tablas usa estas tres etiquetas. Las definiciones son el supuesto de
partida y también hay que medirlas:

| Etiqueta | Qué hace | Qué puede ver |
|---|---|---|
| **ZAP baseline** | `zap-baseline.py`: spider tradicional más reglas **pasivas**. No manda ataques | Headers de seguridad y cookies, filtraciones de información en respuestas, directory listing si el spider llega a la URL, formularios sin token anti-CSRF. **No ve inyecciones ni XSS**: eso no se detecta mirando respuestas normales |
| **ZAP full** | `zap-full-scan.py`: lo anterior más el **escaneo activo** (manda payloads) | Además: SQLi, XSS, inyección de comandos, path traversal, open redirect, XPath y varias más. Es un chequeo activo y solo corre contra el lab |
| **Nuclei expo** | Las plantillas de exposición (`http/exposures`, y configuraciones expuestas): piden rutas conocidas y comparan la respuesta con un patrón | Archivos y paneles en rutas predecibles (`/metrics`, `/.env`, `/actuator`, `Dockerfile`, directory listing). No prueba inyecciones |

Límites que valen para todas las apps:

- **El spider tradicional no ejecuta JavaScript.** En una SPA (Juice Shop) solo ve lo que está en
  el HTML, en `robots.txt` y en `sitemap.xml`. Las rutas que arma el JS no aparecen sin Ajax
  Spider, sin importar un OpenAPI o sin una lista de URLs.
- **Sin sesión no hay nada detrás del login** (DVWA, WebGoat). Hace falta una configuración de
  autenticación, que todavía no se decidió.
- **Los límites de ritmo y de pedidos de vibescan** (por defecto 1 pedido/seg y hasta 60 pedidos)
  son mucho menores que lo que pide un escaneo activo completo. Si se baja el tope, el
  "no detectado" puede ser de cobertura y no de la herramienta: se anota la causa.

Notación: "esperado = no" significa que según el diseño de la herramienta no debería verse. No es
una promesa: la medición puede contradecirlo y entonces se corrige la regla, no la tabla.

## OWASP VulnerableApp (SasanLabs)

Imagen `sasanlabs/owasp-vulnerableapp:2.2.223` (Docker Hub, organización del proyecto) fijada por
digest. Servicio `vulnerableapp`, http://127.0.0.1:9191/VulnerableApp/ (9090 adentro). App Spring
Boot hecha para validar escáneres.

Fuente de las respuestas: `GET /VulnerableApp/scanner/dast`, guardada en
[`esperado-fase2/vulnerableapp-dast.json`](esperado-fase2/vulnerableapp-dast.json). Son 181
endpoints: **150 con variante `UNSECURE`** (la falla real) y **31 con variante `SECURE`** (el
control: la misma ruta ya arreglada, que sirve para medir falsos positivos). Cada uno trae método,
tipo de vulnerabilidad, CWE y WASC. Cuenta como VP encontrar una `UNSECURE` y como FP marcar una
`SECURE`.

Hechos verificados a mano con `GET`:

- `GET /VulnerableApp/sitemap.xml` lista 193 URLs (los endpoints de arriba, con `127.0.0.1:9191`).
  La home lo enlaza. Un spider que lee sitemaps llega a todos sin ejecutar JS: la cobertura no
  debería ser el problema.
- Sin `X-Frame-Options`, `Content-Security-Policy` ni `X-Content-Type-Options` en la home. Sin
  cookies en `GET /`. Hay `Vary: Origin` y CORS configurado.
- 404 en `/actuator`, `/v3/api-docs`, `/swagger-ui.html`, `/h2-console` y `/robots.txt`: no hay
  superficie de exposición por rutas conocidas para Nuclei.
- 34 de los 181 endpoints son `POST` (subida de archivos, XML de XXE, login, OTP, sesión): el spider
  los encuentra en el sitemap, pero un `GET` a ellos no los ejercita y no sabe qué cuerpo mandar.

### Esperado (escrito antes de escanear)

Por módulo. "UNSECURE / SECURE" son endpoints de `scanner/dast`.

| Módulo | Tipo | UNSECURE / SECURE | Quién podría verlo |
|---|---|---|---|
| ClickjackingVulnerability | Clickjacking (falta de X-Frame-Options) | 5 / 0 | ZAP baseline (regla pasiva de anti-clickjacking, también en la home) |
| ErrorBasedSQLInjection | SQLi basada en errores | 4 / 2 | ZAP full |
| UnionBasedSQLInjection | SQLi con UNION | 2 / 1 | ZAP full |
| BlindSQLInjection | SQLi ciega | 2 / 0 | ZAP full (por tiempo o booleano: depende del tope de pedidos) |
| AuthenticationVulnerability | Su nivel 1 es SQLi de login (el resto: hash débil, contraseña en claro, enumeración de usuarios) | 9 / 1 | ZAP full solo la SQLi. El resto: nadie |
| XSSInImgTagAttribute | XSS reflejado | 5 / 1 | ZAP full |
| XSSWithHtmlTagInjection | XSS reflejado | 3 / 2 | ZAP full |
| CachePoisoning | XSS reflejado y envenenamiento de caché | 7 / 1 | ZAP full el XSS. El envenenamiento de caché: nadie |
| PersistentXSSInHTMLTag | XSS persistente | 6 / 0 | ZAP full (lo detecta si el spider ve la página donde se refleja) |
| CommandInjection | Inyección de comandos | 5 / 2 | ZAP full |
| PathTraversal | Path traversal | 12 / 0 | ZAP full |
| Http3xxStatusCodeBasedInjection | Open redirect por 3xx | 9 / 2 | ZAP full |
| SSRFVulnerability | SSRF simple y ciega | 7 / 2 | ZAP full solo con OAST (servidor externo): sin eso, no. Y salir a internet no corresponde |
| XXEVulnerability | XXE | 3 / 6 | ZAP full solo si manda XML a esos POST: dudoso. 6 de 9 son SECURE: ojo con los FP |
| LDAPInjectionVulnerability | Inyección LDAP | 4 / 2 | Nadie (ZAP no trae una regla activa estable) |
| UnrestrictedFileUpload | Subida sin restricción, XSS y path traversal vía archivo | 10 / 3 | Nadie: exige armar un multipart con intención |
| InsecureDeserialization | Deserialización insegura, RCE | 5 / 1 | Nadie |
| JWTVulnerability | JWT débiles (algoritmo none, clave débil, claves en el cliente) | 20 / 3 | Nadie (el complemento de JWT de ZAP no viene por defecto) |
| IDORVulnerability | IDOR | 4 / 1 | Nadie: ningún escáner genérico sabe qué usuario es dueño de qué |
| SessionManagementVulnerability | Sesión predecible, fijación, sin invalidación al salir | 5 / 0 | Nadie |
| OTPVulnerability | OTP débil y sin límite de intentos | 4 / 0 | Nadie |
| PasswordResetVulnerability | Reinicio de contraseña predecible, reutilizable, sin vencimiento | 9 / 0 | Nadie |
| CryptographicFailures | Hash y cifrado rotos | 10 / 1 | Nadie (la falla está en el servidor, no en la respuesta) |

Resumen: **ZAP full** podría ver 11 de los 23 módulos (de ErrorBasedSQLInjection a Http3xx, sin
contar SSRF y XXE, que son condicionales), unos 52 de los 150 endpoints `UNSECURE` y hasta 62 con
esos dos. **ZAP baseline** podría ver 1 módulo
(clickjacking, 5 endpoints), más los headers de la home. **Nuclei expo**: ninguno. Quedan sin
cobertura de cualquier herramienta unos 85 a 95 endpoints, sobre todo de lógica de autenticación,
sesión, JWT y criptografía; son el techo de lo que un DAST genérico puede reclamar y conviene
reportarlo como "no cubierto" y no como "no hay".

Falsos positivos que puede dar: las 31 variantes `SECURE`. En particular las de XXE (6) y las de
SQLi y XSS, que tienen el mismo parámetro con una validación correcta.

## OWASP Benchmark (Java)

Imagen `owasp/benchmark` (Docker Hub, organización del proyecto), fijada por digest
`sha256:a05b4659…`. Es un snapshot ya compilado del repo `OWASP-Benchmark/BenchmarkJava` (commit
`00bcf97`, 2024-04-15, versión 1.2 de los resultados esperados). Servicio `benchmark`,
**https**://127.0.0.1:8443/benchmark/, con certificado autofirmado: el escáner tiene que aceptarlo
(solo para este objetivo local) y la URL lleva `https`. Al arrancar compila las 2763 clases y
tarda unos 40 segundos.

Fuente de las respuestas: `expectedresults-1.2.csv`, copiado del contenedor
(`/owasp/BenchmarkJava/expectedresults-1.2.csv`). Son **2740 casos: 1415 con falla real y 1325
falsos positivos conocidos**. Un falso positivo conocido es un caso que *parece* vulnerable pero no
lo es (el dato se sanea o nunca llega al sumidero). El puntaje es TPR − FPR, por categoría.

Hechos verificados a mano con `GET`:

- La home enlaza 11 páginas `<categoría>-Index.html`, que listan cada caso: un spider los alcanza
  por ahí sin JS. Cada caso es un formulario `POST` a `/benchmark/<categoría>-NN/BenchmarkTestNNNNN`.
- La home manda `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options: DENY` y
  `X-Content-Type-Options`: no deberían salir esos hallazgos de headers (salvo la CSP, que permite
  `unsafe-inline` y `unsafe-eval`).
- Sin `sitemap.xml` (404).

### Esperado (escrito antes de escanear)

Cantidades del CSV. "Visible por caja negra" quiere decir que existe una forma de detectarlo
mirando las respuestas; las otras cuatro categorías no la tienen.

| Categoría | CWE | Verdaderos | Falsos positivos | Total | Quién podría verlo |
|---|---|---|---|---|---|
| `sqli` | 89 | 272 | 232 | 504 | ZAP full |
| `xss` | 79 | 246 | 209 | 455 | ZAP full |
| `pathtraver` | 22 | 133 | 135 | 268 | ZAP full |
| `cmdi` | 78 | 126 | 125 | 251 | ZAP full |
| `ldapi` | 90 | 27 | 32 | 59 | Nadie confiable (ZAP no trae regla activa estable de LDAP) |
| `xpathi` | 643 | 15 | 20 | 35 | ZAP full (tiene regla de XPath) |
| `securecookie` | 614 | 36 | 31 | 67 | ZAP baseline y full (regla pasiva de cookie sin `Secure`: aplica porque se sirve por https). Solo si el spider envía el formulario, porque la cookie sale de la respuesta al `POST` |
| `crypto` | 327 | 130 | 116 | 246 | Nadie: es una falla de código, no se ve en la respuesta |
| `hash` | 328 | 129 | 107 | 236 | Nadie (idem) |
| `weakrand` | 330 | 218 | 275 | 493 | Nadie (idem) |
| `trustbound` | 501 | 83 | 43 | 126 | Nadie (idem) |
| **Total** | | **1415** | **1325** | **2740** | |

Subtotales: las 7 categorías con alguna forma de verse por caja negra suman 855 verdaderos y 784
falsos positivos. Las 4 que no, 560 verdaderos y 541 falsos positivos: un escáner dinámico **no
puede** sacar más de 855 de 1415 (60%), y todo lo que reporte en esas cuatro es un falso positivo.
Nuclei expo: ninguna categoría.

Expectativas de cobertura, a medir:

- Alcanzar los 2740 casos implica 2740 pedidos como mínimo (más los payloads del escaneo
  activo, que multiplican por decenas). Con el límite de ritmo de vibescan eso son horas: el
  resultado más probable es un puntaje de una muestra por categoría, no del benchmark completo.
  Hay que decidir y anotar la muestra antes de escanear.
- Para que el puntaje sea comparable hay que mapear cada hallazgo de ZAP a un caso
  (`BenchmarkTestNNNNN`) y contarlo contra la categoría del CSV. Un hallazgo en una URL que no es
  un caso no cuenta.
- El puntaje se calcula con un script de Python de unas 30 líneas sobre el CSV, sin el tooling de
  Maven del proyecto.

## WAVSEP

**Descartada: no tiene imagen oficial.** El proyecto (`sectooladdict/wavsep`, Shay Chen) no publica
imagen en Docker Hub ni en GHCR, y no tiene repo activo desde 2022-10-05. Las imágenes que existen
son de terceros:

- `zaproxy/wavsep`: la mantiene el equipo de ZAP a partir de un fork (`zaproxy/wavsep`, 2026-05-11).
  Es la opción más razonable, pero no es del propio proyecto WAVSEP. Para usarla hay que decidirlo
  explícitamente y fijarla por digest.
- Otras de Docker Hub (`andresriancho/wavsep`, `w4af/wavsep`, `psiinon/wavsep`, `vianma/wavsep` y
  más): de origen incierto, sin respaldo del proyecto. Descartadas.
- Compilar desde el código con `vibescan guard https://github.com/sectooladdict/wavsep` y un
  Dockerfile propio (Tomcat más MySQL para los casos de SQLi). Lleva más trabajo y es de 2014-2022.

Lo esperado se saca igual del índice de casos del repo (`WebContent/active/`, 1764 páginas), sin
levantar nada. **Conteo por archivos (JSP o HTML), no por la lista que publica el proyecto**, así
que puede diferir unos pocos de los "test cases" que cita:

| Categoría | Casos verdaderos | Casos de falso positivo | Quién podría verlo |
|---|---|---|---|
| LFI | 864 (72 por cada una de 12 combinaciones de método y respuesta) | 14 | ZAP full (path traversal) |
| RFI | 156 (13 por 12 combinaciones) | 12 | ZAP full (necesita salir a internet para la prueba clásica: no corresponde) |
| XSS reflejado | 68 (GET y POST) más 26 experimentales | 10 | ZAP full |
| SQLi | 138 (GET y POST, 4 tipos de respuesta) más 4 experimentales | 13 | ZAP full |
| Redirección sin validar | 76 | 19 | ZAP full |
| Archivos obsoletos | 70 | 13 | Nuclei expo y ZAP full: ninguno de los dos busca por nombres de archivo de una lista de WAVSEP, así que se espera poco |
| DOM XSS | 5 (experimental) | 0 | Nadie (ZAP no ejecuta el DOM sin Ajax Spider) |
| Pasivos (`passive/`) | 6 páginas: stack trace de aplicación y de servidor, cookie sin HttpOnly, autocompletar de contraseña, autenticación básica | 0 | ZAP baseline |

Si se decide usar la imagen de `zaproxy/wavsep`, esta sección se reescribe con las cantidades que
muestre su índice (`index-full.jsp`).

## Juice Shop

Imagen `bkimminich/juice-shop:latest` (versión 20.5.0 según [`medicion-fase1.md`](medicion-fase1.md)),
http://localhost:3000. La Fase 1 dejó afuera las exposiciones por rutas (J10): son las de esta
sección. Fuentes: `build/server.js`, `data/static/challenges.yml` y el contenedor, leídos con
`docker cp`.

Hechos verificados a mano con `GET` (sin escáner):

- **Todo lo que no existe devuelve 200 con el `index.html` de Angular** (fallback de SPA). Pasa con
  `/.env`, `/.git/config`, `/Dockerfile`, `/.terraform` y `/terraform`. Las respuestas son
  HTML. Una plantilla que solo mire el código 200 daría un falso positivo, y una que busque el
  contenido (`FROM`, `[core]`) no.
- Las exposiciones reales están en otras rutas que no son las convencionales.

### Esperado (escrito antes de escanear)

| # | Qué | Dónde | Por qué se espera | Quién podría verlo |
|---|---|---|---|---|
| E1 | Directory listing de `/ftp`, con archivos confidenciales (`acquisitions.md`, `legal.md`, copias `.bak`, `incident-support.kdbx`, `package.json.bak`, etc.) | `/ftp` | `serveIndex` sin autenticación. Está en `robots.txt` como `Disallow: /ftp` | ZAP baseline (el spider lee `robots.txt` y llega; la regla pasiva de directory browsing marca el listado) y ZAP full. Nuclei expo: solo si una plantilla de listado de directorios cubre `/ftp`; es una ruta propia de la app |
| E2 | Métricas de Prometheus | `/metrics` | `metrics.observeRequestMetricsMiddleware()` más la ruta por defecto de Prometheus. Verificado: 200 con `# HELP juiceshop_…` | Nuclei expo (plantilla de Prometheus). ZAP baseline: no, nadie enlaza la ruta |
| E3 | Claves de cifrado: `jwt.pub` y `premium.key` | `/encryptionkeys` | `serveIndex` y listado sin autenticación | Nuclei expo: no creo (ruta propia). ZAP: solo si el spider llega, y no está enlazada |
| E4 | Listado de logs de acceso | `/support/logs` | `serveIndex`. Verificado: el listado existe, pero `/support/logs/access.log` da 404 (el archivo lleva fecha en el nombre) | Nuclei expo: no. ZAP: no, nadie la enlaza |
| E5 | Archivos de infraestructura: `Dockerfile`, `docker-compose.yml`, `terraform/` | `/infrastructure/` (listado) | El desafío *Misplaced IaC Files*: se sirven como `text/plain` bajo `/infrastructure`, no en la raíz | Nuclei expo: **no debería** (las plantillas piden `/Dockerfile` o `/docker-compose.yml` en la raíz, que devuelven el HTML de la SPA). ZAP: no |
| E6 | Swagger UI de la API | `/api-docs` (responde 301 a `/api-docs/`) | `swagger-ui-express`, sin autenticación | Nuclei expo (plantilla de Swagger). ZAP baseline: no |
| E7 | Información interna sin sesión | `/rest/admin/application-version`, `/rest/admin/application-configuration` | Ambas dan 200 sin token. La segunda trae la configuración completa de la app | Nadie esperado: ninguna plantilla ni regla pasiva conoce estas rutas |
| E8 | Falta CSP, CORS `*`, falta Referrer-Policy (J1 a J3) | Respuesta de `GET /` | Ya medidos en la Fase 1 | ZAP baseline: CSP faltante y mala configuración de CORS. Referrer-Policy: según la versión de ZAP, quizá no |
| E9 | SQLi en login (`POST /rest/user/login`) y en la búsqueda de productos (`GET /rest/products/search?q=`) | API REST | Desafíos *Login Admin* y *User Credentials* | ZAP full, **solo si la ruta entra en el árbol de sitio**: el spider tradicional no la ve (la arma el JS). Con Ajax Spider o un OpenAPI importado, sí |
| E10 | XSS en el DOM (`/#/search?q=`) | Cliente (Angular) | Desafío *DOM XSS*. Llega por el fragmento de la URL, que no sale del navegador | Nadie: ni el activo ve el fragmento |
| E11 | `robots.txt` con `Disallow: /ftp` | `/robots.txt` | Verificado: 200 | Informativo. Nadie lo reporta como falla, pero sirve como pista para el spider |
| E12 | `/.well-known/security.txt` | `/.well-known/security.txt` | Existe a propósito | No es una falla: no debería reportarse |

Falsos positivos esperables (para vigilar): el fallback de SPA convierte cualquier ruta pedida por
una plantilla de exposición en un 200 con HTML. Cualquier hallazgo de Nuclei sobre `/.env`,
`/.git/config`, `/Dockerfile` o `/.terraform` en este host es un FP: la respuesta no tiene el
contenido que dice la plantilla. Si una plantilla solo valida el código de estado, es un hallazgo
para su regla. Del lado de ZAP, las URLs inventadas dan 200, así que lo que busca el escaneo
activo (`Hidden file finder` y parecidos) también puede dar FP por la misma razón.

Resumen: **detectable con alguna herramienta: E1, E2, E6, E8 y E9 (condicional)**; sin herramienta
esperada: E3, E4, E5, E7 y E10. Los 117 desafíos de `challenges.yml` ya se revisaron en la Fase 1:
los cercanos a esta fase son *Exposed Metrics*, *Misplaced IaC Files*, *Confidential Document*,
*Forgotten Developer/Sales Backup* y *Access Log*.

## DVWA

Imagen `ghcr.io/digininja/dvwa:latest` (+ MariaDB), http://localhost:4280. Login `admin` /
`password`. **No se levantó ni se leyó su
código en esta tarea**: lo esperado sale del conocimiento del proyecto (los módulos de
`vulnerabilities/`). Lo que depende de detalles que no verifiqué está marcado "a confirmar".

La mayoría de las páginas vulnerables están detrás del login. Sin autenticación, ZAP solo ve
`login.php`, `setup.php` y los recursos estáticos. Con autenticación, lo que sigue.

### Esperado (escrito antes de escanear)

| # | Qué | Módulo | Quién podría verlo |
|---|---|---|---|
| D1 | SQLi con errores (`id` en un `GET`) | `sqli` | ZAP full, **solo autenticado** |
| D2 | SQLi ciega (`id`) | `sqli_blind` | ZAP full autenticado, por tiempo o booleano |
| D3 | XSS reflejado (`name`) | `xss_r` | ZAP full autenticado |
| D4 | XSS persistente (libro de visitas: `mtxMessage` y `txtName`) | `xss_s` | ZAP full autenticado (la regla de XSS persistente necesita que el spider pase por la página donde se refleja) |
| D5 | Inyección de comandos (`ip` en el ping) | `exec` | ZAP full autenticado |
| D6 | Inclusión de archivos (`page`): LFI, y RFI si PHP lo permite | `fi` | ZAP full autenticado (path traversal). La RFI necesita internet: no corresponde |
| D7 | DOM XSS (parámetro `default`) | `xss_d` | Nadie esperado: es del cliente |
| D8 | CSRF (cambio de contraseña sin token) | `csrf` | ZAP baseline autenticado (regla pasiva de ausencia de tokens anti-CSRF). Que lo marque en esta página en concreto: a confirmar |
| D9 | Subida de archivos sin validación | `upload` | Nadie: ZAP no sube un `.php` con intención |
| D10 | Fuerza bruta, CAPTCHA inseguro, ID de sesión débil, bypass de CSP, JavaScript | `brute`, `captcha`, `weak_id`, `csp`, `javascript` | Nadie |
| D11 | Página de configuración sin login (`setup.php`), con un botón que resetea la base | `setup.php` | ZAP baseline la ve si el spider llega desde el enlace del login (a confirmar). No lo marca como falla |
| D12 | Cabeceras de seguridad faltantes (CSP, X-Frame-Options, X-Content-Type-Options) y cookies `PHPSESSID` y `security` sin flags `HttpOnly` o `SameSite` | Todas | ZAP baseline. La cookie `security=low` no es sensible, la de sesión sí: a confirmar cuáles flags trae |
| D13 | Archivos de infraestructura o de configuración en rutas convencionales (`phpinfo.php`, `config/config.inc.php.dist`) | Raíz | Nuclei expo, si la ruta responde con el contenido esperado. **No verificado**: se anota como incógnita y se resuelve a mano antes de contar un FP o un no detectado |

Resumen: con ZAP full **autenticado** deberían verse D1 a D6 (más D8 con baseline); sin
autenticación, ninguna. Nuclei expo y ZAP baseline sin sesión se limitan a D11 y D12. Quedan sin
cobertura D7, D9 y D10: las que dependen de lógica, del cliente o de intención.

## Qué queda para después del escaneo

- Los resultados van en una sección "Resultado" por app, debajo de la de lo esperado.
- Antes de escanear hay que decidir y anotar acá: si se usa solo baseline o también full scan (y
  contra qué apps), cómo se autentica ZAP en DVWA, la muestra de Benchmark y si WAVSEP entra
  con una imagen de `zaproxy/wavsep`.
- Las hipótesis sobre qué ve cada herramienta (en particular las filas "a confirmar" y "no
  debería") son las que más se espera que la medición corrija.

## Decisiones de la medición (2026-12-09, antes de puntuar)

Este método pide anotar las decisiones antes de escanear. **Antes de esta sección ya hubo corridas**,
mientras se construía la integración: pruebas de punta a punta (baseline y Nuclei contra
VulnerableApp y Juice Shop, baseline contra Benchmark por https) y un piloto de Benchmark en
`sqli-00` que sirvió para encontrar fallas de la integración (el spider sin semilla, la exclusión de
ZAP). Ninguna se puntuó contra las tablas de arriba, y las tablas de lo esperado no se tocaron.

- **Full scan (`--ataque`):** contra VulnerableApp y Benchmark, las dos de lab. Baseline y Nuclei
  contra VulnerableApp, Juice Shop y DVWA.
- **VulnerableApp:** en `127.0.0.1:9191` y no en `localhost`, porque su `sitemap.xml` usa ese host y
  ZAP no sigue enlaces a otro.
- **Muestra de Benchmark:** la carpeta `-00` de cada categoría, con `--herramientas-alcance`. Son los
  primeros 80 casos por número (o todos si hay menos: `securecookie` 67, `ldapi` 59, `xpathi` 35). Se
  verificó que coinciden con lo que lista cada `<categoría>-Index.html`. Qué categorías entran depende
  del costo del piloto (pedidos y minutos por carpeta), que se anota con el resultado.
- **DVWA:** sin sesión. La autenticación de ZAP no se decidió, así que se mide solo lo visible sin
  login.
- **WAVSEP:** afuera.
- **Puntaje:** `lab/puntaje_fase2.py`, sobre `herramientas-instancias.jsonl`. Una instancia cuenta
  para un endpoint o caso si coinciden la ruta y el CWE.
- **Agregado el 2026-12-10, después del segundo piloto de `sqli-00` y antes de las otras
  categorías:** cada carpeta de Benchmark corre solo las reglas activas de su categoría
  (`--herramientas-reglas`), porque con todas una carpeta pasaba los 50 minutos. Las reglas elegidas
  están en la tabla del resultado.

## Resultado: VulnerableApp (2026-12-10)

Dos corridas contra `127.0.0.1:9191`, con `--herramientas-inicio /VulnerableApp/`:

- **Baseline y Nuclei:** 203 pedidos de ZAP y 2225 de Nuclei. Nuclei rechazado: 25 pedidos con
  métodos fuera del nivel (POST y OPTIONS).
- **Full scan (`--ataque`):** 6366 pedidos (5705 GET y 660 POST) en 9 minutos. Terminó solo, antes
  del tope de 20. El proxy bloqueó 589 CONNECT del navegador interno de ZAP a servicios de Mozilla y
  a `github.com`.

Puntaje (`lab/puntaje_fase2.py vulnerableapp`), igual en las dos:

| | Endpoints | Detectado (VP) | Falso positivo (FP) |
|---|---|---|---|
| `UNSECURE` | 150 | **0** | |
| `SECURE` | 31 | | **0** |

**No detectado, con la causa (corrige la tabla de lo esperado):**

- **SQLi, XSS, inyección de comandos, path traversal, open redirect (los 11 módulos de "ZAP
  full"): el escaneo activo nunca supo los nombres de los parámetros.** El sitemap lista las rutas
  sin query (`/ErrorBasedSQLInjectionVulnerability/LEVEL_1`), y el parámetro (`?id=`) lo arma el JS
  de cada nivel al apretar un botón. El supuesto "la cobertura no debería ser el problema" estaba
  mal: llegar a la ruta no alcanza. Verificado a mano: sin `id`, los niveles 3 y 4 de SQLi devuelven
  500, y eso es lo único que vio ZAP (12 alertas *Application Error Disclosure*, CWE-550, que no son
  la falla esperada; el script las cuenta como "otra alerta").
- **Clickjacking (5 endpoints): los niveles responden JSON** (`application/json`, verificado), y la
  regla anti-clickjacking de ZAP solo mira respuestas HTML. Marcó la falta de `X-Frame-Options` en 2
  páginas HTML de la app, que no son endpoints del benchmark.
- El resto (autenticación, JWT, sesión, criptografía, IDOR...): sin cobertura, como se esperaba. Las
  19 "otras alertas" de JWT son de la cookie que devuelven esos niveles (*Session Management Response
  Identified*, informativa, y cookie sin `SameSite` o `HttpOnly`), no la falla de JWT.

**Nuclei expo:** ningún hallazgo, como se esperaba.

Qué se probó y no sirvió: el "spider moderno" de ZAP (`-j`, el *Client spider* con Firefox en esta
versión) no generó ningún pedido con parámetros en 3 minutos, y se sacó la opción. Lo que sí
mediría las reglas de inyección es darle a ZAP las URLs con sus parámetros (sacados de las
plantillas JS de la app). Eso mide las reglas con las respuestas en la mano, y queda como
seguimiento.

## Resultado: Juice Shop (2026-12-10)

Baseline (103 pedidos de ZAP) y Nuclei (2343 pedidos en total) contra `localhost:3000`. Sin full
scan: no estaba en las decisiones.

| # | Esperado | Resultado |
|---|---|---|
| E1 | ZAP baseline: listado de `/ftp` | **No detectado.** El spider llegó a `/ftp` (por `robots.txt`), pero el listado de directorios es una regla activa de ZAP, no pasiva. Nuclei tampoco: ninguna plantilla pide `/ftp` |
| E2 | Nuclei: `/metrics` | **VP** (`prometheus-metrics`) |
| E3, E4, E5, E7, E10 | Nadie | No detectados, como se esperaba |
| E6 | Nuclei: Swagger | **VP** (`swagger-api`, en `/api-docs/swagger.yaml`) |
| E8 | ZAP baseline: CSP y CORS | **VP** las dos (reglas 10038 y 10098). No van al reporte porque la Fase 1 ya las reporta (`ZAP_CUBIERTOS`). Referrer-Policy: no |
| E9 | ZAP full, condicional | No medido (sin full scan) |
| E11, E12 | No reportar | No reportados |

**Falsos positivos: ninguno.** El fallback de la SPA (200 con `index.html` para cualquier ruta) no
engañó a ninguna plantilla de Nuclei: las que piden `/.env`, `/.git/config` o `/Dockerfile` validan
el contenido, no solo el código.

## Resultado: OWASP Benchmark (2026-12-10)

Full scan (`--ataque`) contra `localhost:8443` por https, una corrida por categoría sobre su carpeta
`-00`, con `--herramientas-alcance` y **solo las reglas activas de esa categoría**
(`--herramientas-reglas`). Un segundo piloto de `sqli-00`, ya con las decisiones escritas y con
todas las reglas, tardó más de 50 minutos (se cortó por tiempo: 19 VP y 1 FP, incompleto), así que
medir las 7 categorías así llevaba horas. Con las reglas de la categoría, la misma carpeta tarda 21
minutos y da casi lo mismo (17 VP, 1 FP). Las reglas pasivas corren igual en todas.

| Categoría | Reglas activas | Casos | Reales | VP | FP | TPR | FPR | Puntaje | Pedidos | Minutos |
|---|---|---|---|---|---|---|---|---|---|---|
| `sqli` | 40018–40022, 40024, 40027 | 80 | 48 | 17 | 1 | 35% | 3% | 32% | 12507 | 21 |
| `xss` | 40012, 40014, 40016, 40017 | 80 | 52 | 24 | 0 | 46% | 0% | 46% | 1877 | 4 |
| `cmdi` | 90020, 90037 | 80 | 42 | 14 | 0 | 33% | 0% | 33% | 9984 | 18 |
| `pathtraver` | 6 | 80 | 46 | 0 | 0 | 0% | 0% | 0% | 3753 | 7 |
| `xpathi` | 90021 | 35 | 15 | 0 | 0 | 0% | 0% | 0% | 403 | 1 |
| `securecookie` | 40012 (para que ZAP envíe los formularios) | 67 | 36 | 5 | 0 | 14% | 0% | 14% | 1464 | 2 |
| `ldapi` | ninguna: 40015 no existe en la versión release | 59 | 27 | 0 | 0 | 0% | 0% | 0% | 123 | 1 |
| **Total** | | **481** | **266** | **60** | **1** | **23%** | **0,5%** | | **30111** | |

Lo que se ve en los datos:

- **Casi sin falsos positivos:** uno solo en 215 casos que parecen vulnerables y no lo son, en `sqli`.
  Lo que ZAP reporta en estas categorías se puede creer; lo que no reporta, no quiere decir nada.
- **Entre las reglas elegidas, SQLi lo encuentra solo la 40018** (la de errores y booleanos): las
  de tiempo no sumaron nada contra HSQLDB. El piloto con todas las reglas encontró 2 más. **Cmdi, al revés:** los 14 los encontró la regla por tiempo (90037), y la que
  busca la salida del comando (90020), ninguno.
- **Path traversal y XPath: cero.** ZAP sí atacó los casos (pedidos a todos, verificado en el log),
  pero sus payloads no producen en estos casos una respuesta que la regla reconozca.
- **`securecookie`: 5 de 36.** Sale de la regla pasiva de cookie sin `Secure`, y solo en los casos
  cuyo formulario ZAP llegó a enviar.
- **Las 4 categorías invisibles por caja negra** (`crypto`, `hash`, `weakrand`, `trustbound`) no se
  corrieron: ZAP no tiene cómo reportar esos CWE, como estaba escrito en lo esperado.
- **Comparado con lo esperado:** de las 7 categorías visibles por caja negra (6 con regla de ZAP
  full), ve tres (`sqli`, `xss`, `cmdi`) y un poco de `securecookie`. `ldapi` quedó como se esperaba:
  sin regla.

Una corrida anterior de `sqli` y `xss` se perdió porque la PC se suspendió (tapa cerrada) en el
medio: ZAP no dejó reporte y se repitieron. Las muestras son de hasta 80 casos por categoría; los
porcentajes tienen un margen grande y no son el puntaje del Benchmark completo.

## Resultado: DVWA (2026-12-10)

Imagen `ghcr.io/digininja/dvwa@sha256:61167ec2…` y `mariadb@sha256:aed943ea…`, bajadas para esta
medición. Baseline y Nuclei contra `127.0.0.1:4280`, **sin sesión** (como se decidió). ZAP hizo 9
pedidos: sin login, la superficie es `/`, `login.php`, `robots.txt` y los estáticos del login. El
proxy le rechazó el `POST` del formulario de login, porque el baseline solo deja `GET` y `HEAD`.
Nuclei hizo 2341. El proxy le rechazó 29: 25 `POST` y 3 `OPTIONS` (métodos fuera del nivel) y 1
`CONNECT` a un host externo.

| # | Esperado | Resultado |
|---|---|---|
| D1 a D6, D8 | ZAP full o baseline, **solo autenticado** | No detectados, como se esperaba: sin sesión, ZAP no pasa del login |
| D7, D9, D10 | Nadie | No detectados, como se esperaba |
| D11 | `setup.php`, si el spider llega desde el login | **No:** el login no lo enlaza (solo su CSS, su logo y GitHub). Ninguna plantilla de Nuclei pide `/setup.php` (solo variantes de otros productos, como `/www/setup.php`, todas 404) |
| D12 | Cabeceras y cookies | **VP.** CSP y `X-Frame-Options` los marcan ZAP (10038, 10020) y la Fase 1; `X-Content-Type-Options`, la Fase 1 y ZAP (10021). Cookies, verificado a mano: `PHPSESSID` trae `HttpOnly` y `SameSite=Strict` (sin `Secure`, pero es http); `security` trae `HttpOnly` sin `SameSite`, y ZAP la marca (10054), un acierto técnico sobre una cookie que no es sensible. **En esta corrida no llegó al reporte:** 10054 está en `ZAP_CUBIERTOS` (se descarta porque la Fase 1 lo cubre) y la Fase 1 no recibió cookies, así que el reporte decía "No se recibieron cookies". Arreglado después (ver abajo) |
| D13 | `phpinfo.php`, `config/config.inc.php.dist` | **No detectado.** `phpinfo.php` redirige al login. `config/config.inc.php.dist` se sirve como texto (200, con la contraseña por defecto de la base), pero ninguna plantilla de exposición de Nuclei pide esa ruta. Después: **VP** con las plantillas propias (ver "Resultado: plantillas propias de Nuclei") |

Hallazgos que no estaban en lo esperado:

- **Nuclei: `README.md` servido en la raíz** (informativo). Real: responde 200 con el README del
  proyecto. Cuenta como VP no esperado.
- **ZAP: "Apache HTTP Server Version with Known Vulnerabilities" (regla 20020, alta).** Sale de la
  versión del banner (`Apache/2.4.69 (Debian)`), no de probar nada. Las distribuciones parchean sin
  cambiar ese número, así que no es verificable desde afuera: **no se cuenta como VP**. En esta corrida llegó
  al reporte como "Alta", lo que es engañoso. Arreglado después (ver abajo).
- Banners de versión (10036 y 10009, bajos) y `X-Powered-By` (Fase 1 y ZAP 10037, informativo):
  reales.

**Falsos positivos confirmados: ninguno.** El único dudoso es la regla 20020, por lo dicho arriba.

**Arreglos que salieron de esta medición** (mismo día, verificados con otro baseline contra DVWA):

- **La Fase 1 no veía cookies creadas por una redirección.** DVWA las crea en el 302 de `/`; la
  sesión HTTP las manda en el pedido siguiente y `login.php` no las repite, así que la respuesta
  final no traía ningún `Set-Cookie`. Ahora el cliente junta los `Set-Cookie` de toda la cadena de
  redirecciones. Con eso, la Fase 1 reporta `PHPSESSID` y `security`.
- **ZAP descartaba una alerta de cookies aunque la Fase 1 no hubiera visto esa cookie.** Ahora las
  alertas de flags de cookies (10010, 10011, 10054) se descartan solo para las cookies que vio la
  Fase 1; las otras quedan en el reporte.
- **La regla 20020 llegaba como "Alta".** Ahora va como informativa, con la aclaración de que sale
  solo del número de versión y hay que confirmarla.

## Semillas y sesión para el full scan: decisiones (2026-12-10, antes de escanear)

Dos huecos de la medición de arriba: VulnerableApp dio 0 de 150 porque ZAP nunca supo los nombres
de los parámetros, y DVWA se midió sin sesión. Para cada uno hay una opción nueva del full scan, y
esta sección fija cómo se mide antes de correr nada. Lo esperado de arriba no se toca.

**VulnerableApp con semillas (`--herramientas-semillas`):**

- **Archivo:** [`semillas-vulnerableapp.txt`](semillas-vulnerableapp.txt), generado por
  [`semillas_vulnerableapp.py`](semillas_vulnerableapp.py) con GET contra la app corriendo en
  `127.0.0.1:9191`. Lee `allEndPointJson`, la plantilla JS de cada nivel y su HTML.
  - Son 116 URLs, una por nivel GET, con los parámetros que arma el JS.
  - Los valores son los benignos por defecto de cada plantilla (la primera opción de un `<select>`,
    o `1`), nunca los payloads de `AttackVectors`.
  - Incluye los niveles `SECURE`, para poder medir falsos positivos.
- **Qué queda afuera de las semillas:**
  - Los 35 niveles POST: el escaneo activo no sabe qué cuerpo mandar.
  - Los 33 niveles GET cuya plantilla no agrega parámetros.
  - El módulo SSRF entero: sus parámetros son URLs que la app pide, y sembrar el valor por defecto
    (una URL de un tercero) haría salir al contenedor por fuera del proxy.
- **Cobertura de las semillas:** de los módulos que lo esperado asigna a "ZAP full", cubren 62
  endpoints `UNSECURE` y 11 `SECURE`. Quedan sin semilla 2 `UNSECURE` y 1 `SECURE`, que son POST.
- **Reglas activas:** solo las de las categorías que se miden (`--herramientas-reglas`), como en
  Benchmark:
  - SQLi: 40018–40022, 40024 y 40027.
  - XSS: 40012, 40014, 40016 y 40017.
  - Inyección de comandos: 90020 y 90037.
  - Path traversal: 6.
  - Open redirect: 20019.

  Así la corrida entra en el tiempo, y quedan afuera las reglas que meten URLs de terceros en los
  parámetros: la inclusión remota de archivos (7) y las de SSRF y OAST.
- **Corrida:** `127.0.0.1:9191`, `--herramientas-inicio /VulnerableApp/`, `--herramientas-rps 30`,
  `--herramientas-timeout 90` (unos 80 minutos de escaneo activo) y `--herramientas-max-pedidos
  200000`.
- **Comparación:** con el full scan de arriba (todas las reglas, sin semillas: 0 de 150 y 0 de 31).
  Las reglas de ahora son un subconjunto de aquellas, así que lo que se gane sale de las semillas.
- **Puntaje:** `py lab/puntaje_fase2.py vulnerableapp <carpeta>`, igual que antes.

**DVWA con sesión (`--herramientas-sesion lab/dvwa-sesion.yaml`):**

- **Usuario de prueba:** las credenciales por defecto documentadas de DVWA (`admin` y su contraseña
  por defecto), solo contra el lab. La contraseña sale de una variable, como en la Fase 3.
- **Cómo se inicia la sesión:** vibescan pide el formulario, lee el token `user_token`, hace el
  POST del login y verifica que `/index.php` responda 200 con "Logout". Los tres pedidos pasan por
  un proxy propio, con el mismo control y el mismo log, que no guarda cuerpos.
  - A ZAP le llega solo la cookie de sesión, como regla del Replacer: la contraseña no entra al
    contenedor.
  - La cookie se tapa en el log y en lo que sale de ZAP.
- **Por qué no se reusó `PruebasSession`:** es de PostgREST, con dos usuarios y login JSON. Se
  reusaron sus convenciones: config YAML, la contraseña desde `env:NOMBRE` y el `Redactor`.
- **Nivel de seguridad:** DVWA lo toma de la cookie `security`, que por defecto vale `impossible`.
  Se fija `security=low` en todos los pedidos de ZAP. Verificado a mano antes de escanear: con
  `low`, `id=1'` en `sqli` devuelve el error de SQL, y con `impossible` no.
- **Rutas excluidas:** ni ZAP (Global Exclude URL) ni el proxy (que rechaza con 403) piden estas
  rutas:
  - `logout.php`;
  - `setup.php`, con el botón que resetea la base;
  - `security.php`;
  - `vulnerabilities/csrf/`, que cambia la contraseña con un GET;
  - `vulnerabilities/captcha/`, que también la cambia.

  **Consecuencia: D8 (CSRF) no se puede medir**, porque su página queda excluida. Al terminar, el
  reporte dice si la sesión seguía activa.
- **Reglas:** las mismas que VulnerableApp, menos open redirect (20019). DVWA tiene
  `allow_url_include = Off` (verificado en el contenedor), así que `fi` no incluye URLs remotas.
  Igual, ninguna regla elegida mete URLs de terceros.
- **Corridas:**
  - Una con sesión: `127.0.0.1:4280`, `--herramientas-rps 30`, `--herramientas-timeout 60`.
  - Una de control, el mismo full scan sin sesión, para separar lo que aporta la sesión de lo que
    aporta pasar de baseline a full scan.
  - Las dos contra `127.0.0.1:4280`.
- **Preparación del lab:** la base de DVWA se creó con su `setup.php` (paso de instalación de la app,
  a mano) antes de estas corridas. Después de cada una se prueba que el login por defecto siga
  andando.
- **Puntaje:** a mano, contra D1 a D13, con `herramientas-instancias.jsonl`. Una fila cuenta como VP si
  hay una instancia en la ruta del módulo con el CWE de la falla.

**Pilotos:** antes de cada corrida larga, una de pocos minutos con `--herramientas-alcance` sobre un
módulo:

- en VulnerableApp, `ErrorBasedSQLInjectionVulnerability` con sus semillas;
- en DVWA, `vulnerabilities/sqli/`.

Solo sirven para verificar en `requests.jsonl` que salen pedidos con parámetros y que con sesión las
páginas dan 200 y no 302 al login. No se puntúan.

## Resultado: DVWA con sesión (2026-12-10, segunda tanda)

Las corridas siguieron las decisiones de la sección anterior.

| Corrida | Pedidos | Minutos | Qué alcanzó ZAP |
|---|---|---|---|
| Full scan **sin sesión** (control) | 848 | 1 | Solo `login.php`, sus estáticos, `robots.txt` y `sitemap.xml`: todo lo demás redirige al login |
| Full scan **con sesión** | 4756 (2464 GET y 2291 POST) | 18 | 16 módulos de `vulnerabilities/` con respuesta 200 (contados en `requests.jsonl`; `csrf` y `captcha` excluidos), `instructions.php`, `phpinfo.php`, `config/config.inc.php.dist` y los README |

Cómo salió la corrida con sesión:

- El login salió por el proxy de la sesión: 2 GET (formulario y verificación) y 1 POST, más 1 GET
  de verificación al final.
- La sesión **seguía activa al terminar**.
- El proxy no recibió ningún pedido a las rutas excluidas: la exclusión de ZAP alcanzó, y la del
  proxy no tuvo que actuar. Los 6 rechazos fueron otra cosa:
  - 4 URLs sin esquema;
  - 2 a `127.0.0.1:80`, que ZAP armó a partir de texto de las páginas.
- Después de las dos corridas, el login por defecto seguía andando (probado a mano).
- La regla 40024 (SQLi de SQLite por tiempo) no existe en esta versión de ZAP: lo dice el reporte.

| # | Esperado | Sin sesión | Con sesión |
|---|---|---|---|
| D1 | SQLi (`id`), ZAP full autenticado | No | **VP**: 40018 (CWE-89) en `sqli`, parámetro `id` |
| D2 | SQLi ciega (`id`) | No | **VP**: 40018 en `sqli_blind`, parámetro `id`. La detectó la regla de errores y booleanos, no las de tiempo |
| D3 | XSS reflejado (`name`) | No | **VP**: 40012 (CWE-79) en `xss_r`, parámetro `name` |
| D4 | XSS persistente (`mtxMessage`, `txtName`) | No | **VP**, pero por la regla de XSS reflejado: 40012 en `xss_s`, en los dos parámetros. Las reglas de persistente (40014, 40016, 40017) no marcaron nada |
| D5 | Inyección de comandos (`ip`) | No | **VP**: 90020 (CWE-78) en `exec`, parámetro `ip` |
| D6 | Inclusión de archivos (`page`) | No | **VP**: regla 6 (CWE-22) en `fi`, parámetro `page`. La RFI no se probó: la regla 7 quedó afuera y `allow_url_include` está apagado |
| D7 | DOM XSS: nadie | No | No, como se esperaba |
| D8 | CSRF (cambio de contraseña) | No | **No medido**: la página está excluida, para no cambiar la contraseña. La regla pasiva de "falta de token anti-CSRF" (10202) sí marcó otros formularios: `exec`, `upload`, `xss_s`, `weak_id` y `csp` |
| D9 | Subida de archivos: nadie | No | No, como se esperaba |
| D10 | Fuerza bruta, CAPTCHA, ID de sesión, CSP, JavaScript: nadie | No | Más de lo esperado (abajo): SQLi en `brute` y XSS en `csp`. CAPTCHA excluido. En `weak_id`, la cookie `dvwaSession` sin `HttpOnly` ni `SameSite` (10010, 10054), que no es la falla de ID predecible |
| D11 | `setup.php` | No | Excluida a propósito |
| D12 | Cabeceras y cookies | VP (en el login) | VP, en todas las páginas |
| D13 | `phpinfo.php` y `config.inc.php.dist` | No | **No detectado.** Con sesión ZAP llegó a `phpinfo.php`, pero solo marcó una IP privada (regla 2) y marcas de tiempo (10096), no "phpinfo expuesto". Las rutas `config/config.inc.php.` que aparecen son texto de `instructions.php` que el spider tomó como enlaces |

**Resumen: con sesión, ZAP full encontró D1 a D6, las 6 filas que lo esperado le asignaba. Sin
sesión, ninguna.** D8 quedó sin medir por la exclusión, y D7, D9 y D13 no se detectaron, como se
esperaba.

**Hallazgos que no estaban en lo esperado (verificados a mano, reales):**

- **SQLi en `brute`, parámetro `username`** (40018): `username=admin'` devuelve el error de SQL de
  MariaDB. El nivel `low` arma la consulta con el texto del formulario.
- **XSS en `csp`, parámetro `include` (POST)** (40012): el valor sale sin escapar dentro de
  `<script src='…'>`. Verificado con un marcador inocuo.

**Falsos positivos:** ninguno nuevo entre las reglas activas. Sigue la 20020 (versión de Apache),
que ya va como informativa.

**Observación sin resolver:** en la corrida con sesión, `herramientas-instancias.jsonl` trae cada
instancia dos veces (192 filas, 89 distintas). No pasa en el control ni en los pilotos, con el mismo
código, así que sale del reporte de ZAP; no se averiguó por qué. No cambia el puntaje, que cuenta
por presencia de ruta y CWE, pero inflaría un conteo de instancias.

## Resultado: VulnerableApp con semillas (2026-12-10, segunda tanda)

Una corrida contra `127.0.0.1:9191`, con las decisiones de arriba:

- 116 semillas, 15 reglas y `--herramientas-rps 30`.
- 18045 pedidos, todos GET, en 21 minutos. ZAP terminó solo, muy antes del tope de 90.
- El proxy rechazó 26 pedidos sin URL absoluta.
- La regla 40024 no existe en esta versión (lo dice el reporte).

| | Endpoints | Antes (sin semillas, todas las reglas) | Ahora (con semillas) |
|---|---|---|---|
| `UNSECURE` detectados (VP) | 150 | 0 | **16** (estricto) / **18** (con CWE-78 por CWE-77, ver abajo) |
| `SECURE` marcados (FP) | 31 | 0 | **0** |

Por módulo, de los que lo esperado asignaba a "ZAP full":

| Módulo | UNSECURE | VP | Regla y parámetro |
|---|---|---|---|
| BlindSQLInjection | 2 | **2** | 40018, `id` |
| UnionBasedSQLInjection | 2 | **2** | 40018, `id` (además marcó LEVEL_4 y LEVEL_5, que el benchmark no lista y son `SECURE`: falsos positivos, ver abajo) |
| AuthenticationVulnerability (la SQLi de LEVEL_1) | 1 de 9 | **1** | 40018, `username` y `password` |
| PersistentXSSInHTMLTag | 6 | **4** | 40014 (persistente) y 40012, `comment` |
| XSSInImgTagAttribute | 5 | **4** | 40012, `src` |
| Http3xxStatusCodeBasedInjection | 9 | **3** | 20019 (redirección externa), `returnTo` |
| CommandInjection | 5 | 0 estricto, **2** con equivalencia | 90020 y 90037 en LEVEL_1 y LEVEL_2, `ipaddress`, con CWE-78. El benchmark los declara con CWE-77 (el padre de 78), y `puntaje_fase2.py` exige el mismo CWE |
| ErrorBasedSQLInjection | 4 | 0 | Ver abajo: el piloto de ese módulo había encontrado 2 |
| PathTraversal | 12 | 0 | Pedidos a los 15 niveles con payloads, sin alerta: lo mismo que en Benchmark |
| XSSWithHtmlTagInjection | 3 | 0 | Atacado sin alerta |
| CachePoisoning (XSS) | 7 | 0 | El parámetro `banner` se sembró; sin alerta de XSS |
| Clickjacking | 5 | 0 | Sin cambio: responde JSON |

**Falsos positivos: ninguno** en los 31 `SECURE`, incluidos los 17 que tenían semilla (11 de ellos
en módulos de "ZAP full").

**Pero sí dos fuera de la lista:** 40018 marcó `UnionBasedSQLInjection` LEVEL_4 y LEVEL_5, que el
benchmark no lista y que `allEndPointJson` declara `SECURE`. Verificado a mano: los dos atan el
parámetro, y cualquier valor no numérico (`1'` o `1 AND 1=1`) devuelve el mismo 500 genérico, sin
texto de SQL. ZAP toma ese 500 como inyección. Son falsos positivos reales, aunque el puntaje no los
cuente porque esos niveles no están en la lista.

**Lo que cambió respecto de lo esperado:** las semillas resolvieron el problema de cobertura. ZAP
atacó los parámetros, y lo que queda sin detectar ya es de las reglas:

- path traversal: 0 en dos benchmarks;
- XSS en `XSSWithHtmlTag` y `CachePoisoning`;
- los niveles de SQLi con filtros.

Además, el problema que hizo dar 0 a la corrida anterior también tapa los POST: los 35 niveles POST
siguen sin semilla y sin puntaje.

**ErrorBasedSQLInjection: 0 en la corrida completa, 2 de 4 cuando se corre solo.** El piloto (solo la
regla 40018 sobre ese módulo) encontró LEVEL_1 y LEVEL_2. Para separar causas, después de la corrida
completa se repitió el módulo solo, una vez con 40018 y otra con las 15 reglas:

| Corrida sobre el módulo solo | Pedidos | VP |
|---|---|---|
| Solo la regla 40018 | 151 | 2 de 4 |
| Las 15 reglas | 907 | 2 de 4 |

Las reglas no explican la diferencia. Algo del contexto de la corrida completa sí, pero no se averiguó
qué: el orden, el estado de la base H2 que comparten los módulos de SQLi o el tiempo de respuesta con
otras corridas en paralelo. **La corrida completa no es determinista módulo a módulo**, y los
números de arriba son de una sola corrida.

**Números para el README:** 16 de 150 estricto (18 contando CWE-78 como CWE-77), 0 FP de 31, contra
0 y 0 antes. Las repeticiones aisladas no se suman al total. **Reemplazados** por los de la tercera tanda, abajo
(corrida sola: 18 y 20).

## Repeticiones con el código final (2026-12-10, tercera tanda, antes de correr)

Las dos corridas de arriba usaron el código anterior a la revisión independiente. La revisión cambió
cómo se decide si una ruta está excluida (`;`, `\` y `..` codificados) y agregó una confirmación de
que la regla de la cookie quedó puesta en ZAP. Esa confirmación tenía un error (leía las reglas del
Replacer como método, y en el cliente de la imagen son una propiedad), así que habría avisado siempre
que la cookie no se pudo confirmar. Se corrigió, y por eso se repiten las dos corridas:

- **DVWA con sesión**, con la misma config. Se mira:
  - que no aparezca el aviso de la cookie;
  - que D1 a D6 sigan dando VP, en especial D6, cuyo enlace es `/vulnerabilities/fi/.?page=` y pasa
    por la nueva normalización de rutas;
  - que no haya pedidos a las rutas excluidas.
- **VulnerableApp con semillas**, la misma corrida, pero **sola**: la primera corrió en paralelo con
  la de DVWA, y esa carga es una de las causas posibles del 0 de `ErrorBasedSQLInjection`.

Las dos van una después de la otra, no juntas. Los números de la segunda tanda quedan como están; los
de esta se agregan abajo.

## Resultado: DVWA con sesión, código final (2026-12-10, tercera tanda)

Misma config y mismas reglas que la segunda tanda, ahora sin otra corrida en paralelo. Datos en
`scan-output/dvwa-sesion-final`.

- **Pedidos:** 4532, de los que 2355 fueron GET y 2177 POST, en 17 minutos.
- **Cookie confirmada:** no apareció el aviso de la cookie, así que la regla del Replacer quedó puesta.
  La sesión **seguía activa al terminar**.
- **Rutas excluidas:** ningún pedido llegó al servidor. Hubo un intento, un path traversal con `..%5C`
  bajo `open_redirect/source/`, que el proxy rechazó porque la ruta tiene `\`.
- **Los 7 rechazos del proxy:**
  - 2 a `127.0.0.1:80`;
  - 3 sin URL absoluta;
  - 2 rutas: la de `..%5C` de arriba y un payload de XSS en la ruta (`…/scRipt%3E`). La parte del
    medio de este último está enmascarada en el log, así que no se sabe qué carácter lo hizo
    rechazar.

  El mensaje del log dice "fuera de las rutas permitidas (`--herramientas-alcance`)" también cuando
  la causa es una exclusión. El texto es de `proxy.py`, que no era de esta tarea.
- **D6 sigue llegando:** `/vulnerabilities/fi/` respondió 200 en 125 pedidos, y la regla 6 marcó `page`.

| # | Segunda tanda | Tercera tanda (código final) |
|---|---|---|
| D1 SQLi | VP | **VP** (40018, `id`) |
| D2 SQLi ciega | VP | **VP** (40018, `id`) |
| D3 XSS reflejado | VP | **VP** (40012, `name`) |
| D4 XSS persistente | VP (por 40012) | **VP** (40012, `mtxMessage` y `txtName`) |
| D5 Inyección de comandos | VP | **VP** (90020 y 90037, `ip`) |
| D6 Inclusión de archivos | VP | **VP** (6, `page`) |
| D7, D9, D13 | No, como se esperaba | No, igual |
| D8 | No medido (excluido) | No medido (excluido) |
| D12 | VP | VP |

Vuelven a salir las dos fallas reales que no estaban en lo esperado: SQLi en `brute` (`username`)
y XSS en `csp` (`include`).

**Falsos positivos nuevos: 2**, de la regla 90037 (inyección de comandos por tiempo):

- en `sqli`, parámetro `Submit`;
- en `xss_d`, parámetro `default`.

En ninguno de los dos DVWA corre un comando, y 90037 mide demoras: la lentitud general del servidor
le alcanza para marcar.

- **`sqli`:** coincide con la traba de 20:33 a 20:37, cuando hubo 131 timeouts de 15 segundos en
  todas las páginas. La causa probable son las reglas de SQLi por tiempo ocupando la base, pero es
  una hipótesis: el log no lo muestra.
- **`xss_d`:** queda fuera de esa ventana. Sus dos respuestas lentas (9 y 15 segundos) fueron a las
  20:42:27 y 20:42:46, junto con un timeout aislado en `exec` a las 20:42:46. Fue otra demora más
  corta, de causa no averiguada.

En la segunda tanda no salieron, así que también acá **la corrida no es determinista**.

**Instancias duplicadas:** otra vez cada instancia aparece dos veces (198 filas, 91 distintas). Sigue
sin averiguarse por qué.

Después de la corrida, el login por defecto seguía andando (probado a mano: 302 a `index.php`).

## Resultado: VulnerableApp con semillas, código final y sola (2026-12-10, tercera tanda)

La misma corrida de la segunda tanda (116 semillas, 15 reglas, `--herramientas-rps 30`), ahora sin
DVWA en paralelo. Datos en `scan-output/va-semillas-final`.

- **Pedidos:** 18383, todos GET, en 26 minutos.
- **Rechazos y errores:** el proxy rechazó 17 pedidos sin URL absoluta, y hubo 5 timeouts.

| | Endpoints | Antes (sin semillas) | Segunda tanda (en paralelo con DVWA) | Tercera tanda (sola) |
|---|---|---|---|---|
| `UNSECURE` detectados (VP), estricto | 150 | 0 | 16 | **18** |
| Ídem, contando CWE-78 como CWE-77 | 150 | 0 | 18 | **20** |
| `SECURE` de la lista marcados (FP) | 31 | 0 | 0 | **0** |
| `SECURE` fuera de la lista marcados | | | 2 (Union LEVEL_4 y LEVEL_5) | **0** |

Lo que cambió entre las dos tandas:

- **`ErrorBasedSQLInjection`:** pasó de 0 a **2 de 4** (LEVEL_1 y LEVEL_2, 40018 en `id`), lo mismo
  que había dado el módulo aislado.
- **Union LEVEL_4 y LEVEL_5:** los dos falsos positivos no se repitieron.

El resto de los módulos dio exactamente lo mismo: los mismos niveles, reglas y parámetros.

Las dos diferencias van en el sentido de la hipótesis de la carga en paralelo. Con una sola
repetición no alcanza para darla por probada. **Para el README se toma la corrida sola**, que es la
condición documentada (una corrida por vez), y se dice que la otra dio 16 y 2 falsos positivos fuera
de la lista.

**Números para el README (reemplazan los de la segunda tanda):** **18 de 150** estricto (20 contando
CWE-78 como CWE-77) y **0 falsos positivos en 31**, contra 0 y 0 sin semillas. Para DVWA: **6 de 6**
filas de "ZAP full" (D1 a D6) con sesión, contra 0 sin sesión. En una de dos corridas aparecieron 2
falsos positivos de 90037 mientras el servidor estaba trabado.

**Cambio después de la tercera tanda:** una revisión puntual de cómo se decide si una ruta está
excluida no encontró bypass con la config por defecto de Apache. Sí encontró uno que depende de la
config: con `MergeSlashes Off` (o en un Apache anterior a 2.4.39), Apache resuelve `/logout.php//..`
a `/logout.php/` y ejecuta logout.php. Ahora también cuenta como excluida toda ruta que *pasa* por
una excluida antes de que un `..` la saque. Este cambio solo rechaza más rutas: ninguno de los pedidos
que llegaron a DVWA en la tercera tanda queda rechazado con la regla nueva (revisado contra su
`requests.jsonl`), así que los números de arriba siguen valiendo.

## Resultado: plantillas propias de Nuclei (2026-12-10)

Para la fila D13 se sumaron plantillas propias de vibescan (`scanner/herramientas/plantillas/`),
montadas de solo lectura junto a las oficiales. Seis plantillas, para configs de PHP, de
Python/Django y `database.yml`, en versión de ejemplo (`.dist`, `.sample`, `.example`, `.default`;
media) y de respaldo (`.bak`, `.old`, `.save`, `.orig`, `.backup`, `.txt`, `~`; alta). Buscan en la
raíz y en `config/`: 264 pedidos GET por escaneo, sin extractores. Validan el contenido además del
200: en PHP, el cuerpo tiene que empezar con `<?php` y traer una clave de configuración.

| App | Resultado |
|---|---|
| DVWA | **2 VP**, verificados a mano en dos corridas: `vibescan-php-config-ejemplo` marca `config/config.inc.php.dist` y `vibescan-php-config-respaldo` marca `config/config.inc.php.bak`, que DVWA crea al inicializar la base. Los dos son 200, empiezan con `<?php` y traen la contraseña de la base, que no aparece en el reporte, el log ni `findings.json`. `phpinfo.php` sigue sin detectarse (redirige al login) |
| Juice Shop | **0 falsos positivos.** De las 264 rutas, 254 recibieron el 200 con `index.html` del fallback de la SPA, y ninguna disparó |

Ninguna plantilla oficial pide `config/config.inc.php.*`. La oficial `php-backup-files` cubre parte
de las rutas en la raíz, pero lleva la etiqueta `fuzz` y queda excluida.

Sin resolver:

- **Pedidos perdidos:** en cada corrida, 9 o 10 de los 264 pedidos propios no llegan al proxy (no
  quedan en el log ni como rechazados, y no son siempre los mismos). Una ruta que existe se puede
  perder en alguna corrida. Resuelto en parte el 2026-12-11: ver
  [Pedidos perdidos de Nuclei](#pedidos-perdidos-de-nuclei-2026-12-11).
- **Montaje vacío:** si el directorio de plantillas llegara vacío al contenedor, el escaneo no lo
  avisaría.
- Las de Django disparan con cualquier config de Python servida como `settings.py.*`, y un
  `database.yml` que solo trae `url:` no dispara.


## Pedidos perdidos de Nuclei (2026-12-11)

Cuántos de los pedidos de las plantillas propias no llegaban al proxy, antes de este cambio:

| Corridas | Código | Plantillas propias | No llegaron al proxy |
|---|---|---|---|
| 2026-12-10 (arriba) | antes de la revisión | 264 pedidos | 9 o 10 por corrida |
| 2026-12-11, línea de base: Juice Shop 1, DVWA 3 | código previo a la revisión de código | 264 | 12, 22, 23 y 24 |
| 2026-12-11, después de la revisión: Juice Shop 1, DVWA 3 | código con la revisión de código (+ plantilla de listados) | 270 | 30, 21, 18 y 30 |

Con el log de errores de Nuclei (`-elog`, que el reporte usa desde el commit siguiente) se vieron
dos colas de conexiones llenas. Nuclei abre una
conexión por pedido, y muchas a la vez:

1. **Proxy:** usaba la cola por defecto de `socketserver`, de 5. Con la cola llena rechazaba la
   conexión; socat ya había aceptado la de Nuclei y la cerraba, y Nuclei veía un `EOF`. En una
   corrida de DVWA fueron 189 de unos 2600 pedidos, sin rastro en el log del proxy. Con
   `request_queue_size = 256` bajaron a 0.
2. **Relay:** socat escuchaba con su cola por defecto, también de 5. En Linux, una cola llena
   descarta el handshake en silencio y el cliente retransmite. El contador `ListenOverflows` del
   relay dio 72 en una corrida de DVWA. Con `backlog=256` (imagen `vibescan-relay:2`) dio 0 en las
   cuatro corridas en que se midió.

Con las dos colas corregidas, en las tres corridas finales (Juice Shop una vez y DVWA dos) llegaron
al proxy **los 270 pedidos propios de 270**. Los hallazgos fueron los mismos que en las corridas de
referencia, incluido `config/config.inc.php.dist`, que en las corridas de después de la revisión se había
perdido en una de tres.

**Sin resolver:** queda un residuo de pedidos que llegan al proxy, que el proxy manda y responde
completos en menos de 1,3 s (medido dentro del proxy, en una corrida), y que Nuclei da por vencidos
igual. En las corridas finales fueron 32, 35 y 94 por corrida, de unos 2750; de los 270 propios,
entre 0 y 15. La cantidad sigue a las retransmisiones TCP del relay (`TCPTimeouts`: 357, 374 y 946),
así que apunta a la red de Docker Desktop entre el relay y `host.docker.internal`, no a vibescan.
No cambiaron nada claro, con una corrida cada uno: el 80 % del ritmo, un cierre con espera en el
proxy y `-retries 1` (Nuclei no reintenta los timeouts). Las corridas finales tardaron entre 348 y
467 s, contra unos 300 antes; no se separó cuánto de eso es `-timeout 30` y cuánto la red.

Quedaron en Nuclei `-pc 5` (pedidos en vuelo acotados a 5 plantillas por 5 payloads) y `-timeout 30`
(más que los 15 s que el proxy espera al objetivo), los dos **sin efecto medido** sobre este residuo.
Como el residuo no se resolvió, el reporte lo informa: Nuclei escribe sus fallas con `-elog`, y el
aviso cuenta las que están en el alcance, con un tipo de un conjunto cerrado (sin texto de Nuclei), y
cuántos pedidos de las plantillas propias no tuvieron respuesta.

## ZAP con las colas de conexiones agrandadas: decisiones (2026-12-11, antes de correr)

Los números publicados de ZAP (VulnerableApp 18 de 150, DVWA 6 de 6 con sesión, los baseline de
Juice Shop y DVWA) se midieron con las colas de conexiones de 5 del proxy y del relay. ZAP sale por
el mismo proxy y el mismo relay que Nuclei, así que se repiten las corridas con el código de `main`
con las colas agrandadas (256, imagen `vibescan-relay:2`).

- **Comandos:** los mismos de la tercera tanda y de los baseline, cambiando solo `--out`:
  - baseline Juice Shop: `scan localhost:3000 --herramientas zap --herramientas-rps 30
    --herramientas-max-pedidos 20000` (como `juice-zap`);
  - baseline DVWA: `scan 127.0.0.1:4280 --herramientas zap --herramientas-timeout 15` (como
    `dvwa-zap3`);
  - DVWA con sesión: `scan 127.0.0.1:4280 --herramientas zap --ataque --herramientas-sesion
    lab/dvwa-sesion.yaml --herramientas-reglas 40018,40019,40020,40021,40022,40024,40027,40012,40014,40016,40017,90020,90037,6
    --herramientas-rps 30 --herramientas-timeout 60 --herramientas-max-pedidos 200000`;
  - VulnerableApp con semillas: `scan 127.0.0.1:9191 --herramientas zap --ataque
    --herramientas-inicio /VulnerableApp/ --herramientas-semillas lab/semillas-vulnerableapp.txt
    --herramientas-reglas` (las mismas 14 más 20019) `--herramientas-rps 30 --herramientas-timeout 90
    --herramientas-max-pedidos 200000`.
- **Orden:** los dos baseline, después DVWA con sesión y al final VulnerableApp, una corrida por vez.
- **Qué se mira, además del puntaje:**
  - en `requests.jsonl`, los errores del proxy por tipo: un `TimeoutError` es el objetivo que tarda,
    no una conexión perdida;
  - durante la corrida, cada pocos segundos, los contadores TCP del relay (`ListenOverflows`,
    `TCPTimeouts`, retransmisiones) y las clases de excepción del log de ZAP (`zap.log` y la salida
    del contenedor), solo contadores, sin URLs.
- **Comparación:** conjuntos de (ruta, regla, parámetro) de `herramientas-instancias.jsonl` contra
  `va-semillas-final`, `dvwa-sesion-final`, `juice-zap` y `dvwa-zap3`, y el puntaje de
  `puntaje_fase2.py` (que sobre `va-semillas-final` sigue dando 18, verificado hoy).
- **Límites, escritos antes:**
  - entre aquellas corridas y estas cambió más que las colas (la revisión de código toca
    `zap.py`, `proxy.py` y `herramientas.py`), así que una diferencia no se puede atribuir solo a las
    colas;
  - de las corridas viejas no hay contadores del relay ni log de ZAP: del lado de las conexiones solo
    hay "después";
  - la medición ya mostró variación entre corridas con el mismo código (VulnerableApp 16 y 18,
    `ErrorBasedSQLInjection` 0 y 2, falsos positivos de 90037 en una de dos corridas de DVWA).
- **Criterio:** si una corrida cambia un número publicado, se repite una vez antes de tocar los
  README. Solo se cambian si la repetición lo confirma.

## Resultado: ZAP con las colas agrandadas (2026-12-11)

Corridas de a una, con los comandos de la sección anterior y el código de `main` con las colas agrandadas.
Datos en `scan-output/colas-*`. Antes y durante cada corrida no había otro contenedor de vibescan
corriendo. Los contadores del relay salen de `/proc/net/netstat` y `/proc/net/snmp` del contenedor,
leídos cada 4 segundos hasta que se borra.

| Corrida | Filas del log del proxy (antes → ahora) | Puntaje (antes → ahora) | Conexiones del relay | `ListenOverflows` | Retransmisiones de SYN | Timeouts en ZAP / en el proxy |
|---|---|---|---|---|---|---|
| Baseline Juice Shop | 103 → 103 | 14 instancias → las mismas 14 | 94 | 0 | 0 | 0 / 0 |
| Baseline DVWA | 12 → 12 | Mismas severidades (1 alta, 3 medias, 5 bajas, 4 informativas) | 9 | 0 | 0 | 0 / 0 |
| DVWA con sesión | 4532 → 4609 | D1 a D6: 6 de 6 → **6 de 6** | 4610 | 0 | 414 | 15 / 135 |
| VulnerableApp, corrida A | 18383 → 18157 | 18 (20) → **16 (18)**, FP 0 de 31 | 18159 | 0 | 2109 | 103 / 4 |
| VulnerableApp, corrida C | 18383 → 18748 | 18 (20) → **18 (20)**, FP 0 de 31 | 18747 | 0 | 2369 | 67 / 4 |

Los timeouts en ZAP son las veces que `zap.log` nombra `ZapSocketTimeoutException`, no una cuenta
exacta de pedidos. Duración de VulnerableApp: 20 y 22 minutos ahora, contra 21 y 26 en la segunda y
la tercera tanda.

**Las colas no cambiaron ningún número publicado.** VulnerableApp dio 16 en una corrida y 18 en la
otra, la misma variación que ya habían mostrado la segunda y la tercera tanda con el código de
antes. DVWA sigue en 6 de 6, y los baseline dan lo mismo. Los README no se tocan.

**La corrida A desmiente la explicación por carga en paralelo.** La tercera tanda atribuyó el 16 de
la segunda a que corrió junto con DVWA. La corrida A corrió sola y dio 16, con el falso positivo
de Union LEVEL_5. La que dio 16 es la que recibió menos pedidos en Union: entre 99 y 132 por nivel,
contra 130 a 145 en las otras tres corridas.

**Las colas en sí:** `ListenOverflows` dio 0 en las cinco corridas. ZAP abre una conexión por pedido
(las conexiones del relay coinciden con los pedidos del proxy), pero con pocos hilos a la vez, no
cientos como Nuclei. No hay contadores de las corridas viejas, así que no se sabe si con la cola de
5 ZAP llegaba a llenarla. Los pedidos del proxy dan casi lo mismo que antes. Los cambios en la
cantidad de pedidos (±2 %) están dentro de la variación entre corridas.

El log del proxy sí permite comparar las trabas. Se contaron los huecos de 15 segundos o más sin
ningún pedido de ZAP:

| Corrida | Minutos | Huecos de 15 s o más | Minutos en esos huecos |
|---|---|---|---|
| VulnerableApp, segunda tanda (cola de 5) | 20,8 | 17 | 5,2 |
| VulnerableApp, tercera tanda (cola de 5) | 26,2 | 23 | 10,0 |
| VulnerableApp, corrida A (cola de 256) | 19,8 | 15 | 4,5 |
| VulnerableApp, corrida C (cola de 256) | 22,2 | 23 | 7,2 |
| DVWA con sesión, tercera tanda (cola de 5) | 16,7 | 8 | 2,4 |
| DVWA con sesión (cola de 256) | 18,2 | 8 | 2,3 |

Las trabas ya estaban con la cola de 5 y siguen igual con la de 256: no salen de las colas.

**Lo que sí aparece, y no lo resuelven las colas:** hay entre 9 y 13 retransmisiones de SYN cada
100 conexiones del relay hacia `host.docker.internal`. Es una cota de arriba de las conexiones
afectadas, porque una conexión puede retransmitir más de una vez. Es el mismo residuo de la red de
Docker Desktop que se vio con Nuclei. En VulnerableApp, ZAP dio por vencidos 67 y 103 pedidos
(`ZapSocketTimeoutException`), y el proxy solo vio 4 timeouts del objetivo: la mayoría no se venció
del lado de la app. En la corrida C, de los avisos de `zap.log` que dicen timeout, 51 traen la
regla: path traversal 28, inyección de comandos por tiempo 13 y spider o pedido base 10. Otros 8,
de open redirect, quedaron cortados en la copia y no se sabe su causa. Por módulo están repartidos. Apunta a pedidos perdidos entre el relay y
el proxy, como en Nuclei, pero no se comparó pedido por pedido.

### Detalle por corrida

- **Baseline Juice Shop:** las mismas 14 instancias, sin errores. Con el log de ZAP: 4 WARN y
  ninguna excepción.
- **Baseline DVWA:** los mismos 9 pedidos y el mismo `POST` del login rechazado. Cambian solo dos
  alertas pasivas de poco valor: el banner de versión (10036) sale en otro estático (el logo en vez
  del CSS), y `X-Frame-Options` (10020) aparece también en `/`.
- **DVWA con sesión** (`colas-dvwa-sesion`):
  - 4598 pedidos (2390 GET y 2216 POST) en 18 minutos. La sesión seguía activa al terminar y no
    apareció el aviso de la cookie. Después de la corrida, el login por defecto seguía andando
    (302 a `index.php`).
  - Ningún pedido llegó a una ruta excluida. El proxy rechazó 11: 5 path traversal con `\`
    codificada bajo `open_redirect/source/`, 4 sin URL absoluta y 2 fuera del alcance.
  - D1 a D6, VP con las mismas reglas y parámetros. En D4, la regla de XSS persistente (40014) marcó
    `mtxMessage` por primera vez; en las tandas anteriores solo había marcado 40012. Vuelven SQLi en
    `brute` y XSS en `csp`.
  - En `xss_s`, 40012 marcó también `btnSign`. Verificado a mano: ese parámetro no se refleja. Lo
    que vio ZAP es un payload guardado por otro parámetro, así que el parámetro está mal atribuido.
    No cambia D4.
  - **Falsos positivos: 8, contra 2 de la tercera tanda.** Son 7 de 90037 (inyección de comandos
    por tiempo): `brute` (`password`), `cryptography` (`message` y `password`), `csp` (`include`),
    `javascript` (`token`), `sqli` (`id`) y `sqli_blind` (`id`). Ninguno de esos módulos ejecuta
    comandos. Por eso se cuentan como falsos positivos, sin verificarlos uno por uno. El octavo es nuevo: 40018 en `xss_s` (`txtName`). Verificado a mano: `low` escapa el
    valor, y con comillas no hay error. Con más de 100 caracteres, MariaDB devuelve
    `Data too long for column 'name'`, y ZAP lo toma como error de SQL.
  - La traba del servidor se repitió igual: 135 timeouts del objetivo entre los minutos 6 y 10,
    contra 132 entre los minutos 5 y 9 antes, en las mismas rutas. 90037 mide demoras. No se separó
    si estos falsos positivos salen de esa traba o de las demoras del relay (414 retransmisiones de
    SYN, de un segundo o más cada una), y no se miró cuándo saltó cada alerta. Salieron en dos de
    tres corridas (2 y 7).
  - Instancias duplicadas, igual que antes: 212 filas, 98 distintas.
- **VulnerableApp, corrida A** (`colas-va-semillas`):
  - 16 de 150 estricto (18 con CWE-78 por CWE-77) y 0 de 31.
  - Faltaron `UnionBasedSQLInjection` LEVEL_1 y LEVEL_2. Volvió el falso positivo fuera de la lista
    en Union LEVEL_5 (40018), que la segunda tanda había tenido y la tercera no.
  - Los niveles de Union recibieron menos pedidos que en `va-semillas-final`: entre 99 y 132 por
    nivel, contra 130 a 144. En la corrida C fueron entre 131 y 145.
  - El resto, igual.
- **VulnerableApp, corrida B, perdida:** la PC entró en espera a los 5 minutos (18:56 hora local) y
  volvió a las 20:26. ZAP hizo 3150 pedidos, lo cortó el tope de 90 minutos y no dejó reporte. No
  se cuenta.
- **VulnerableApp, corrida C** (`colas-va-semillas-3`):
  - 18 de 150 estricto (20 con equivalencia), 0 de 31 y ningún falso positivo fuera de la lista.
  - Contra `va-semillas-final`, las mismas instancias de reglas activas. Difieren solo tres de la
    regla pasiva 10024 (información sensible en la URL), por nivel de `AuthenticationVulnerability`.

**Números para el README:** los puntajes no cambian por las colas, pero el README pasa a mostrar la
variación medida en vez de una sola corrida.
- VulnerableApp: **16 a 18 de 150** (18 a 20 con CWE-78 por CWE-77) y **0 falsos positivos en 31**.
  Con el código de ahora, 18 en una de dos corridas válidas y 16 en la otra. Con lo de antes, 16 y 18.
- DVWA con sesión: **6 de 6**. Los falsos positivos de 90037 aparecieron en dos de tres corridas
  (2 y 7), y una vez el de 40018 en `xss_s`.

**Nota de método:** desde Git Bash, `--herramientas-inicio /VulnerableApp/` llega convertido a una
ruta de Windows (conversión de rutas de MSYS) y vibescan lo rechaza sin escanear. Hace falta
`MSYS_NO_PATHCONV=1`, o correr desde PowerShell.
