# Herramientas externas (Fase 2): ZAP y Nuclei

Diseño del control de salida, probado el 2026-12-09 en Windows con Docker Desktop 28.3.

## Cómo se controla lo que piden

```
[ZAP o Nuclei]  --red interna, sin salida-->  [relay: socat]  --host.docker.internal-->  [proxy de vibescan, 127.0.0.1]  -->  objetivo
```

- **Red interna de Docker (`--internal`).** La herramienta corre solo en esa red. No tiene ruta
  por defecto: no llega a internet, al host ni al gateway, ni por nombre ni por IP. Se probó con
  1.1.1.1, 8.8.8.8, la IPv4 y la IPv6 de `host.docker.internal` y el gateway de la red.
- **Relay (`relay.Dockerfile`).** Es un `socat` sin lógica, con alias `salida` en la red interna y
  conectado también al bridge. Reenvía todo al puerto del proxy en el host. La herramienta se
  configura con `http://salida:8080` como proxy. Si lo ignorara, no tendría otra salida. Escucha
  con una cola de 256 conexiones (`backlog=256`): con la de socat por defecto (5), Linux descartaba
  en silencio conexiones de Nuclei cuando abría muchas a la vez. El proxy también usa una cola de
  256, por el mismo motivo. La imagen es `vibescan-relay:2`: con una instalación anterior, hay que
  volver a correr `py -m vibescan herramientas preparar` para construirla.
- **Proxy (`vibescan/proxy.py`).** Corre dentro del proceso de vibescan y toma todas las decisiones:
  - **Alcance:** solo pedidos al host, esquema y puerto exactos del objetivo (`Target.in_scope`).
    Se conecta a una dirección que sale del `Target` y reescribe el Host. `localhost` va a 127.0.0.1.
  - **https:** con un objetivo https, el único CONNECT aceptado es al host y puerto del objetivo. El
    proxy termina ese TLS con un certificado propio, efímero y autofirmado (las herramientas no lo
    validan), y cada pedido de adentro del túnel pasa por el mismo control. Hacia el objetivo, el
    certificado se valida, salvo en el lab (OWASP Benchmark es autofirmado).
  - **Métodos por nivel:** `BASELINE` admite GET y HEAD. `ATAQUE` admite además POST, PUT, PATCH,
    DELETE y OPTIONS.
  - **Rechazos fijos:** cualquier otro CONNECT, websockets y cuerpos chunked.
  - **No sigue redirecciones:** el 3xx vuelve a la herramienta y el pedido siguiente pasa por el
    mismo control.
  - **Ritmo y tope propios:** al llegar al tope contesta 429 y marca `budget_exceeded`, para cortar
    el contenedor. Esos 429 son pedidos en alcance: se cuentan aparte, no como rechazos, así que no
    cortan un full scan que espera a su tope de tiempo. Al log va el primero y un total al cerrar.
  - **Log:** cada pedido, permitido o rechazado, va al `RequestLog` del escaneo, sin query string.
    De los CONNECT rechazados se loguea el destino (`connect://host:puerto`).
- **Tests:** `tests/test_proxy.py` corre sin Docker, así que también corre en CI. Prueba otro host,
  otro puerto, usuario en la URL, CONNECT, el túnel https (con su alcance y sus métodos), el salto
  de una redirección a otro host, los métodos de cada nivel, websockets, chunked, los headers de
  proxy, el tope y el log sin query. `tests/test_herramientas.py` prueba los chequeos con un runner
  falso que pide por el proxy real, el filtro `scrub` y las barreras de `--ataque`.

## Lo que mostraron los spikes

- **Nuclei 3.11.1** (`projectdiscovery/nuclei`, con `-p http://salida:8080 -ni -duc`): sus pedidos
  a `localhost` pasan por el proxy y quedan en el log. La imagen no trae plantillas. Manda un
  User-Agent de Safari, así que hay que fijar uno propio con `-H`.
- **ZAP 2.17.1** (`ghcr.io/zaproxy/zaproxy:stable`, `zap-baseline.py` con
  `-config network.connection.httpProxy.*`): spider y pasivo pasan por el proxy, incluidos
  `robots.txt` y `sitemap.xml`. Además intentó 7 CONNECT por su cuenta, porque `zap-baseline.py`
  siempre corre `-addonupdate`. El proxy los rechazó. Sin el proxy, esos pedidos habrían salido a
  internet.
- **Baseline no ataca:** hace spider y reglas pasivas. Las inyecciones y los XSS necesitan
  `zap-full-scan.py`.
- **Las salidas traen secretos completos.** El reporte de ZAP repite URLs con su query (por ejemplo,
  `?token=...`). Se parsean en un directorio temporal, se enmascaran antes de crear el `Finding` y se
  borran.

## Plantillas de Nuclei

`py -m vibescan herramientas preparar` baja el release v10.5.4 de nuclei-templates **dentro de un
contenedor**, verifica su sha256 (fijado en `vibescan/herramientas.py`) y deja solo `http/exposures`
(715 plantillas) en el volumen `vibescan-nuclei-plantillas-v10.5.4`. Nuclei lo monta en solo
lectura. Las plantillas no pasan por el disco de Windows: Defender puso en cuarentena el tarball
la primera vez que se bajó al host, porque describen exploits. Eso no se arregla con una exclusión.

El último paso del script escribe el marcador `/plantillas/.vibescan-ok`. `herramientas estado`,
`preparar` y el escaneo lo verifican: sin él, el volumen cuenta como faltante (por ejemplo, si la
preparación se cortó a la mitad), el escaneo de Nuclei pide `herramientas preparar`, y `preparar`
borra el volumen incompleto y lo rehace. Un volumen preparado antes del marcador se rehace una vez.

## Plantillas propias de Nuclei

`herramientas/plantillas/vibescan-*.yaml` son 7 plantillas de vibescan, en español. Seis detectan
configs de ejemplo o de respaldo que se sirven como texto en vez de ejecutarse (abajo). La séptima,
`vibescan-listado-directorio`, pide 6 carpetas comunes (`/ftp/`, `/uploads/`, `/files/`, `/backup/`,
`/public/`, `/logs/`) y dispara solo con el título de un listado (serve-index, Apache, nginx o
`http.server`), no con el fallback de una SPA: MEDIA.

Nuclei escribe en `nuclei-errores.jsonl` (`-elog`, dentro de la carpeta temporal que se borra al
terminar) los pedidos que fallaron de su lado. El reporte avisa dos cosas:

- **Fallas:** cuántos pedidos dentro del alcance fallaron y de qué tipo. Hay cuatro tipos fijos:
  sin respuesta a tiempo, con la conexión cortada, con la conexión rechazada o con otro error. No se
  copia texto de Nuclei, que puede traer un header o una ruta con un token. Lo que el proxy rechazó
  por estar fuera de alcance no se cuenta otra vez.
- **Plantillas propias:** cuántos de sus 270 pedidos no tuvieron respuesta para Nuclei, porque no
  llegaron al proxy o porque fallaron de su lado. Si se alcanzó el tope de pedidos, este aviso no
  sale, porque ya hay uno propio del tope.

En los dos casos, una exposición en esas rutas puede no haber salido. Medición y causas en
[`lab/medicion-fase2.md`](../lab/medicion-fase2.md#pedidos-perdidos-de-nuclei-2026-12-11).

Las de configs:

- **Qué buscan:**
  - **PHP:** `config.inc.php`, `config.php`, `wp-config.php`, `configuration.php`, `settings.php`,
    `database.php`, `db.php` y `local.php`.
  - **Python o Django:** `settings.py`, `local_settings.py` y `settings_local.py`.
  - **Rails:** `database.yml`.
- **Dónde:** en la raíz y en `config/`.
- **Severidad:** MEDIA las de ejemplo (`.dist`, `.sample`, `.example`, `.default`) y ALTA las de
  respaldo (`.bak`, `.old`, `.save`, `.orig`, `.backup`, `.txt`, `~`).
- **Pedidos:** solo GET, 264 por escaneo, y sin extractores. El hallazgo dice dónde está el archivo,
  nunca qué contraseña trae.
- **Validación del contenido,** además del 200:
  - En PHP, `<?php` al principio del cuerpo más una clave de config (`$_DVWA[`, `db_password`,
    `define('DB_...`).
  - En las demás, un marcador del formato y una clave, más un negativo de HTML.
  - Así no dispara el fallback de una SPA (200 con `index.html` para cualquier ruta).
- **Montaje:** de solo lectura, en `/plantillas-vibescan`, con un segundo `-t`, aparte del volumen de
  las oficiales, que no cambia. No pasan por el volumen porque no describen exploits. Si el
  directorio falta, Nuclei corre solo con las oficiales y el reporte lo avisa.
- **Por qué hacían falta:**
  - La oficial `php-backup-files` cubre parte de estas rutas (`wp-config.php.*`, `config.inc.php.*` en
    la raíz), pero lleva la etiqueta `fuzz` y queda excluida.
  - Ninguna oficial pide `config/config.inc.php.*`, que es donde DVWA deja su `.dist`.
- **Hallazgos repetidos:** la oficial `generic-php-files` sí corre y pide 10 de estas rutas
  (`/config.php.bak`, `/settings.php.dist`...). Si las dos disparan en la misma URL, `parse_report`
  deja solo la propia.
- **Tests:** `tests/test_nuclei_plantillas.py` evalúa los matchers en Python contra cuerpos de prueba
  (SPA, HTML, PHP ejecutado, JSON). Si la imagen está, corre `nuclei -tl` y `-validate` en Docker, sin
  red. Hay que listar primero: con un directorio vacío, `-validate` también dice "validated
  successfully".

## Primeras corridas (2026-12-09, lab)

- **ZAP baseline contra VulnerableApp** (`--herramientas-inicio /VulnerableApp/`, 1 minuto de
  spider): 206 pedidos, todos GET, y 5 hallazgos. Con `-silent -notel`, ZAP no intentó ningún
  CONNECT propio. Esa corrida encontró un hash bcrypt en una respuesta, que `scrub` no
  enmascaraba (la excepción para rutas era demasiado amplia): se corrigió y hay test.
- **Nuclei contra Juice Shop:** 2183 pedidos en 2 minutos. Encontró `/metrics` y el swagger. El
  proxy rechazó 23 POST y OPTIONS de plantillas, por el nivel sin ataques.

La medición completa contra lo esperado va en `lab/medicion-fase2.md`.

## Revisión independiente (2026-12-09)

Antes del commit, un subagente revisó el código sin conocer el diseño. No encontró forma de salir
del host del objetivo por el proxy. Sí encontró y se arregló:

- **`scrub`:** dejaba pasar contraseñas de cadenas de conexión (`postgres://usuario:clave@`),
  contraseñas cortas en `CLAVE=valor`, `;jsessionid=` y tokens en la ruta. Ahora tapa las
  credenciales de cualquier esquema, el valor entero de toda clave con nombre de secreto y los
  tramos de ruta con forma de token (también en el log del proxy). De lo que extrae Nuclei solo
  quedan el tipo y el largo.
- **Números:** `--herramientas-rps nan` desactivaba el ritmo. Ahora la CLI y el `RateLimiter`
  exigen números finitos mayores a 0.
- **Cierre:** al cortar una herramienta, los pedidos que esperaban turno salían igual, y un cliente
  lento podía colgar `stop()`. Ahora la espera del limitador se cancela, nada sale después de
  `stop()` y el cierre tiene un plazo.
- **Cuerpos:** un GET podía llevar cuerpo y un `Content-Length` duplicado o raro (`0_41`). Ahora se
  rechazan, y el proxy regenera el `Content-Length`. Sin nivel de ataque, tampoco pasan los headers
  que cambian el método o la ruta (`X-HTTP-Method-Override`, `X-Original-URL`).
- **Runner:** la limpieza ahora es paso por paso, con la salida cruda borrada primero. Todo lleva
  la etiqueta `vibescan.herramienta`, el relay tiene su propia red (no el bridge por defecto) y
  existe `herramientas limpiar`.
- **Tope:** ahora es compartido entre las herramientas y, en un autorizado, descuenta lo que usa la
  Fase 1.
- **Otros:** el import circular, los rechazos sin límite en el log (más de 1000 cortan la
  herramienta) y los pedidos malformados que no quedaban en el log.

Queda abierto, a propósito: el proxy en 127.0.0.1 no pide autenticación. Cualquier proceso local
puede usarlo mientras dura una corrida, pero solo llega al objetivo autorizado.

## Lo que enseñó la medición (2026-12-10)

- **El spider de los scripts de ZAP arranca en la raíz del host**, aunque `-t` tenga una ruta
  ("always reset to spider the host"). Si la app no vive en `/`, desde ahí no encuentra nada. Con
  `--herramientas-inicio` distinta de `/`, vibescan deja un hook (`--hook`, en la carpeta de trabajo)
  que siembra el spider con esa ruta.
- **`-config scanner.maxScanDurationInMins` no se respeta en el full scan**: un piloto siguió
  mandando pedidos hasta que se lo mató, sin reporte. Ahora el tope va por el mismo hook, con la API
  (`zap.ascan.set_option_max_scan_duration_in_mins`), y se verificó que corta y deja reporte. Lo
  calcula `--herramientas-timeout`: menos el spider, menos 5 minutos de pasivo (`-T`) y 3 de margen.
- **Con 2 hilos por host (el default), el escaneo activo no pasa de unos 12 pedidos/seg**. El hook
  sube a 8; el ritmo lo sigue poniendo el proxy.
- **Al llegar al tope de pedidos, el full scan ya no se mata a los 120 s**: se espera a que termine
  por tiempo, porque después del tope el proxy no deja pasar nada. Antes se perdía el reporte entero.
- **`--herramientas-alcance` necesita la exclusión global de ZAP además del proxy**, o el escaneo
  activo ataca cada URL rechazada. La regex va sin barras invertidas (la config de ZAP se las come y
  queda inválida) y con el host en un cuantificador posesivo, para que no retroceda.
- **`-j` en ZAP 2.17 es el Client spider**, no el Ajax. Contra VulnerableApp no generó ningún pedido
  nuevo en 3 minutos y la opción se sacó.
- **VulnerableApp va por `127.0.0.1`**: su sitemap usa ese host y ZAP no sigue enlaces a `localhost`.

## Pendiente

- Medir contra `lab/medicion-fase2.md`: VulnerableApp, Benchmark (https, una muestra por
  categoría), Juice Shop y DVWA. DVWA necesita sesión y eso todavía no está.
