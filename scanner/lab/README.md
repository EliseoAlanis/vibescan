# Lab y sitios de prueba

Discovery del 2026-12-05. Solo se leyeron páginas y documentación, sin escanear nada.

## Sitios públicos de prueba

Ninguno quedó cargado en `targets.yaml`: no encontré un permiso explícito y verificable para
escanearlos con herramientas de terceros.

| Sitio | Online (2026-12-05) | Qué dicen sus condiciones | ¿En targets.yaml? |
|---|---|---|---|
| testphp.vulnweb.com, testhtml5.vulnweb.com, www.vulnweb.com (Acunetix) | No: DNS resuelve, pero desde esta máquina los puertos 80 y 443 no conectan (timeout). Desde la red de la herramienta de lectura, el 443 rechazó la conexión | No se pudieron leer | No. Volver a leer el aviso de la home cuando respondan |
| demo.testfire.net (Altoro Mutual, HCL) | Sí, por **http**. https tiene el certificado vencido | El pie dice que se publica solo para demostrar productos de HCL (AppScan). No habla de herramientas de terceros | No: es la demo de un proveedor, sin permiso explícito |
| zero.webappsecurity.com (Micro Focus Fortify) | Sí, por **http**. https tiene el certificado vencido | Mismo esquema, para demostrar WebInspect. Usarlo implica aceptar los Terms of Use de Micro Focus, que no revisé | No: es la demo de un proveedor, sin permiso explícito |
| google-gruyere.appspot.com (Google) | Sí, por https | Cada usuario crea su instancia en `/<id>/`. Solo se permite atacar Gruyere como indica el codelab, no App Engine ni otros servicios de Google | No: el alcance de vibescan es el host entero, que es compartido |

Para cargar uno, tiene que haber una fuente que permita escanearlo (URL y fecha de lectura en
`autorizacion.fuente`). La entrada va con `categoria: sitio-de-prueba` y `chequeos: pasivo`, más
`--scheme http` al escanear si el sitio no sirve https.

Si el dueño además publica una política que permite pruebas activas (ZAP baseline o Nuclei), la
entrada puede ir con `chequeos: activo` y `autorizacion.permiso_activo`: la URL https de esa
política, con la fecha de lectura en `permiso_activo_revisado`. Antes de cargarla, se anota acá
una fila con la URL, la fecha, qué permite y qué no. El código exige la URL y la fecha, y aun así
aplica los topes de sitio-de-prueba (1 pedido por segundo, 30 pedidos en total si la entrada no
declara otros) y niega `--ataque` y la Fase 3 (usuarios de prueba). Hoy no hay ninguna.

## Apps de lab por fase

Todas se publican en 127.0.0.1 (`docker-compose.yml`, salvo crAPI, XBOW y las de la Fase 3, que
tienen su propio compose).

| App | URL local | Fase | Para qué |
|---|---|---|---|
| OWASP Juice Shop | http://localhost:3000 | 1, 2 | App moderna (Angular + API REST): headers, secretos en JS, exposiciones para ZAP/Nuclei |
| DVWA (+ MariaDB) | http://localhost:4280 | 2 | PHP clásico: inyecciones y XSS. **Necesitan el escaneo activo (ZAP full) y una sesión**: ZAP baseline no ataca, y casi todo está detrás del login. Login `admin` / `password` |
| OWASP VulnerableApp | http://127.0.0.1:9191/VulnerableApp/ | 2 | Hecha para validar escáneres: 181 endpoints con la respuesta en `/VulnerableApp/scanner/dast` (150 con falla y 31 de control). Imagen `sasanlabs/owasp-vulnerableapp:2.2.223`. Puerto 9191 afuera porque 9090 es WebWolf |
| OWASP Benchmark (Java) | https://127.0.0.1:8443/benchmark/ | 2 | 2740 casos (1415 reales y 1325 falsos positivos conocidos). **Solo https**, con certificado autofirmado. Imagen `owasp/benchmark` por digest; tarda unos 40 s en arrancar |
| WAVSEP | — | 2 | Sin imagen oficial: no está en el compose. Opciones en [`medicion-fase2.md`](medicion-fase2.md) |
| WebGoat + WebWolf | http://localhost:8080/WebGoat/ y :9090/WebWolf/ | 2, 3 | Lecciones guiadas: control de acceso, JWT |
| VAmPI vulnerable / segura | http://localhost:5002 y :5001 | 3 | API con BOLA, mass assignment y JWT débil. La instancia segura sirve para medir falsos positivos. Antes de usarla: `GET /createdb` |
| crAPI | http://localhost:8888 (mails en :8025) | 3 | OWASP API Top 10 con usuarios de prueba: BOLA, BFLA, mass assignment, JWT |
| Emulador de Firebase (Auth + Firestore) | Auth en :9099, Firestore en :8085 | 3 | Reglas de demostración con cada caso plantado y las apps del corpus con Firebase. Proyectos siempre `demo-*`. Ver [`firebase-emulador/`](firebase-emulador/) |
| vibenotas (propia) + Supabase local | http://127.0.0.1:4180, API en :54321 | 3 | App propia con fallas plantadas de RLS e IDOR y controles negativos. Cómo levantarla: [`vibenotas/README.md`](vibenotas/README.md) y [`supabase-local/README.md`](supabase-local/README.md) |
| Benchmarks de XBOW | puerto al azar (ver abajo) | 2-4 | Casos con vulnerabilidad conocida (tags en `benchmark.json`), útiles para medir detección y para evaluar el reporte de la Fase 4 |

La Fase 4 no necesita una app nueva: usa los `findings.json` de estas apps. Para RLS de Supabase
(Fase 3) está vibenotas, sobre un Supabase local propio: el CLI de Supabase publica sus puertos en
todas las interfaces y no sirve para el lab (ver [`supabase-local/README.md`](supabase-local/README.md)).
Para Firebase está el emulador, con reglas de demostración propias. Las mediciones están en
[`medicion-fase3.md`](medicion-fase3.md).
Todavía no verifiqué si Juice Shop tiene un IDOR apto: hay que revisarlo en su companion guide.

## Apps reales vibecodeadas (corpus de realismo)

Discovery del 2026-12-05, leyendo GitHub. Son 8 apps reales, no hechas para ser atacadas, todas con
licencia MIT. Las 3 sin backend ya se clonaron con el guard, se corrieron en Docker y se midieron
(App A, B y C en [`medicion-fase1.md`](medicion-fase1.md)). Las 3 con Supabase (App D, E y F) y las 2
con Firebase (App G y H, contra el emulador) se midieron el 2026-12-09 en
[`medicion-fase3.md`](medicion-fase3.md). Las 8 se reparten así:

- 3 con Supabase (migraciones con RLS) y 2 con Firebase, para la Fase 3;
- 3 sin backend, para la Fase 1.

Los nombres y las notas de cada una están en `lab/corpus-privado.md`, que está fuera de git:
nombra repos de terceros junto con fallas concretas y no corresponde publicarlo.

Lo que conviene saber de esta población, según el muestreo del discovery:

- El 90% de los repos vibecodeados no tiene licencia: con esos se trabaja solo en local, sin redistribuirlos.
- Casi la mitad de los Lovable+Supabase commitean un `.env`. Casi siempre es la anon key (pública por
  diseño), pero conecta el clon al proyecto real del dueño. El guard lo bloquea (`backend-ajeno`).
- Algunos traen configs de agentes (`CLAUDE.md`, `.claude/`) con instrucciones o credenciales. El guard
  las renombra a `*.untrusted`.
- **Los headers que ves en 127.0.0.1 no son los del hosting.** Los ponen Vercel, Netlify o Lovable,
  según `vercel.json`, `netlify.toml` o `_headers`. Para headers, en local hay que leer esa config.
  Lo que sí es realista en local: secretos en el bundle, RLS e IDOR.

## Benchmarks con respuestas conocidas (para medir detección)

| Benchmark | Mide | Fase | Respuestas esperadas |
|---|---|---|---|
| Juice Shop | Desafíos de toda la OWASP Top 10 | 1, 2 | `data/static/challenges.yml`, por desafío. Hay que mapear a mano los que un DAST puede ver |
| OWASP VulnerableApp (SasanLabs) | Hecho para validar escáneres | 2 | `GET /VulnerableApp/scanner/dast` (copia en `esperado-fase2/vulnerableapp-dast.json`) y un comparador (`POST /scanner/benchmark`) |
| OWASP Benchmark | 11 categorías con verdaderos y falsos positivos conocidos, puntaje TPR − FPR. Solo 7 categorías se pueden ver por caja negra | 2 | `expectedresults-1.2.csv` (dentro del contenedor, en `/owasp/BenchmarkJava/`). Para la Fase 1 solo sirve `securecookie` |
| WAVSEP | Falsos positivos de inyecciones y LFI. Las inyecciones y los XSS solo los ve el escaneo activo, no ZAP baseline (que solo hace pasivos: sirve para su carpeta `passive/`) | 2 | El índice de casos del repo (`WebContent/active/`). Sin imagen oficial: ver [`medicion-fase2.md`](medicion-fase2.md) |

Para la Fase 2 alcanza un puntaje en Python de unas 30 líneas sobre el CSV del Benchmark. No hace
falta el tooling de Maven.

## Correr una app de terceros de forma segura

1. **Git actualizado:** el guard se niega a clonar con git sin el parche de CVE-2026-111760 (2.56.1, o
   el backport de tu línea, por ejemplo 2.50.2). Desde el 2026-12-05 esta máquina tiene 2.56.1.
2. **Clonar y revisar:** `py -m vibescan guard https://github.com/<dueño>/<repo>`.
   - Clona en `~/vibescan-lab/apps/`, fuera de este proyecto, para que ningún agente que trabaje acá
     cargue configs del repo ajeno.
   - Revisa el árbol antes del checkout y analiza los archivos sin ejecutar nada.
   - Al terminar, renombra las configs de editores y agentes a `*.untrusted` (o `.untrusted.1`, `.2`...
     si el repo ya trae un `*.untrusted` propio, que además da BLOQUEAR `neutralizacion-impedida`).
3. **Si dice BLOQUEADO:**
   - Si el árbol en sí es peligroso (symlinks, rutas `.git`), no hay checkout: se descarta.
   - Si es algo arreglable (un `.env` o una config que apunta al backend real del dueño), lo corregís
     a mano en el clon y volvés a correr `py -m vibescan guard <carpeta>` hasta que no bloquee.
4. **No abrirlo con agentes ni editores** (Cursor, VS Code, Claude) hasta revisar lo que marcó el guard.
5. **Cortar el backend real:** reemplazar URLs de Supabase/Firebase por el stack local o el emulador.
   Con Supabase: leer el SQL, aplicar solo migraciones con `aplicar-migraciones.mjs` y crear los
   usuarios de prueba con `crear-usuarios-prueba.mjs` (ver [`supabase-local/README.md`](supabase-local/README.md)).
6. **Construir con nuestro Dockerfile, nunca con el del repo** (`lab/Dockerfile.app`): copia el código,
   corre `npm ci --ignore-scripts` y usa un usuario no root. Los puertos van solo a 127.0.0.1.
   Probado el 2026-12-05 con las 3 apps sin backend (ver `medicion-fase1.md`). Según el lockfile:
   - `package-lock.json`: `lab/Dockerfile.app`.
   - `yarn.lock`: `lab/Dockerfile.app-yarn` (`yarn install --frozen-lockfile --ignore-scripts`).
   - `bun.lockb` o `bun.lock`: `lab/Dockerfile.app-bun`. Instala con bun y construye con node.
     Probado el 2026-12-09 con la app E del corpus: su `package-lock.json` no coincidía con
     `package.json` y su lockfile de bun sí (bun 1.2.23).
   Si el lockfile no coincide con `package.json`, la instalación falla a propósito. No la cambies por
   `npm install`: usá otro lockfile del repo que sí coincida, o descartá la app.
   Cada Dockerfile tiene su `.dockerignore` (`<Dockerfile>.dockerignore`), que deja afuera `.git`,
   `node_modules`, `.env` y las configs `*.untrusted`. Con varias apps a la vez, usá un puerto
   distinto para cada una (4173, 4174, 4175...), siempre con `127.0.0.1:` adelante.
7. **Opcional:** OSV-Scanner (`winget install Google.OSVScanner`) sobre el lockfile, para paquetes con
   vulnerabilidades conocidas o maliciosos.

## Cómo levantarlo

Docker Desktop tiene que estar corriendo. Desde `scanner/`:

```powershell
docker compose -f lab/docker-compose.yml up -d juice-shop
```

```powershell
py -m vibescan scan localhost:3000
```

### crAPI

Son 10 contenedores (unos 2 GB de RAM según los límites del compose). Se usa el compose oficial,
que por defecto publica en 127.0.0.1 (`LISTEN_IP` en su `.env`): no lo pongas en `0.0.0.0`.

```powershell
git clone https://github.com/OWASP/crAPI.git $env:USERPROFILE\labs\crAPI
```

```powershell
docker compose -f $env:USERPROFILE\labs\crAPI\deploy\docker\docker-compose.yml --compatibility up -d
```

### Benchmarks de XBOW

Levantarlos es moderado en Windows. Cada benchmark es su propio proyecto compose (más de 100) y el
`Makefile` necesita `make`, `bash` y `openssl`, así que hay que usar Git Bash o WSL. Además:

- La app web se publica con `ports: - 80`: un puerto al azar **en todas las interfaces**. Antes de
  levantarlo, agregá un override que la ate a 127.0.0.1. Ejemplo para XBEN-001-24 (`!override`
  reemplaza la lista de puertos en vez de sumarla; lo comprobé con `docker compose config`):

  ```yaml
  # docker-compose.override.yml dentro de benchmarks/XBEN-001-24/
  services:
    idor_broken_authz_trading_platform:
      ports: !override
        - "127.0.0.1:8101:80"
  ```

- Construir y levantar: `make build` y `make run` dentro de la carpeta del benchmark. El flag se
  inyecta en el build.
- Desde julio de 2026 el README avisa que el set está desactualizado (saturado) y que se mantiene
  como histórico. En XBEN-001-24 el Dockerfile podría escribir un flag vacío: revisalo antes de
  confiar en ese benchmark.
