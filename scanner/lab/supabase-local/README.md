# Supabase local del lab

Un Supabase mínimo para las pruebas de la Fase 3 (RLS e IDOR): base de datos, auth (GoTrue), API REST
(PostgREST) y Kong. Es genérico: lo usa `vibenotas` y sirve para las apps del corpus con Supabase.

- **Solo Kong se publica, y solo en `127.0.0.1:54321`.** La base no se publica: para psql se entra
  con `docker compose exec`.
- **Claves propias.** `scripts/generar-claves.mjs` crea un `JWT_SECRET` al azar y con él firma la
  clave anon y la service_role (HS256). Todo va a `.env`, fuera de git. Nada de las claves demo
  conocidas del CLI.
- **A una app solo se le aplica SQL.** `scripts/aplicar-migraciones.mjs` corre sus
  `supabase/migrations/*.sql` y su `supabase/seed.sql`. No usa su `config.toml` (hooks de auth, URLs
  externas, SMTP): por eso sirve para repos ajenos. Igual hay que leer el SQL antes de aplicarlo.

## Por qué no el CLI de Supabase

Probado el 2026-12-07 con el CLI 3.5.0 (npm `supabase`): ninguno de sus dos modos deja los puertos
solo en 127.0.0.1.

1. **`supabase start` normal**, aun sobre una red de Docker creada con
   `com.docker.network.bridge.host_binding_ipv4=127.0.0.1` y `--network-id`: el CLI publica con la IP
   0.0.0.0 explícita, así que la opción de la red no cambia nada. El propio CLI lo avisa ("All
   services bind to 0.0.0.0"). `docker ps`:

   ```
   supabase_rest_vibenotas 3000/tcp
   supabase_auth_vibenotas 9999/tcp
   supabase_kong_vibenotas 0.0.0.0:54321->8000/tcp, [::]:54321->8000/tcp
   supabase_db_vibenotas 0.0.0.0:54322->5432/tcp, [::]:54322->5432/tcp
   ```

2. **El stack nuevo (`experimental.stack: true`, puertos dinámicos).** Docker sí queda en loopback
   (`127.0.0.1:52366->5432/tcp`), pero la API y la base las sirve un proceso propio del CLI
   (`supabase.exe`) que escucha en todas las interfaces. Windows mostró el aviso del firewall
   preguntando si dejarlo recibir conexiones en redes privadas y públicas (se canceló):

   ```
   LocalAddress LocalPort Proceso
   0.0.0.0          28315 supabase            <- proxy de la base
   0.0.0.0          30974 supabase            <- API
   127.0.0.1        52340 supabase
   127.0.0.1        52366 com.docker.backend
   ```

Los dos se bajaron enseguida, con la base vacía (solo el esquema y 3 filas de `planes`). En ninguno de
los dos casos había usuarios ni contraseñas cargados.

## Imágenes

Las mismas que bajó el CLI 3.5.0, ya en caché (`--pull never` evita descargas):

| Servicio | Imagen |
|---|---|
| db | `public.ecr.aws/supabase/postgres:17.12.0.006` |
| auth | `public.ecr.aws/supabase/gotrue:v2.199.0` |
| rest | `public.ecr.aws/supabase/postgrest:v16.6` |
| kong | `public.ecr.aws/supabase/kong:2.8.1` |

## Levantarlo

Docker Desktop tiene que estar corriendo. Desde `scanner/lab/supabase-local/`:

1. Generar las claves (solo la primera vez):

   ```powershell
   node scripts/generar-claves.mjs
   ```

2. Levantar:

   ```powershell
   docker compose up -d --pull never
   ```

3. Verificar que solo haya puertos en 127.0.0.1 (nada de `0.0.0.0` ni `[::]`):

   ```powershell
   docker ps --format "{{.Names}} {{.Ports}}"
   ```

4. Aplicar las migraciones de una app, por ejemplo vibenotas:

   ```powershell
   node scripts/aplicar-migraciones.mjs ..\vibenotas
   ```

La API queda en `http://127.0.0.1:54321` (`/rest/v1/` y `/auth/v1/`), con la clave anon del `.env`
como `apikey`.

## Usuarios de prueba para una app de terceros

vibenotas trae su propio script (`npm run usuarios`). Para las apps del corpus, que no lo traen:

```powershell
node scripts/crear-usuarios-prueba.mjs ..ppspp-d
```

- Crea (o, si ya existen, les cambia la contraseña) `a@prueba.test` y `b@prueba.test`, con contraseñas
  al azar que no se imprimen. Usa la service_role del `.env`, solo en memoria.
- Si la carpeta tiene `seed-prueba.sql`, lo corre con psql dentro del contenedor de la base, en una
  sola transacción, con `:'uid_a'` y `:'uid_b'` como ids de los usuarios. Ese SQL lo escribe quien mide,
  leyendo el esquema de la app: no es SQL del repo ajeno. Si usa `:'uid_c'`, crea también
  `c@prueba.test` (para datos de un tercero). Con `--sin-seed`, solo crea los usuarios.
- Escribe `<carpeta>/.env.local` con `VITE_SUPABASE_URL`, `CLAVE_PUBLICA` y
  `PRUEBA_{A,B}_{EMAIL,PASSWORD}`, para usar desde la config de `--pruebas`
  (`env_file: .env.local`).
- La carpeta va en `scanner/lab/apps/`, que está fuera de git: ahí quedan la semilla, la config y el
  `.env.local` de cada app.

El seed del repo (`supabase/seed.sql`) lo aplica `aplicar-migraciones.mjs`. Si crea usuarios o
depende de datos reales, corré las migraciones con `--sin-seed` y cargá todo con `seed-prueba.sql`.

## Entrar a la base

```powershell
docker compose exec db psql -h 127.0.0.1 -U postgres
```

## Bajarlo

Conservando los datos:

```powershell
docker compose down
```

Borrando la base (para empezar de cero, después hay que volver a aplicar las migraciones y crear los
usuarios):

```powershell
docker compose down -v
```

Si además querés claves nuevas, después del `down -v`:

```powershell
node scripts/generar-claves.mjs --forzar
```

## Diferencias con Supabase real

- Solo claves JWT (anon y service_role). No hay claves `sb_publishable_` ni `sb_secret_`.
- Sin Studio, storage, realtime, edge functions ni analytics.
- Kong con la config del self-hosting oficial, recortada a `/auth/v1/` y `/rest/v1/`.
- PostgREST con su config por defecto: lo que diga sobre el listado OpenAPI (`GET /rest/v1/`) vale
  para esta config, no necesariamente para un proyecto en la nube.
