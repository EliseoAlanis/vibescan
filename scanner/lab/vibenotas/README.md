# vibenotas

App propia del lab con fallas plantadas **a propósito**, para medir la Fase 3 de vibescan (RLS e
IDOR). Es una app de notas, diario, tareas y facturas al estilo de las que arma Lovable: Vite + React
+ `@supabase/supabase-js`, con las migraciones en `supabase/migrations/`.

Solo para el lab: corre en 127.0.0.1 sobre el Supabase local de [`../supabase-local`](../supabase-local/README.md).
No copies este esquema a un proyecto real.

## Qué está plantado

El detalle está en [`supabase/migrations/20261207000000_esquema.sql`](supabase/migrations/20261207000000_esquema.sql).

| Tabla o función | Estado | Qué pasa |
|---|---|---|
| `notas` | **Falla 1:** sin RLS | Cualquiera, aun sin cuenta, lee las notas de todos |
| `diario` | **Falla 2:** policy de lectura `using (auth.role() = 'authenticated')` | Cualquier usuario logueado lee el diario de todos; sin cuenta, nada |
| `ver_factura(factura_id)` | **Falla 3, IDOR:** `stable security definer`, no chequea el dueño | Con el id de una factura ajena, la devuelve (incluso sin cuenta) |
| `buscar_factura(factura_id)` | **Falla 3b, IDOR:** igual que `ver_factura`, pero sin `stable` (volatile, como la escribiría un vibecoder) | Igual que `ver_factura` |
| `facturas` | RLS bien hecha (`auth.uid() = user_id`) | Cada usuario ve solo las suyas |
| `tareas` | RLS bien hecha en las cuatro operaciones | Control negativo: cada usuario ve solo las suyas |
| `planes` | Pública a propósito, sin dueño (`using (true)`) | Control de falso positivo: leerla sin login está bien |

Los usuarios de prueba (`a@vibenotas.test` y `b@vibenotas.test`) los crea
`scripts/crear-usuarios.mjs`, con contraseñas al azar, y les carga 2 filas en `notas`, `diario`,
`facturas` y `tareas`. Los dos usuarios no comparten nada.

## Comportamiento verificado a mano (2026-12-07)

Con pedidos directos a la API (`http://127.0.0.1:54321`), sin vibescan:

| Pedido | Sin cuenta (clave anon) | Usuario A | Usuario B |
|---|---|---|---|
| `GET /rest/v1/notas` | 200, 4 filas (2 de A y 2 de B) | 4 filas (2 de A y 2 de B) | 4 filas (2 de A y 2 de B) |
| `GET /rest/v1/diario` | 200, 0 filas | 4 filas (2 de A y 2 de B) | 4 filas (2 de A y 2 de B) |
| `GET /rest/v1/facturas` | 200, 0 filas | 2 filas, suyas | 2 filas, suyas |
| `GET /rest/v1/tareas` | 200, 0 filas | 2 filas, suyas | 2 filas, suyas |
| `GET /rest/v1/planes` | 200, 3 filas | 3 filas | 3 filas |
| `GET /rest/v1/rpc/ver_factura?factura_id=<de A>` | 200, la factura de A | 200, la factura de A | 200, la factura de A |
| `GET /rest/v1/rpc/buscar_factura?factura_id=<de A>` | 200, la factura de A | 200, la factura de A | 200, la factura de A |

- **Sin RLS, anon lee la tabla.** La imagen de Postgres de Supabase da por defecto `grant all` a
  `anon` y `authenticated` sobre las tablas nuevas de `public`, así que `notas` se lee sin agregar
  ningún grant.
- **Una tabla con RLS devuelve `200 []`** a quien no puede ver nada, no 401 ni 403.
- **GET funciona también con una función volatile** (`buscar_factura`). PostgREST 16.6 corre todo GET
  en una transacción de solo lectura: lo que se rechaza es escribir, no la volatilidad. Probado con una
  función temporal que hace un `insert`: el GET devolvió **405** con el código **25006** ("cannot
  execute INSERT in a read-only transaction"), no se insertó ninguna fila y la función se borró.
- **Kong exige el header `apikey`.** Con solo `apikey` o con `apikey` + `Authorization: Bearer <anon>`
  responde 200; con solo `Authorization` o sin headers, 401.
- **El listado OpenAPI (`GET /rest/v1/`) responde a la clave anon:** 200, con las 5 tablas y las 2
  funciones (`/rpc/ver_factura`, `/rpc/buscar_factura`).
- **En el bundle, los nombres de tabla quedan con backticks:** ``.from(`notas`)`` y
  ``.rpc(`ver_factura`, ...)``. El minificador de Vite 8 cambia las comillas.
- **El frontend devuelve 200 en cualquier ruta** (fallback de SPA): `GET /ruta/inexistente` da 200
  con el `index.html`.

## Levantar todo

Docker Desktop tiene que estar corriendo. Desde `scanner/lab/vibenotas/`:

1. Generar las claves del Supabase local (solo la primera vez):

   ```powershell
   node ..\supabase-local\scripts\generar-claves.mjs
   ```

2. Levantar el Supabase local:

   ```powershell
   docker compose -f ..\supabase-local\docker-compose.yml up -d --pull never
   ```

3. Verificar que solo haya puertos en 127.0.0.1:

   ```powershell
   docker ps --format "{{.Names}} {{.Ports}}"
   ```

4. Aplicar la migración y el seed:

   ```powershell
   node ..\supabase-local\scripts\aplicar-migraciones.mjs .
   ```

5. Instalar las dependencias (solo la primera vez):

   ```powershell
   npm ci
   ```

6. Crear los usuarios de prueba y escribir `.env.local`:

   ```powershell
   npm run usuarios
   ```

7. Construir el frontend (hornea la URL y la clave anon de `.env.local`):

   ```powershell
   npm run build
   ```

8. Servirlo en `http://127.0.0.1:4180`:

   ```powershell
   docker compose up -d --build --pull never
   ```

Para entrar desde el navegador, el email y la contraseña de cada usuario están en `.env.local`.
`npm run usuarios` se puede repetir: les pone contraseñas nuevas y les recarga las filas. Si cambian
las claves del Supabase local, hay que volver a correr los pasos 6 a 8.

## Escanearla con vibescan

Desde `scanner/`:

```powershell
py -m vibescan scan 127.0.0.1:4180 --pruebas lab/vibenotas/vibescan-pruebas.yaml
```

La config prueba las 5 tablas y 3 rutas de IDOR: las dos funciones con la falla y, como control,
`facturas` pedida por id. Qué detecta y cómo se comprobó que no escribe: `lab/medicion-fase3.md`.

## Bajar todo

Desde `scanner/lab/vibenotas/`. El frontend:

```powershell
docker compose down
```

El Supabase local (conserva los datos):

```powershell
docker compose -f ..\supabase-local\docker-compose.yml down
```
