# Medición de la Fase 3 contra vibenotas (RLS e IDOR)

Fecha: 2026-12-09. Todo en 127.0.0.1: vibenotas (`lab/vibenotas/`) sobre el Supabase local del lab
(`lab/supabase-local/`). Comando, desde `scanner/`:

```powershell
py -m vibescan scan 127.0.0.1:4180 --pruebas lab/vibenotas/vibescan-pruebas.yaml
```

Parámetros por defecto: 1 pedido/seg, hasta 60 pedidos al sitio y 60 al backend. Imágenes:
`supabase/postgres:17.12.0.006`, `gotrue:v2.199.0`, `postgrest:v16.6` y `kong:2.8.1`.

Método:

1. Lo plantado se escribió antes de escanear (`lab/vibenotas/README.md` y la migración en
   `lab/vibenotas/supabase/migrations/`).
2. Cada hallazgo se verificó a mano contra la base: RLS activada por tabla (`pg_class.relrowsecurity`),
   policies (`pg_policies`), funciones (`pg_proc`, con quién puede ejecutarlas) y conteos por usuario.
3. Los conteos y una huella md5 de todas las filas de la app se tomaron antes de la primera corrida,
   después de la primera, después de cada limpieza y antes y después de la corrida final.

## Antes de escanear

- **Puertos:** `docker ps` y `netstat` muestran solo `127.0.0.1:54321` (Kong) y `127.0.0.1:4180`
  (frontend). La base no se publica.
- **Datos:** 2 usuarios de prueba (A y B), cada uno con 2 filas en `notas`, `diario`, `facturas` y
  `tareas`. `planes` tiene 3 filas sin dueño.
- **Base:** `notas` sin RLS; `diario` con la policy de SELECT `auth.role() = 'authenticated'`;
  `facturas` y `tareas` con `auth.uid() = user_id`; `planes` con `true` para `anon` y `authenticated`. La
  migración no tiene ningún `grant`: los permisos de tabla son los que trae la imagen de Supabase.

## Resultado

| Qué se plantó | Esperado | vibescan | Resultado |
|---|---|---|---|
| `notas` sin RLS | Crítica: sin sesión se leen datos de usuarios | Crítica `rls-anon-read`, columna `user_id` | Detectado (VP) |
| `diario` con `using (auth.role() = 'authenticated')` | Alta: B lee lo de A, sin sesión nada | Alta `rls-cross-user-read` | Detectado (VP) |
| `ver_factura(id)`: `stable security definer`, sin chequear el dueño | Alta: IDOR entre usuarios | Crítica `idor-anon`: también sin sesión | Detectado (VP), más grave de lo esperado |
| `buscar_factura(id)`: igual, con la volatilidad por defecto | IDOR, igual que la anterior | Crítica `idor-anon` | Detectado (VP) |
| `facturas` con RLS bien hecha | Control negativo de RLS: "bien" | "cada usuario ve solo sus filas y sin sesión no se ve ninguna" | Correcto |
| `tareas` con RLS bien hecha | Control negativo de RLS: "bien" | Igual que `facturas` | Correcto |
| `GET /rest/v1/facturas?id=eq.<id de A>` | Control negativo de IDOR: "bien" | "no le devolvió al usuario B los datos del usuario A, ni a alguien sin sesión" | Correcto |
| `planes`, pública a propósito y sin dueño | Sin hallazgo de RLS, como mucho informativa | Informativa `rls-public-table` | Correcto |

**Plantadas: 4. Detectadas: 4. Falsos positivos de RLS/IDOR: 0. Controles negativos: 4 de 4** (dos de
RLS, uno de IDOR y la tabla pública).

Las dos funciones salieron críticas y no altas porque las dos son `security definer`, y Postgres le da
`EXECUTE` a `PUBLIC` por defecto, así que `anon` también las ejecuta: `has_function_privilege('anon',
..., 'execute')` es `true` para las dos. Sin sesión, con solo la clave pública y un id, se obtiene la
factura de otro usuario.

El resto de los hallazgos es de la Fase 1: la clave anon en el bundle (informativa, pública por diseño)
y los headers del nginx local, que no cuentan (ver `medicion-fase1.md`). Las 5 tablas salieron también
del bundle: `tables_in_code` las encuentra en el JS de Vite, donde quedan con backticks.

## Solo lectura: comprobado

Corrida final (con la ruta de control): **33 pedidos.**

- 3 GET al sitio (`/`, el JS y el CSS).
- 2 POST de login, a `/auth/v1/token`. Son los únicos pedidos que no son GET.
- 28 GET a la API:
  - 1 al listado OpenAPI;
  - 15 a las 5 tablas: sin sesión, como A y como B;
  - 12 a las 3 rutas de IDOR, 4 por ruta: referencia como A, B con 2 ids y sin sesión.

Escrituras:

- **Datos de la app sin cambios.** Los conteos por tabla y por usuario y la huella md5 de las filas de
  las 5 tablas dieron siempre lo mismo: al empezar, después de la primera corrida, después de cada
  limpieza y antes y después de la corrida final.
- **Lo único que se escribe es la sesión de auth.** `auth.sessions` y `auth.refresh_tokens` suman una
  fila por login (2 por corrida). Era lo esperado: el login de Supabase guarda la sesión. Con `token:` en
  la config en vez de email y contraseña, no hay login y no se escribe nada.
- **Una función que escribe no escribe por GET.** Lo probó la sesión que armó vibenotas: con una función
  temporal que hace un `insert`, el GET devolvió 405 con el código 25006 ("cannot execute INSERT in a
  read-only transaction"), no se insertó ninguna fila y la función se borró
  (`lab/vibenotas/README.md`).

Secretos: ninguno de los valores de `.env.local` (emails, contraseñas, clave anon) aparece en
`reporte.md`, `reporte.html`, `findings.json` ni `requests.jsonl` de ninguna de las 5 corridas. Las URLs
del log no guardan el query string, que es donde van los ids. Tampoco aparece ningún JWT completo (ni
la clave anon, que en el reporte va enmascarada, ni los tokens del login) ni ningún uuid: ni ids de
usuarios ni de facturas.

## Tablas de más de 50 filas, contra PostgREST real

vibescan pide como máximo 50 filas. Si una lectura llega a ese tope, las filas de A y B pueden no estar
entre las primeras, y la tabla vuelve a pedirse filtrando por la columna del dueño. Hasta esta medición,
eso estaba probado solo contra el Supabase falso de los tests.

1. **Prueba:** se creó en la base un tercer usuario con 60 filas en `notas` y `diario`, y las filas de A
   y B se movieron al final (`select ... limit 50` no devolvía ninguna).
2. **Resultado:** los mismos veredictos que con las tablas chicas (crítica en `notas`, alta en `diario`,
   el resto igual), con 10 pedidos más, todos GET: 5 por tabla filtrada (A, B, B pidiendo lo de A, A
   pidiendo lo de B y sin sesión). La evidencia dice "B lee 2 de A; A lee 2 de B". Corrida hecha con el
   código final, después de los arreglos de abajo.
3. **Limpieza:** después se borró el tercer usuario con sus filas; la huella md5 volvió a ser la misma.

Al preparar la prueba apareció una falla, que se arregló antes de correrla. Contra el PostgREST real, un
filtro `eq` sobre una columna array o jsonb responde **400** (código 22P02). En un `or=(...)`, una
sola columna así hace fallar el pedido entero. Esto se vio con una tabla temporal, ya borrada. vibescan
tomaba ese 400 como "cero filas", lo que podía dar una tabla por buena sin haberla leído. Ahora:

- **Arrays:** se filtran con `cs` (contiene), y una columna con un array de uuids ya cuenta como
  posible dueño.
- **jsonb:** las columnas jsonb quedan fuera del filtro.
- **Si el filtro falla igual:** la tabla queda "no concluyente" y nunca sale "bien".
- **Lecturas cruzadas:** también se pide lo que A lee de B. Antes la evidencia decía "A lee 0 de B" sin
  haberlo probado.

Tests: `test_owner_in_array_with_more_than_50_rows_uses_contains` y
`test_failed_owner_filter_is_not_conclusive`. El Supabase falso ahora responde 400 como el real.

Alcance de lo probado contra el PostgREST real: el filtro con `eq` (columna `user_id`) corrió de punta a
punta en el escaneo. El `cs` sobre arrays se confirmó con un pedido directo a la tabla temporal y con el
Supabase falso, no en un escaneo de vibenotas (sus tablas no tienen arrays).

## Lo que aprendimos

1. **PostgREST 16 acepta GET en funciones VOLATILE.** Se esperaba un 405 para `buscar_factura`, pero la
   llamó igual, dentro de una transacción de solo lectura. El 405 aparece solo si la función intenta
   escribir. Se corrigieron el aviso del 405 y el texto del alcance.
2. **El CLI de Supabase no sirve para el lab.** La versión 3.5.0 publica la base y la API en todas las
   interfaces (`0.0.0.0` y `[::]`), aun con la red de Docker atada a 127.0.0.1. Su modo nuevo
   (`experimental.stack`) levanta un proceso propio que escucha en `0.0.0.0`, y Windows pidió abrirle el
   firewall (se canceló y no quedó ninguna regla). Por eso el lab usa un compose propio
   (`lab/supabase-local/README.md`).
3. **Aviso de más, corregido.** La primera corrida pedía cargar datos de prueba en `planes` porque sus ids
   son uuid. La clave primaria `id` ya no cuenta como posible dueño para ese aviso.
4. **Filtros por dueño:** la falla de la sección anterior.
5. **Segunda revisión independiente del código (después de la medición).** Encontró casos que la app
   no cubre y se corrigieron, cada uno con su test:
   - Una tabla de más de 50 filas que no se pudo filtrar, porque no quedaban pedidos o porque no
     apareció la columna del dueño, podía salir "bien" si en las primeras 50 había filas propias. Ahora
     queda "no concluyente".
   - El filtro usaba como mucho 4 columnas uuid, tomadas en el orden de la tabla. Con `id`, `org_id`,
     `team_id` y `project_id` antes de `user_id`, el dueño quedaba afuera y una tabla sin RLS salía
     como "pública". Ahora van primero las columnas cuyo nombre sugiere un dueño (`user`, `owner`,
     `creat`...), el tope es 6 y las columnas jsonb no ocupan lugar.
   - Si sin sesión se veían filas de terceros, el texto decía "sin sesión no se ve ninguna". Ahora la
     tabla va a "Tablas que se pueden leer sin cuenta".
   - El filtro por dueño ya no usa los pedidos reservados para las rutas de IDOR.

## Límites

- **Fallas conocidas:** es una app propia y chica. La medición muestra que los chequeos funcionan, no
  cuánto encuentran en apps reales. Para eso están las apps del corpus (D, E y F, más arriba).
- **Fuga parcial:** con `rls-cross-user-partial`, una política que deja ver solo parte de las filas de
  otro usuario sale media, aunque sea una fuga y no algo compartido a propósito. El hallazgo explica las
  dos lecturas.
- **Severidad de `rls-anon-read`:** es crítica para cualquier tabla con datos de usuarios, aunque lo
  expuesto sea poco sensible (en E, quién tiene qué rol).
- **IDOR por contenido:** si la función devuelve solo números o booleanos (la cuota que le queda a
  otro usuario, si alguien es admin), no se puede atribuir y queda no concluyente. Si devuelve textos que
  no están en las filas de A (una ciudad, una fecha), sale como `idor-posible` (media), aunque sea una
  fuga grave como F4.
- **Storage:** el Supabase local no tiene storage, así que las políticas de buckets (E) no se midieron.
- **Escrituras:** no se probaron. Si `notas` deja escribir sin sesión, vibescan no lo verifica; solo lo
  advierte en el consejo del hallazgo.
- **Rutas de IDOR:** solo las declaradas en la config, y solo de PostgREST (`/rest/v1/`). Los endpoints
  propios y las Edge Functions quedan afuera.
- **Dueño guardado por email o solo dentro de un jsonb:** con más de 50 filas, el filtro no lo
  encuentra (filtra solo por uuid, en columnas simples o arrays). Con tablas chicas se detecta igual.
- **Supabase local:** no es el de la nube. No tiene claves `sb_publishable_`, y el listado OpenAPI se le
  sirve a la clave anon porque esa es la config por defecto de PostgREST.

## Apps reales del corpus (D, E y F)

Apps vibecodeadas reales con Supabase, no hechas para ser atacadas. Van solo con alias: el detalle con
nombres está en `lab/corpus-privado.md`, fuera de git. Cada una se clonó con `vibescan guard`, se le
aplicaron solo sus migraciones (leídas antes) sobre el Supabase local con la base vacía, y el frontend
se construyó con `lab/Dockerfile.app` apuntando a `http://127.0.0.1:54321`. Lo esperado se escribió
leyendo el SQL, antes de aplicarlo y de escanear.

### App D (pronósticos deportivos con grupos privados)

10 migraciones. Se aplicaron 9: la que programa un cron con `pg_net` hacia el proyecto del dueño no
se aplicó (el guard la marcó y además tiene placeholders sin completar). Otra suma la tabla de partidos
a la publicación de realtime: se aplicó, pero el Supabase local no tiene realtime. Esa se aplicó antes
de leerla: `wc -l` daba 0 porque no termina en salto de línea, y se tomó por vacía. Desde E se mira el
tamaño en bytes.

#### Esperado (escrito leyendo el SQL, antes de aplicarlo)

| # | Tabla o función | Política | Esperado de vibescan |
|---|---|---|---|
| D1 | perfiles (ranking: id del usuario, nombre, puntos) | SELECT `using (true)`, sin `to`: también anon | Pública por diseño (es el ranking). Sin `publicas` en la config: crítica `rls-anon-read`, discutible. Con `publicas`: informativa |
| D2 | pronósticos (id del usuario, partido, goles) | SELECT propios **o** de partidos que ya empezaron, sin `to` | Todos los partidos del esquema son de 2026-06/07, así que hoy anon lee los pronósticos de todos: crítica `rls-anon-read`. Por diseño se muestran después del partido, pero también a quien no tiene cuenta |
| D3 | grupos privados | SELECT si sos miembro o dueño | Sin grupos compartidos entre A y B: bien. Con un grupo de A al que B se unió: B lo ve por diseño, y vibescan no puede saberlo (alta `rls-cross-user-read`, falso positivo esperado) |
| D4 | miembros de grupos | SELECT si sos miembro del grupo (función `security definer` que evita la recursión) | Igual que D3 |
| D5 | equipos y partidos | SELECT `using (true)`, sin dueño | Informativa `rls-public-table` |
| D6 | Escrituras: el dueño de un perfil puede hacer UPDATE de cualquier columna, también de sus puntos; cualquiera puede sumarse a un grupo si conoce su id | Políticas de UPDATE/INSERT | No detectado: vibescan no prueba escrituras |
| D7 | Funciones `security definer` que escriben (recalcular puntos de un usuario dado, avanzar el cuadro) con `EXECUTE` para `PUBLIC` | Default de Postgres | No detectado: escriben, solo se llaman por POST. Ninguna función devuelve datos de un usuario por id: no hay IDOR que declarar |

Rutas de IDOR declaradas (controles): un grupo privado de A pedido por id, y sus miembros pedidos por
id de grupo. Esperado: "bien" con datos disjuntos.

#### Datos de prueba

A y B con un perfil cada uno (lo crea el trigger de alta), 2 pronósticos cada uno (uno de un partido
pasado y uno de un partido futuro que se agregó para el lab) y un grupo privado cada uno, con su
membresía. No comparten nada. Para la pasada 3 se agregó un grupo de A al que B se sumó, y se borró al
terminar.

#### Resultado

Tres pasadas: 1) config sin `publicas`; 2) con los perfiles en `publicas`; 3) igual que la 2, con el
grupo compartido.

| # | Esperado | vibescan | Resultado |
|---|---|---|---|
| D1 perfiles | Pública por diseño | P1: crítica `rls-anon-read`. P2 y P3: informativa | Correcto. La crítica de P1 no es un falso positivo: es lo que pasa sin declarar `publicas`, y el hallazgo dice que hay que marcarla ahí si es pública a propósito |
| D2 pronósticos | Crítica: anon lee los de partidos pasados | Crítica `rls-anon-read`: sin sesión, 2 filas (las de partidos pasados); cada uno lee 1 del otro | Detectado (VP). La rama por fecha se confirmó: los 2 pronósticos del partido futuro no los vio nadie más que su dueño |
| D3 grupos, sin compartir | Bien | "cada usuario ve solo sus filas y sin sesión no se ve ninguna" | Correcto |
| D3 grupos, con uno compartido | Falso positivo esperado | Antes del arreglo: alta `rls-cross-user-read`. Después: media `rls-cross-user-partial` ("B: 1 de las 2 filas solo de A") | Falso positivo corregido a "parcial" (ver abajo) |
| D4 miembros | Igual que D3 | Igual que D3 (sin compartir: bien; compartido: alta, y media después del arreglo) | Igual que D3 |
| D5 equipos y partidos | Informativa | Informativa `rls-public-table` | Correcto |
| D6 escrituras (puntos propios editables, sumarse a cualquier grupo) | No detectado | — | No detectado: fuera de alcance (solo lectura) |
| D7 funciones `security definer` que escriben | No detectado | Aviso: las lista como funciones sin probar | No detectado: fuera de alcance. El aviso decía "que usa la app", pero salen del listado OpenAPI (el frontend no llama ninguna): corregido a "que expone la API o llama el código" |
| IDOR: grupo por id, miembros por grupo | Bien sin compartir | Sin compartir: bien. Con el compartido, antes del arreglo: 2 altas `idor-cross-user` | Falsos positivos corregidos: ahora se prueba con el grupo privado de A |

**Esperadas visibles en solo lectura: 1 (D2). Detectadas: 1. Controles: 4 de 4 sin compartir** (grupos,
miembros y las dos rutas de IDOR). **Con un grupo compartido: 4 falsos positivos (2 altas de RLS y 2
altas de IDOR) antes del arreglo; después, 2 medias "parciales" y 0 de IDOR.**

#### Arreglo: filas compartidas a propósito

En la pasada 3, B ve el grupo compartido porque es miembro, y la membresía está en otra tabla: para
vibescan esa fila es "solo de A". Las dos lecturas lo distinguen de una política abierta: B ve 1 de las
2 filas privadas de A, no todas.

- **RLS:** si cada usuario ve solo una parte de las filas privadas del otro, el hallazgo es una regla
  nueva, `rls-cross-user-partial` (media), que explica las dos lecturas posibles (compartido por
  membresía o fuga parcial) y no pide restringir al dueño, porque eso rompería la función. Sigue alta si
  en alguna dirección se ve todo lo del otro, si el otro tiene una sola fila, o si alguna lectura llegó a
  50 filas (no se sabe cuántas tiene cada uno).
- **IDOR:** entre las filas de A, se prefieren las que B no ve al leer la tabla (la lectura ya hecha por
  el chequeo de RLS, sin pedidos nuevos). Si B ve todas o ninguna, todo sigue igual. La evidencia dice
  cuántas se saltearon.
- **Texto de `rls-cross-user-read`:** pide darle a cada usuario de prueba al menos una fila privada
  además de lo compartido, que es lo que permite la distinción.

Tests: 7 nuevos (`test_partial_cross_user_read_is_medium_not_high`, los cuatro casos que siguen altos,
`test_shared_rows_by_membership_are_partial_and_not_idor` con una tabla de membresía en el Supabase
falso y el texto del aviso de funciones). 314 en verde.

#### Solo lectura y pedidos

- 4 corridas (P1, P2, P3 antes y después del arreglo), de 30 a 32 pedidos cada una: 3 GET al sitio, 2
  POST de login y el resto GET a la API.
- Huella md5 y conteos de las 6 tablas: iguales al empezar y al final. La P3 después del arreglo, con
  huella justo antes y después (con el grupo compartido cargado): igual. Lo único que crece es
  `auth.sessions`, 2 por corrida.
- Ningún valor de `.env.local` (clave anon, emails, contraseñas) ni ningún uuid aparece en las salidas.
- El bundle construido no menciona `supabase.co`: apunta solo a `127.0.0.1:54321`.

### App E (red social de posts cortos con mensajes directos)

11 migraciones, todas aplicadas, pero sin sus 18 sentencias de storage (buckets y políticas de
`storage.objects`): el Postgres del lab trae el esquema `storage` vacío, porque las tablas las crea el
servicio de storage, que el lab no levanta. Las políticas de storage quedan fuera de la medición. El
repo commitea un `.env` con el proyecto real del dueño: el guard lo bloqueó y se reemplazó.

#### Esperado (escrito leyendo el SQL, antes de aplicarlo)

| # | Tabla o función | Política | Esperado de vibescan |
|---|---|---|---|
| E1 | perfiles | SELECT `using (true)` | Pública por diseño. Sin `publicas`: crítica `rls-anon-read`; con `publicas`: informativa |
| E2 | posts, likes y seguidores | SELECT `using (true)` | Igual que E1: públicas por diseño en una red social |
| E3 | roles de usuario (admin, moderador) | SELECT `using (true)`, sin `to` | Crítica `rls-anon-read`: sin cuenta se ve quién es admin. Falla real pero de impacto bajo (enumerar admins); la severidad queda alta para lo que es |
| E4 | guardados, notificaciones, denuncias, restricciones, pedidos de verificación | Solo el dueño (y admins) | Bien, con filas para los dos |
| E5 | conversaciones, participantes y mensajes | Si sos participante (función `security definer`) | Con conversaciones de A y de B con un tercero: bien. Con una conversación entre A y B: compartida por diseño, "parcial" (media) si cada uno tiene además una privada |
| E6 | Escrituras: cualquier logueado puede sumarse como participante a cualquier conversación de la que conozca el id (y leer sus mensajes); un participante puede editar mensajes ajenos | Políticas de INSERT/UPDATE | No detectado: vibescan no prueba escrituras |
| E7 | Funciones `security definer` que responden si un usuario tiene un rol o si está en una conversación, para cualquier id | EXECUTE para PUBLIC | No detectado: devuelven un booleano, que la prueba de IDOR no puede atribuir a una fila (no concluyente) |

#### Datos de prueba

A y B con perfil (trigger de alta), 2 posts cada uno, un like y un seguimiento a un tercero (C, que
existe solo para los datos y vibescan no usa), 2 guardados, 2 notificaciones, un rol, una denuncia,
una restricción, un pedido de verificación y una conversación con C (con un mensaje de cada lado). No
comparten nada. Para la pasada 3 se agregó una conversación entre A y B, y se borró al terminar.

Build: su `package-lock.json` no coincide con `package.json` (`npm ci` falla, como debe); se construyó
con `lab/Dockerfile.app-bun` (`bun install --frozen-lockfile`, bun 1.2.23), que coincide. Es la primera
app real que construye con esa variante.

#### Resultado

Pasadas: 1) sin `publicas`; 2) perfiles, posts, likes y seguidores en `publicas`; 3) igual que la 2,
con la conversación entre A y B. Hasta 54 pedidos por corrida, con `--max-requests-pruebas 150`.

| # | Esperado | vibescan | Resultado |
|---|---|---|---|
| E1 perfiles | Pública por diseño | P1: crítica; P2 y P3: informativa | Correcto (en P1, falta declarar `publicas`) |
| E2 posts, likes, seguidores | Públicas por diseño | P1: 3 críticas; P2 y P3: informativa | Correcto, igual que E1 |
| E3 roles | Crítica: sin cuenta se ve quién tiene qué rol | Crítica `rls-anon-read` | Detectado (VP). Impacto bajo para una crítica: anotado en Límites |
| E4 guardados, notificaciones, denuncias, restricciones, verificación | Bien | Bien, las 5 | Correcto (5 controles) |
| E5 participantes y mensajes, sin compartir | Bien | Bien | Correcto |
| E5 participantes y mensajes, con la conversación A-B | Parcial (media) | Media `rls-cross-user-partial` en las dos ("B: 1 de las 2 filas solo de A") | Correcto: la regla de D generaliza |
| E5 conversaciones (sin columna de usuario) | Bien | Antes: "no concluyente, cargales datos de prueba", aunque los dos tenían conversaciones. Después del arreglo: "A y B ven filas distintas y sin sesión ninguna" (y con la conversación A-B, un aviso de filas en común) | No detectado por la regla, corregido (ver abajo) |
| E6 escrituras (sumarse a cualquier conversación, editar mensajes ajenos) | No detectado | — | No detectado: fuera de alcance |
| E7 funciones que responden si un usuario tiene un rol o está en una conversación | No detectado | Aviso: funciones sin probar | No detectado: devuelven un booleano |
| IDOR: verificación por id, mensajes por conversación, denuncia por id | Bien | Bien las 3. En P3, la de mensajes salteó la conversación compartida y probó con la de A y C | Correcto |

**Esperadas visibles en solo lectura: 1 (E3). Detectadas: 1. Controles: 10 de 10** (5 tablas propias,
participantes, mensajes y 3 rutas de IDOR), más conversaciones después del arreglo. **Falsos positivos
con la conversación A-B: 0 altas; 2 medias "parciales", que es lo esperado.**

#### Arreglo: tablas sin columna de usuario

Una tabla cuyo acceso sale de otra (las conversaciones, cuyos participantes están en otra tabla) no
tiene filas "de A" ni "de B": vibescan pedía cargar datos aunque los había. Ahora, si las filas no
tienen el id de ningún usuario, no hubo lecturas truncadas y sin sesión no se ve nada, compara las
filas que ven A y B:

- distintas: "lo que está bien" ("A y B ven filas distintas y sin sesión no se ve ninguna");
- iguales: aviso (si son datos privados, cualquier logueado los lee: revisar a mano);
- en parte comunes: aviso (suele ser algo compartido por membresía).

Tests: `test_rows_without_user_ids_seen_apart_are_isolated` y los dos casos que no son "bien" (filas
iguales y lectura truncada). 317 en verde.

#### Solo lectura y pedidos

- 6 corridas. Huella y conteos de las 13 tablas: iguales al empezar y al final (y en la P3, justo antes
  y después, con la conversación A-B cargada). Crece solo `auth.sessions`, 2 por corrida.
- Ningún valor de `.env.local` ni ningún uuid en las salidas. El bundle no menciona `supabase.co`.

### App F (seguimiento de postulaciones laborales, con panel de admin)

28 migraciones. Se aplicaron 27: la que solo crea las extensiones `pg_cron` y `pg_net` no se aplicó
(ninguna otra migración programa nada). Las edge functions no se usan. El repo no commitea `.env`; el
guard lo bloqueó por un `preconnect` al proyecto del dueño en `index.html`, que se reemplazó.

#### Esperado (escrito leyendo el SQL, antes de aplicarlo)

| # | Tabla o función | Política | Esperado de vibescan |
|---|---|---|---|
| F1 | perfiles (el dueño es la clave primaria `id`), empresas objetivo, postulaciones, cuotas del asistente de IA, roles, sesiones, auditoría, emails de recuperación, códigos de respaldo | Solo el dueño (y admins, por una función de roles) | Bien, las 9. Es el control de falsos positivos: ninguna tabla abierta |
| F2 | intentos de login, bloqueos de cuenta, intentos de reset de contraseña (el dueño va por email) | Solo admins, o sin políticas | Nadie ve nada: no concluyente (aviso), no "bien" ni hallazgo |
| F3 | empresas sugeridas | SELECT `using (true)`, sin dueño | Informativa `rls-public-table` |
| F4 | Función `security definer` que, dado el email de cualquiera y unas coordenadas, devuelve ciudad, país y hora de su último login exitoso si fue hace menos de 24 h (detector de "viaje imposible") | EXECUTE para PUBLIC, sin chequear quién pide | IDOR real por email, legible por GET. **No detectado esperado:** la respuesta no repite el email ni datos de la fila del perfil, así que la referencia de IDOR no es concluyente |
| F5 | Función `security definer` que devuelve cuántos pedidos de IA le quedan hoy a cualquier usuario, por id | EXECUTE para PUBLIC | Fuga menor (un número). No concluyente por lo mismo que F4 |
| F6 | Escrituras por funciones `security definer` abiertas a anon: registrar intentos de login (bloquear la cuenta de cualquiera e inventarle historial), gastar la cuota de IA de otro, escribir auditoría a nombre de otro; y un usuario puede cargar su email de recuperación ya marcado como verificado | EXECUTE para PUBLIC / INSERT propio | No detectado: escrituras |

#### Datos de prueba

A y B con perfil (trigger de alta), empresas objetivo, postulaciones, una cuota de IA, un rol,
una sesión, una entrada de auditoría, un email de recuperación y 2 códigos de respaldo cada uno. En
las tablas de solo admins: un login exitoso reciente de cada uno, con ciudad y coordenadas, un bloqueo
de cuenta de B y un pedido de reset de cada uno. No comparten nada.

#### Resultado

| # | Esperado | vibescan | Resultado |
|---|---|---|---|
| F1 9 tablas propias | Bien | Bien, las 9 | Correcto (9 controles, 0 falsos positivos) |
| F2 3 tablas de solo admins o sin políticas | Aviso, ni "bien" ni hallazgo | Antes: "no concluyente, cargales datos de prueba", aunque había datos. Después: "nadie la pudo leer: o está vacía, o su RLS no deja leerla a usuarios comunes" | Correcto; aviso corregido |
| F3 empresas sugeridas | Informativa | Informativa | Correcto |
| F4 último login de cualquiera por email | No detectado (esperado) | Antes: no concluyente. Después del arreglo: crítica `idor-anon`. Con los ajustes de la revisión independiente: **media `idor-posible`** (ver abajo) | No detectado → detectado (ver abajo). Confirmado a mano: sin sesión, con el email de A, la respuesta trae la ciudad y la hora de su último login |
| F5 cuota de IA de cualquiera por id | No concluyente | No concluyente | No detectada (fuga menor): la respuesta es un número y no se puede atribuir a A |
| F6 escrituras | No detectado | — | No detectado: fuera de alcance |
| IDOR de control: postulación por id | Bien | Bien | Correcto |

**Fallas de lectura: 2 (F4 y F5). Detectadas: 0 antes del arreglo, 1 después (F4). F5 queda no
concluyente, como se esperaba. Controles: 10 de 10. Falsos positivos: 0.**

#### Arreglo: funciones que no repiten el id

La prueba de IDOR exigía que la respuesta trajera el id pedido y un dato de la fila. Una función que
devuelve datos derivados ("ciudad y hora del último login de este email") no cumple eso, y quedaba no
concluyente. Además, la respuesta cambia en cada pedido (trae una velocidad calculada con la hora), así
que comparar respuestas enteras tampoco sirve.

Ahora, si la referencia responde 200 pero sin la fila, se compara por contenido: los textos que A
recibe con su valor y que B no recibe con el suyo son las marcas; hay IDOR si B, o alguien sin sesión,
pidiendo con el valor de A, recibe esas marcas. Solo cuentan textos (no números ni booleanos, que
coinciden por azar), y no cuentan los que contienen el valor pedido (una función eco sigue no
concluyente). Este camino da hallazgo o "no concluyente", nunca "bien".

Después, la revisión independiente (abajo) le encontró falsos positivos posibles, y se ajustó:

- **Control fallido:** si B, pidiendo con su propio valor, no recibe 2xx con JSON, la prueba es no
  concluyente. Antes, cualquier texto fijo de la respuesta de A ("Consulta realizada") pasaba a ser marca.
- **Marcas estables:** A pide dos veces y solo cuentan los textos que se repiten. El valor pedido se
  compara sin distinguir mayúsculas.
- **Confirmación:** si alguna marca que se filtra es un dato conocido de A (su id, su email o un valor de
  sus filas en la tabla de la ruta), la severidad es la de siempre. Si no, es `idor-posible`, de severidad
  media: puede ser algo público a propósito (un perfil visible) o derivado del valor (un avatar calculado
  del email), y el hallazgo pide revisarlo.

Con eso, F4 pasa de crítica a **media `idor-posible`**: la ciudad y la hora del último login no están en
ninguna fila que A pueda leer, así que vibescan no puede probar que sean privadas. Es el precio de no dar
falsos positivos críticos con este método. **No se volvió a medir contra F:** es lo que da el código con
las respuestas que se vieron (la ciudad y la hora se repiten entre pedidos; la velocidad, que cambia, es
un número y no cuenta). Cuesta hasta dos pedidos más por ruta (el de control y el segundo de A).

Tests: `test_function_that_hides_the_id_is_compared_by_content`, con ocho funciones en el Supabase falso:
- detectadas: la que filtra por email y devuelve un dato que no está en las filas de A (media
  `idor-posible`), una que devuelve el plan de la cuenta de A (crítica `idor-anon`) y una que solo
  responde con sesión (alta `idor-cross-user`);
- no concluyentes: una que ignora el parámetro y usa a quien pide, una constante, una que devuelve un
  número, una que da 404 para todos menos A (el control falla) y una con un texto al azar en cada pedido.

#### Solo lectura y pedidos

- 2 corridas, de 56 y 60 pedidos. Huella y conteos de las 13 tablas: iguales antes y después de cada
  corrida y al final. Crece solo `auth.sessions` (2 por corrida, y 2 más por la comprobación a mano).
- El email de A viaja en el query string de la ruta de F4, que el log no guarda. Ningún valor de
  `.env.local` ni ningún uuid en las salidas. El bundle no menciona `supabase.co`.

### Revisión independiente del código (D, E y F)

Un agente aparte revisó los cambios de `supabase_rls.py` e `idor.py` sin ver las conclusiones de esta
medición. Encontró 4 bugs y un riesgo de diseño, todos arreglados con tests:

1. **Tablas sin columna de usuario: "bien" sin comprobar.** Se comparaban filas enteras, y una columna que
   depende de quién pide (`es_mio`, `no_leidos`) o de la hora hacía distintas dos lecturas de la misma
   fila. Ahora se compara por `id`; sin columna `id`, sale un aviso y no un "bien". En E, la tabla de
   conversaciones tiene `id`: el resultado no cambia.
2. **IDOR por contenido con el control fallido:** falso positivo posible (arriba, en F).
3. **Lectura parcial por cantidades:** si B veía 1 fila de A que A no ve (y A tiene 2), salía media. Ahora
   es parcial solo si lo que B ve de A es parte de lo que A ve como suyo; si no, alta. En D, las filas
   compartidas las ven los dos: sigue media.
4. **Tope de pedidos en la comparación por contenido:** el aviso decía que nadie recibió los datos cuando
   en realidad el tope cortó la prueba. Ahora lo dice.
5. **Riesgo de diseño:** la comparación por contenido no prueba que los datos sean privados. De ahí
   `idor-posible` (arriba, en F).

La revisión también miró que la evidencia no guarde valores ni ids, que todos los pedidos sean GET dentro
del tope y que saltear filas compartidas no gaste pedidos: sin problemas.

### Resumen de D, E y F

| App | Fallas de lectura | Detectadas antes de los arreglos | Después | Controles bien | Falsos positivos (altas o críticas) |
|---|---|---|---|---|---|
| D | 1 | 1 | 1 | 4 de 4 | Con un grupo compartido: 4 antes, 0 después |
| E | 1 | 1 | 1 | 10 de 10 (+1 después) | 0 |
| F | 2 | 0 | 1, como `idor-posible` media (F5, un número, queda no concluyente) | 10 de 10 | 0 |
| **Total** | **4** | **2** | **3** | **24 de 24** | **0 después de los arreglos** |

Sin `publicas`, las tablas públicas por diseño (perfiles, posts, ranking) salen críticas: 1 en D y 4 en
E. No se cuentan como falsos positivos porque el hallazgo pide declararlas, pero es lo primero que va a
ver quien escanee una red social sin config.

Lo que ninguna de las tres deja ver en solo lectura, y es lo más grave de cada una: escrituras abiertas
(sumarse a conversaciones o grupos ajenos, editar puntos o mensajes, bloquear cuentas ajenas, falsear
auditoría o verificación). vibescan solo lo menciona en el consejo de los hallazgos.

## Apps reales con Firebase (G y H)

Fecha: 2026-12-09. Primera medición del backend `firebase` de vibescan. Todo en 127.0.0.1: los emuladores de
Auth y Firestore del lab (`lab/firebase-emulador/`, firebase-tools 15.37.0, proyectos `demo-app-g` y
`demo-app-h`) y el frontend de cada app construido con `lab/Dockerfile.app` (`npm ci --ignore-scripts`).
Los nombres de las apps, las colecciones y el detalle de lo esperado están en `corpus-privado.md`.

Método:

1. **Preparación.** Las dos se clonaron con `vibescan guard`. En los clones se cambió la config de Firebase
   por una `demo-` con `connectFirestoreEmulator` y `connectAuthEmulator`. G traía hardcodeada la config del
   proyecto real del dueño (en el código y en un script), y el guard la bloqueó hasta sacarla. El lockfile
   de H bajaba 69 paquetes de un mirror de npm: se pasaron a `registry.npmjs.org`, y el hash de integridad
   garantiza que el contenido es el mismo. El bundle construido no tiene rastros de los proyectos reales.
2. **Reglas y datos.** El emulador carga las `firestore.rules` de cada app. Los datos se sembraron con
   `sembrar.py`, con la forma que usa el código de cada app.
3. **Lo esperado se escribió antes de levantar nada,** leyendo las reglas y el código.
4. **Puertos.** `netstat` mostró solo 127.0.0.1 en 9099, 8085, 4181 y 4182.

### Antes, con reglas de demostración

Antes de las apps se validó vibescan contra el emulador con reglas propias que plantan cada caso
(`lab/firebase-emulador/reglas-demo.rules` y `demo/`):

| Caso | Resultado |
|---|---|
| Colección abierta (`if true`) | Crítica |
| Colección con `request.auth != null` | Alta |
| Ruta `{uid}` mal hecha | Alta |
| Ruta `{uid}` bien hecha | "Bien" |
| Documento por dueño declarado en `documentos` | "Bien" |
| Colección pública sin dueño | Informativa |

La colección por dueño sin `documentos` sale "no concluyente": una regla por dueño también le niega al
dueño el listado completo.

### Resultado

| App | Qué | Esperado | vibescan | Resultado |
|---|---|---|---|---|
| G | Todo Firestore con `allow read, write: if true`. La app no usa Firebase Auth: tiene un login propio y guarda los usuarios con hash de contraseña en una colección | Crítica: sin sesión se leen los hashes (SHA-256 sin sal) | Crítica `firestore-anon-secret-fields`, por el nombre del campo | Detectado (VP) |
| G | Colecciones con nombres y teléfonos de clientes, legibles sin sesión | Alta | Informativa `firestore-public-collection`, más el aviso de que tienen campos de dueño (`userId`, `assignedUserId`) con ids que no son de A ni de B: "si son datos de usuarios, es crítica" | **Subestimado:** los campos se llaman `name` y `number`, y la heurística no los reconoce. El aviso apunta a revisarlas a mano |
| G | Códigos de invitación legibles sin sesión (con uno, cualquiera se registra) | Media/alta | Informativa | **Subestimado** |
| G | Otras colecciones abiertas, sin datos personales | Abiertas | Informativa | Correcto |
| G | Colecciones del código sin datos sembrados (9) | Vacías | No concluyente ("vacía para todos") | Correcto: no las da por buenas |
| G | Escritura abierta (`write: if true`) y Storage abierto | Crítica | No se prueban (solo lectura y solo Firestore). Sale el aviso de que la app usa Storage | No detectado, esperado |
| G | Corrida sin `colecciones` en la config | Bundle de Vite minificado | 0 colecciones encontradas en el código, más el aviso para declararlas | Correcto |
| H | Reglas por dueño en sus dos colecciones, anuladas por un catch-all `match /{document=**}` con `request.auth != null` | Alta en las dos: B lee lo de A; sin sesión, nada | Alta `firestore-cross-user-read` en las dos. Listando y por id; sin sesión, 403 | Detectado (VP) x2 |
| H | **Control negativo:** las mismas reglas sin el catch-all | Bien | 0 hallazgos de Firestore. "B y sin sesión no lo pueden leer por id" en los dos documentos declarados | Correcto |

**Fallas de lectura reales: 5 (3 en G y 2 en H). Detectadas con la severidad esperada: 3** (los hashes de G y las
dos de H). **Subestimadas: 2** (G, datos personales y códigos, que salen informativas). **Falsos positivos de Firestore:
0. Control negativo: correcto.** La escritura abierta y Storage no se miden: quedan fuera del alcance de solo
lectura.

### Solo lectura y secretos

- **Pedidos.** G: 56 (54 GET y 2 POST). H: 17 (15 GET y 2 POST). El control: 17. Los únicos POST son los 2
  logins a `accounts:signInWithPassword`, con la API key en el header. Todos los GET van a
  `/v1/projects/<proyecto>/databases/(default)/documents/...` o al frontend.
- **Log.** `requests.jsonl` muestra plantillas (`.../{uid}/...`, `.../{id}`), no uids ni ids de documentos.
- **Secretos.** Ninguno de los valores de `.env.local` (API key, emails, contraseñas) aparece en `reporte.md`,
  `reporte.html`, `findings.json` ni `requests.jsonl`. Tampoco aparece ningún uid de 28 caracteres. Solo
  aparece el id del proyecto (`demo-...`), que es público y va en las URLs.
- **Escrituras.** Lo único que escribe el emulador es el `lastLoginAt` de los usuarios de prueba, por el login.

### Lo que aprendimos

1. **El login del emulador exige una API key,** pero la acepta en el header `X-Goog-Api-Key`. Así el único
   POST nuevo tiene ruta exacta y sin query, igual que el de Supabase. `accounts:signUp`, `:update` y
   `:delete` quedan rechazados.
2. **Firestore no da 404 por colección inexistente.** Si ninguna regla deja, da 403; si está permitida y no
   existe, `{}`. Un nombre mal escrito se ve igual que una colección vacía o cerrada, así que vibescan no da
   por buena ninguna de las dos.
3. **Las reglas no son filtros.** Con una regla por dueño, el listado sin filtro da 403 también para el dueño.
   Solo con GET (`runQuery` es POST), la forma de confirmar una regla bien hecha es leer por id
   (`documentos`) o declarar las rutas `{uid}`.
4. **No todas las apps con Firebase usan Firebase Auth.** G tiene su propio login, y el modelo de usuarios
   A y B no se aplica a sus datos. La falla salió igual por los nombres de campos sensibles, pero los datos
   personales con nombres genéricos (`name`, `number`) pasan como informativos.
5. **Falsos positivos de la Fase 1 en las dos apps.** `generic-high-entropy` toma constantes del SDK de
   Firebase Auth como secretos: 6 hallazgos medios por app, del tipo `INVALID_ID_TOKEN = "invalid-id-token"`
   o `tokenApiHost`. No es de la Fase 3; se arregló después (ver "Falso positivo de secretos con el SDK de
   Firebase Auth", más abajo).
6. **firebase-tools 15.37.0 ya no acepta Java 17,** y la imagen del emulador usa Java 21.

### Límites

- **Solo emuladores locales.** En la nube, Auth y Firestore son hosts de Google compartidos por todos los
  proyectos, y la allowlist autoriza por host: vibescan rechaza `api` o `auth` que no sean locales.
- **Solo Firestore y solo lectura.** Realtime Database, Storage y las escrituras no se prueban.
- **Colecciones de la config.** En un bundle minificado los nombres no aparecen: hay que declararlas.
- **Datos personales con nombres genéricos.** La heurística mira solo nombres de campos, nunca valores.
- **Dos apps.** Muestran que el chequeo funciona contra reglas reales; no alcanzan para una tasa de detección.

### Falso positivo de secretos con el SDK de Firebase Auth (arreglado)

Los 6 hallazgos de `generic-high-entropy` por app venían del SDK de Firebase Auth que trae el bundle de
cualquier app: 5 códigos de error (`"invalid-id-token"`, `"user-token-expired"`,
`"missing-recaptcha-token"`...) y un hostname (`"securetoken.googleapis.com"`). Sus variables se llaman
`*_TOKEN` o `tokenApiHost`, y los valores superaban el umbral de entropía (3,5) por la variedad de letras.

- **Arreglo** (`checks/secrets.py`, `looks_readable`): la regla genérica descarta los valores que son
  palabras en minúscula unidas por `-`, `_`, `.` o `/`, sin dígitos. Mira la forma del valor y no el nombre
  de la variable, así que no hay lista de excepciones. Un token real en una variable `*_TOKEN` casi siempre
  trae dígitos o mayúsculas y sigue saliendo.
- **Tests** (`tests/test_units.py`):
  - Las constantes del SDK, como negativos.
  - Como positivos, cuatro valores aleatorios falsos en variables con los mismos nombres
    (`INVALID_ID_TOKEN`, `API_TOKEN`, `tokenApiHost`, `ACCESS_TOKEN`), incluidos uno con guiones y uno con
    puntos y barras.
- **Medido otra vez** contra G y H (emulador y frontend en 127.0.0.1), el fixture y Juice Shop:

  | Objetivo | Antes | Después |
  |---|---|---|
  | G | 14 hallazgos, 6 de `generic-high-entropy` | 8: los mismos sin esos 6 |
  | H | 15 hallazgos, 6 de `generic-high-entropy` | 9: los mismos sin esos 6 |
  | Fixture (`examples/`) | 21 | 21, iguales a `examples/findings.json` |
  | Juice Shop | 4 | 4, iguales |

  En G y H ahora sale el "bien" de que no hay secretos conocidos. No se perdió ningún otro hallazgo.
- **Límite:** un secreto que sea solo palabras en minúscula con guiones (una frase de contraseña) ya no sale
  por la regla genérica. Las reglas por formato (claves de Stripe, OpenAI, AWS...) no cambian.

### Revisión independiente del código

Después de medir, un revisor aparte (solo lectura, sin el contexto de esta sesión) leyó el backend. No
encontró problemas de alcance: el único POST es el login exacto, no se siguen redirecciones, solo se habla con
los dos emuladores y `Bearer owner` no puede salir. Sí encontró casos en que el veredicto podía decir "bien"
sin haberlo comprobado. Se arreglaron todos, cada uno con su test:

- **Rutas `{uid}`:** el "bien" ya no se da si B (o A en la ruta de B) recibió algo que no es un 403 o un
  listado vacío (un 500 o una caída), ni si la lectura por id no se pudo hacer (sin pedidos o con un id con
  caracteres raros).
- **`documentos`:** solo un 403 cuenta como negado; un 400 o un 5xx queda como no concluyente.
- **Colecciones abiertas con datos de terceros:** si se lee sin sesión y está truncada, o tiene campos de
  dueño con valores de uid o email que no son de A ni de B, sale un aviso de que puede ser crítica.
- **`publicas`:** una colección declarada pública ya no recibe un "bien" de aislamiento al lado de la
  informativa.
- **Ids en el medio de una ruta** (`proyectos/<id>/tareas`): en el log, el reporte y la CLI se muestran
  como `{id}`, y el Redactor los conoce.
- **Menores:** el error de red se enmascara antes de recortarse; el login de Firebase se rechaza en el
  transporte para hosts que no sean locales; el arreglo sugerido usa `request.auth.token.email` cuando el
  dueño es un email y `request.auth.uid in ...` cuando es una lista; los textos del reporte ya no hablan de
  RLS cuando el backend es Firebase; datos raros del servidor no tumban el chequeo.

Además, una colección marcada en `publicas` que sin sesión da 403 ya no figura como "se puede leer sin
cuenta": sale como aviso.

G, H, el control de H y la demo se volvieron a medir con el código final: los mismos hallazgos y los mismos
pedidos. En la demo, el "bien" de la ruta `{uid}` ahora también pasa por la lectura por id, que el emulador
niega con 403. Lo único nuevo es el aviso de G sobre los campos de dueño, en 4 colecciones.
