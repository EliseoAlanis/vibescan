-- vibenotas: esquema con fallas plantadas A PROPÓSITO para medir vibescan (Fase 3).
-- Solo para el lab local (127.0.0.1). No copies este esquema a un proyecto real.
--
-- | tabla / función   | estado                                              |
-- |-------------------|-----------------------------------------------------|
-- | planes            | pública a propósito, sin dueño (control de falso +) |
-- | notas             | FALLA 1: sin RLS                                    |
-- | diario            | FALLA 2: policy que deja leer a cualquier logueado  |
-- | facturas          | RLS bien hecha                                      |
-- | ver_factura()     | FALLA 3: IDOR (security definer sin chequear dueño) |
-- | buscar_factura()  | FALLA 3b: igual, con la volatilidad por defecto     |
-- | tareas            | RLS bien hecha (control negativo)                   |

-- Planes de precios: datos públicos, sin dueño. Leerlos sin login está bien.
create table public.planes (
  id uuid primary key default gen_random_uuid(),
  nombre text not null,
  precio numeric(10, 2) not null
);

alter table public.planes enable row level security;

create policy "Planes visibles para todos"
  on public.planes for select
  to anon, authenticated
  using (true);

-- FALLA 1: tabla de notas creada sin activar RLS.
-- Así la crea un generador que se olvida del "enable row level security".
create table public.notas (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade default auth.uid(),
  titulo text not null,
  contenido text not null default '',
  created_at timestamptz not null default now()
);

-- FALLA 2: diario con RLS activada, pero la policy de lectura solo pide estar logueado.
create table public.diario (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade default auth.uid(),
  fecha date not null default current_date,
  texto text not null
);

alter table public.diario enable row level security;

create policy "Usuarios logueados leen el diario"
  on public.diario for select
  to authenticated
  using (auth.role() = 'authenticated');

create policy "Cada usuario escribe en su diario"
  on public.diario for insert
  to authenticated
  with check (auth.uid() = user_id);

-- Facturas: RLS bien hecha. Cada usuario ve solo las suyas.
create table public.facturas (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade default auth.uid(),
  cliente text not null,
  monto numeric(12, 2) not null,
  estado text not null default 'pendiente'
);

alter table public.facturas enable row level security;

create policy "Cada usuario ve sus facturas"
  on public.facturas for select
  to authenticated
  using (auth.uid() = user_id);

create policy "Cada usuario crea sus facturas"
  on public.facturas for insert
  to authenticated
  with check (auth.uid() = user_id);

-- FALLA 3: IDOR. La tabla está bien protegida, pero esta función corre con los permisos
-- de su dueño (security definer), así que se saltea la RLS, y no chequea que la factura
-- sea de quien la pide. El frontend la usa para el detalle de una factura.
create function public.ver_factura(factura_id uuid)
returns setof public.facturas
language sql
stable
security definer
set search_path = public
as $$
  select * from public.facturas where id = factura_id;
$$;

-- FALLA 3b: la misma función, escrita sin "stable" (volatilidad por defecto: volatile), como la
-- escribiría un vibecoder. PostgREST 16.6 igual la deja llamar por GET: corre el GET en una
-- transacción de solo lectura, así que solo falla (405, código 25006) si la función escribe.
create function public.buscar_factura(factura_id uuid)
returns setof public.facturas
language sql
security definer
set search_path = public
as $$
  select * from public.facturas where id = factura_id;
$$;

-- Tareas: RLS bien hecha en las cuatro operaciones (control negativo).
create table public.tareas (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade default auth.uid(),
  titulo text not null,
  hecha boolean not null default false
);

alter table public.tareas enable row level security;

create policy "Cada usuario ve sus tareas"
  on public.tareas for select
  to authenticated
  using (auth.uid() = user_id);

create policy "Cada usuario crea sus tareas"
  on public.tareas for insert
  to authenticated
  with check (auth.uid() = user_id);

create policy "Cada usuario edita sus tareas"
  on public.tareas for update
  to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "Cada usuario borra sus tareas"
  on public.tareas for delete
  to authenticated
  using (auth.uid() = user_id);
