-- Contraseñas de los roles internos (las usan GoTrue y PostgREST para conectarse).
-- Toma POSTGRES_PASSWORD del entorno del contenedor y solo toca los roles que existen.
\set pgpass `echo "$POSTGRES_PASSWORD"`

select format('alter role %I with password %L', r, :'pgpass')
from unnest(array[
  'authenticator', 'pgbouncer', 'supabase_auth_admin',
  'supabase_functions_admin', 'supabase_storage_admin'
]) as r
where exists (select 1 from pg_roles where rolname = r)
\gexec
