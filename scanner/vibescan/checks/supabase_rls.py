"""RLS de Supabase con dos usuarios de prueba (Fase 3, activo, solo lectura).

Por cada tabla hace tres GET a ``/rest/v1/<tabla>?select=*&limit=50``: sin sesión (solo la clave
pública), como usuario A y como usuario B. Una fila "es de" un usuario si tiene su id (o su email)
en alguna columna, también dentro de un array o un jsonb. Si alguna lectura llega a 50 filas, las
de los usuarios pueden no estar entre las primeras: entonces se vuelve a pedir filtrando por la
columna del dueño (``or=(user_id.eq.<id>)``), hasta 4 pedidos más.

- sin sesión se leen filas de usuarios               -> crítica (típico de una tabla sin RLS);
- B lee filas solo de A (o A solo de B)               -> alta (típico de using (auth.role() = 'authenticated'));
- B lee algunas de las filas de A, no todas          -> media (suele ser algo compartido a propósito, por
  membresía); sin lecturas truncadas, para saber cuántas filas tiene cada uno;
- cada uno ve filas solo suyas y sin sesión nada      -> "lo que está bien";
- algún usuario no tiene filas solo suyas             -> no concluyente (aviso);
- sin sesión se leen filas que no son de nadie        -> informativa, agrupada (tabla pública).

Las filas que son de A y de B a la vez (un mensaje entre los dos) no cuentan ni como ajenas ni como
propias. Las tablas de ``publicas`` en la config muestran datos de usuarios a propósito (perfiles
públicos): van a la informativa. Solo con GET no se distingue "RLS desactivada" de una política
``using (true)``: los hallazgos describen lo que se observó.
"""
from __future__ import annotations

import json

from ..models import Finding, Severity
from ..pruebas import (
    IDENT_RE,
    MAX_ROWS,
    MAX_TABLES,
    Identity,
    PruebasSession,
    TableRead,
    openapi_names,
    owner_candidates,
    owner_filters,
    rpcs_in_code,
    tables_in_code,
)
from .base import ACTIVO, Check, ScanContext

GENERIC_OWNER_COL = "user_id (o la columna que guarda el dueño de la fila)"
IDOR_ROUTE_COST = 7  # pedidos que se reservan por ruta de IDOR (ids de A, referencia, B y sin sesión)
FILTER_COST = 5


def _only(rows: list[dict], owner: Identity, other: Identity) -> list[dict]:
    """Filas de ``owner`` que no son también de ``other``."""
    return [r for r in rows if owner.owns(r) and not other.owns(r)]


def _merge(*groups: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for rows in groups:
        for row in rows:
            key = json.dumps(row, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                out.append(row)
    return out


def _owner_cols(rows: list[dict], idents: list[Identity]) -> list[str]:
    """Columnas con el dueño. Los nombres vienen del servidor y van al SQL del arreglo y al prompt: solo pasan
    identificadores válidos (como firebase_rules._owner_fields)."""
    cols: list[str] = []
    for row in rows:
        for ident in idents:
            for col in ident.owner_columns(row):
                if col not in cols and IDENT_RE.fullmatch(col):
                    cols.append(col)
    return cols


def _sql_ident(name: str) -> str:
    """Identificador para el SQL sugerido: Postgres pasa a minúsculas los que no van entre comillas, así que
    ``userId`` sin comillas sería ``userid`` (column does not exist). ``name`` ya pasó por IDENT_RE."""
    return f'"{name}"' if name != name.lower() else name


def _row_keys(rows: list[dict]) -> set[str]:
    """Para comparar conjuntos de filas: por "id" si todas lo tienen; si no, por la fila entera."""
    if rows and all("id" in r for r in rows):
        return {str(r["id"]) for r in rows}
    return {json.dumps(r, sort_keys=True, default=str) for r in rows}


def _cols_text(cols: list[str]) -> str:
    return ", ".join(cols) if cols else "sin identificar"


def _status(read: TableRead) -> str:
    return f"HTTP {read.status}" if read.status is not None else (read.error or "sin respuesta")


class SupabaseRlsCheck(Check):
    id = "supabase-rls"
    name = "RLS de Supabase con usuarios de prueba"
    phase = 3
    mode = ACTIVO

    def run(self, ctx: ScanContext) -> list[Finding]:
        s: PruebasSession | None = ctx.pruebas
        if s is None:
            return []
        for note in s.ensure_login():
            ctx.add_note(note)
        if not s.ready:
            return []

        tables = self._discover(ctx, s)
        if not tables:
            ctx.add_note("Fase 3: no se encontró ninguna tabla para probar. Listalas en 'tablas' de la config de pruebas.")
            return []

        findings: list[Finding] = []
        public: list[tuple[str, bool]] = []  # (tabla, marcada como pública en la config)
        skipped: list[str] = []
        reserve = IDOR_ROUTE_COST * len(s.config.idor)  # las rutas de IDOR declaradas no se quedan sin pedidos
        self._reserve = reserve
        a, b = s.users["A"], s.users["B"]
        for i, table in enumerate(tables):
            declared = table in s.config.tables or table in s.config.public_tables
            if not declared and s.remaining < reserve + 3:
                skipped.append(table)
                continue
            ra = s.read_table(table, a)
            if ra.missing:
                if declared:
                    ctx.add_note(f"La tabla {table} (de la config de pruebas) no existe en la API (HTTP 404).")
                continue
            rb = s.read_table(table, b)
            rn = s.read_table(table, s.anon)
            if s.budget_exhausted and None in (ra.status, rb.status, rn.status):
                skipped += tables[i:]
                break
            s.tables_read.append(table)
            finding = self._judge(ctx, s, table, ra, rb, rn, public)
            if finding:
                findings.append(finding)

        if public:
            findings.append(self._public_finding(s, public))
        if skipped:
            ctx.add_note(f"Fase 3: el tope de pedidos dejó tablas sin revisar: {', '.join(dict.fromkeys(skipped))}. "
                         "Subí --max-requests-pruebas o listá en la config solo las tablas que importan.")
        return findings

    # --- tablas a probar ----------------------------------------------------------------------
    def _discover(self, ctx: ScanContext, s: PruebasSession) -> list[str]:
        code = [r.text for r in ctx.snapshot.resources if r.kind in ("js", "html")]
        from_api, api_rpcs = openapi_names(s.openapi())
        if s.openapi_note:
            ctx.add_note(s.openapi_note)
        tables: list[str] = []
        for name in list(s.config.tables) + list(s.config.public_tables) + tables_in_code(code) + from_api:
            if name not in tables:
                tables.append(name)
        if len(tables) > MAX_TABLES:
            ctx.add_note(f"Fase 3: se revisaron las primeras {MAX_TABLES} tablas de {len(tables)} "
                         "(primero las de la config).")
            tables = tables[:MAX_TABLES]
        declared = {r.shown_path.rsplit("/", 1)[-1] for r in s.config.idor if r.shown_path.startswith("/rest/v1/rpc/")}
        rpcs = list(dict.fromkeys(r for r in rpcs_in_code(code) + api_rpcs if r not in declared))
        if rpcs:
            ctx.add_note("Funciones RPC que expone la API o llama el código y no se probaron: " + ", ".join(rpcs[:15])
                         + ". Si alguna recibe un id, declarala en 'idor' de la config de pruebas para probar IDOR.")
        return tables

    # --- veredicto por tabla --------------------------------------------------------------------
    def _judge(self, ctx: ScanContext, s: PruebasSession, table: str, ra: TableRead, rb: TableRead,
               rn: TableRead, public: list[tuple[str, bool]]) -> Finding | None:
        a, b = s.users["A"], s.users["B"]
        a_rows, b_rows, n_rows = ra.rows or [], rb.rows or [], rn.rows or []
        a_own, b_own = _only(a_rows, a, b), _only(b_rows, b, a)
        b_sees_a, a_sees_b = _only(b_rows, a, b), _only(a_rows, b, a)
        anon_user = [r for r in n_rows if a.owns(r) or b.owns(r)]
        anon_checked = rn.ok or rn.denied
        filtered = False
        filter_failed = ""
        unresolved = ""  # más de 50 filas sin poder filtrar: no alcanza para decir que está bien

        if ra.truncated or rb.truncated or rn.truncated:
            # Más de 50 filas: las de los usuarios pueden no estar entre las primeras. Se filtra por dueño.
            cols = owner_filters([a_rows, b_rows, n_rows], [a, b])
            if cols and s.remaining >= FILTER_COST + getattr(self, "_reserve", 0):
                fa = s.read_owned_by(table, a, cols, [a.uid])
                fb = s.read_owned_by(table, b, cols, [b.uid])
                fba = s.read_owned_by(table, b, cols, [a.uid])
                fab = s.read_owned_by(table, a, cols, [b.uid])
                fn = s.read_owned_by(table, s.anon, cols, [a.uid, b.uid])
                # Un filtro que falla no es "cero filas": sin él no se puede dar la tabla por buena.
                failed = [r for r in (fa, fb, fba, fab, fn) if not (r.ok or r.denied)]
                if failed:
                    filter_failed = _status(failed[0])
                a_own = _merge(a_own, _only(fa.rows or [], a, b))
                b_own = _merge(b_own, _only(fb.rows or [], b, a))
                b_sees_a = _merge(b_sees_a, _only(fba.rows or [], a, b))
                a_sees_b = _merge(a_sees_b, _only(fab.rows or [], b, a))
                anon_user = _merge(anon_user, [r for r in fn.rows or [] if a.owns(r) or b.owns(r)])
                anon_checked = anon_checked and (fn.ok or fn.denied)
                filtered = True
            else:
                unresolved = "se alcanzó el tope de pedidos" if cols else "no se encontró una columna con el dueño"

        location = f"GET {s.api.base_url}/rest/v1/{table}"
        rows_note = (f"Como la tabla tiene más de {MAX_ROWS} filas, también se pidió filtrando por la columna del dueño. "
                     if filtered else "")
        rows_note += f"Como máximo {MAX_ROWS} filas por pedido; los valores no se guardan."
        is_public = table in s.config.public_tables

        if anon_user:
            if is_public:
                public.append((table, True))
                return None
            cols = _owner_cols(anon_user, [a, b])
            evidence = [f"Sin sesión (solo la clave pública): {len(anon_user)} fila(s) de los usuarios de prueba. "
                        f"Columna con el dueño: {_cols_text(cols)}."]
            if b_sees_a or a_sees_b:
                evidence.append(f"Con sesión, cada usuario también lee filas del otro "
                                f"(B lee {len(b_sees_a)} de A; A lee {len(a_sees_b)} de B).")
            evidence.append(rows_note)
            return self._anon_finding(table, cols, location, "\n".join(evidence))

        if b_sees_a or a_sees_b:
            if is_public:
                public.append((table, True))
                return None
            cols = _owner_cols(b_sees_a + a_sees_b, [a, b])
            anon_text = "no se vieron filas de los usuarios" if anon_checked else f"no se pudo comprobar ({_status(rn)})"
            # Parcial: cada uno ve solo una parte de las filas privadas del otro (un grupo compartido, no todo).
            # Con una lectura truncada no se sabe cuántas filas tiene cada uno: nunca es parcial.
            complete = not (ra.truncated or rb.truncated or rn.truncated or filtered)
            # Y lo que ve tiene que ser parte de lo que el dueño ve como suyo: si B ve filas de A que A no ve,
            # es una fuga, no algo compartido.
            partial = complete and all(_row_keys(seen) < _row_keys(own)
                                       for seen, own in ((b_sees_a, a_own), (a_sees_b, b_own)) if seen)
            if partial:
                evidence = (f"Como usuario B: {len(b_sees_a)} de las {len(a_own)} fila(s) solo del usuario A. Como "
                            f"usuario A: {len(a_sees_b)} de las {len(b_own)} fila(s) solo del usuario B. Sin sesión: "
                            f"{anon_text}. Columna con el dueño: {_cols_text(cols)}.\n{rows_note}")
                return self._partial_finding(table, location, evidence)
            evidence = (f"Como usuario B: {len(b_sees_a)} fila(s) solo del usuario A. Como usuario A: {len(a_sees_b)} "
                        f"fila(s) solo del usuario B. Sin sesión: {anon_text}. Columna con el dueño: "
                        f"{_cols_text(cols)}.\n{rows_note}")
            return self._cross_user_finding(table, cols, location, evidence)

        if filter_failed:
            ctx.add_note(f"Tabla {table}: no concluyente, tiene más de {MAX_ROWS} filas y el pedido filtrado por "
                         f"dueño falló ({filter_failed}).")
            return None
        if unresolved:
            ctx.add_note(f"Tabla {table}: no concluyente, tiene más de {MAX_ROWS} filas y {unresolved}.")
            return None

        if not (a_own or b_own):
            no_user_ids = not any(a.owns(r) or b.owns(r) for r in a_rows + b_rows + n_rows)
            complete = not (ra.truncated or rb.truncated or rn.truncated)
            if (no_user_ids and complete and ra.ok and rb.ok and a_rows and b_rows
                    and (rn.denied or (rn.ok and not n_rows))):
                # Sin columna de dueño (el acceso sale de otra tabla, como una de miembros): se comparan las filas
                # por su "id". Comparar filas enteras no sirve: una columna que depende de quién pide (es_mio,
                # no_leidos) o de la hora hace distintas dos lecturas de la misma fila.
                if not all("id" in r for r in a_rows + b_rows):
                    ctx.add_note(f"Tabla {table}: sus filas no tienen el id de ningún usuario ni una columna id para "
                                 "compararlas, así que no se pudo ver si A y B leen las mismas. Sin sesión no se ve "
                                 "ninguna. Revisá su política de lectura a mano.")
                    return None
                seen_a = {str(r["id"]) for r in a_rows}
                seen_b = {str(r["id"]) for r in b_rows}
                common = len(seen_a & seen_b)
                if not common:
                    ctx.add_pass(f"Tabla {table}: sus filas no tienen el id de ningún usuario, pero A y B ven filas "
                                 "distintas y sin sesión no se ve ninguna (el acceso depende de otra tabla, por "
                                 "ejemplo una de miembros).")
                elif seen_a == seen_b:
                    ctx.add_note(f"Tabla {table}: sus filas no tienen el id de ningún usuario y A y B ven las mismas "
                                 f"{common}; sin sesión, ninguna. Si son datos privados, cualquier usuario logueado "
                                 "los lee: revisá su política de lectura a mano.")
                else:
                    ctx.add_note(f"Tabla {table}: sus filas no tienen el id de ningún usuario. A y B ven {common} "
                                 "fila(s) en común y otras distintas; sin sesión, ninguna. Suele ser algo compartido "
                                 "por membresía: revisá a mano que las comunes sean las compartidas.")
                return None
            if rn.ok and n_rows:
                public.append((table, is_public))
                # La clave primaria "id" no cuenta: una tabla pública con ids uuid no tiene dueño.
                if [c for c in owner_candidates([n_rows], [a, b]) if c != "id"] and not is_public:
                    ctx.add_note(f"Tabla {table}: los usuarios de prueba no tienen filas propias, así que no se pudo "
                                 "ver si se leen datos de otros usuarios. Cargales datos de prueba a los dos.")
            elif ra.denied and rb.denied and rn.denied:
                ctx.add_note(f"Tabla {table}: con select=* nadie la pudo leer (A: {_status(ra)}, B: {_status(rb)}, "
                             f"sin sesión: {_status(rn)}). Si usa permisos por columna, revisala a mano.")
            elif ra.ok and rb.ok and rn.ok and not (a_rows or b_rows or n_rows):
                ctx.add_note(f"Tabla {table}: nadie la pudo leer (A, B y sin sesión recibieron 0 filas). O está vacía, "
                             "o su RLS no deja leerla a usuarios comunes (por ejemplo, solo a admins). Si cada usuario "
                             "tendría que ver filas suyas, cargales datos de prueba.")
            elif not (ra.ok or rb.ok or rn.ok):
                ctx.add_note(f"Tabla {table}: no concluyente, no se pudo leer (A: {_status(ra)}, B: {_status(rb)}, "
                             f"sin sesión: {_status(rn)}).")
            else:
                ctx.add_note(f"Tabla {table}: no concluyente, los usuarios de prueba no tienen filas propias. "
                             "Cargales datos de prueba a los dos.")
            return None

        if a_own and b_own:
            if rn.ok and n_rows:
                # Sin sesión se ven filas que no son de A ni de B: puede ser contenido público o datos de otros.
                public.append((table, is_public))
                ctx.add_pass(f"Tabla {table}: cada usuario de prueba ve solo sus filas y sin sesión no se ven las de "
                             "ellos.")
            elif anon_checked:
                ctx.add_pass(f"Tabla {table}: cada usuario de prueba ve solo sus filas y sin sesión no se ve ninguna.")
            else:
                ctx.add_pass(f"Tabla {table}: cada usuario de prueba ve solo sus filas.")
                ctx.add_note(f"Tabla {table}: sin sesión no se pudo comprobar ({_status(rn)}).")
        else:
            missing = "A" if not a_own else "B"
            ctx.add_note(f"Tabla {table}: no concluyente, el usuario {missing} no tiene filas solo suyas. "
                         "Cargale datos de prueba.")
        return None

    # --- hallazgos ------------------------------------------------------------------------------
    @staticmethod
    def _anon_finding(table: str, cols: list[str], location: str, evidence: str) -> Finding:
        col = _sql_ident(cols[0]) if cols else GENERIC_OWNER_COL
        t = _sql_ident(table)  # para el SQL y el prompt
        return Finding(
            check_id="supabase-rls",
            rule_id="rls-anon-read",
            title=f"Tabla {table}: cualquiera, sin cuenta, puede leer los datos de los usuarios",
            severity=Severity.CRITICA,
            explanation=(
                f"Con solo la clave pública de Supabase (la que viaja en el código de tu sitio y tiene cualquiera) se "
                f"leyeron filas de la tabla {table} que son de usuarios. Suele pasar cuando la tabla no tiene RLS "
                "activada, o cuando tiene una política de lectura abierta (using (true)). Si es RLS desactivada, "
                "además cualquiera puede modificar o borrar esas filas. Si la tabla es pública a propósito (por "
                "ejemplo, perfiles visibles), marcala en 'publicas' de la config de pruebas."
            ),
            fix=(
                f"Activá RLS en la tabla (alter table public.{t} enable row level security;) y creá una política "
                f"de lectura que solo devuelva las filas del usuario: create policy \"cada uno lee lo suyo\" on "
                f"public.{t} for select to authenticated using ((select auth.uid()) = {col}); Hacé lo mismo para "
                "insert, update y delete, y después revisá Supabase > Advisors > Security."
            ),
            prompt=(
                f"En mi proyecto de Supabase, la tabla {t} deja que cualquiera sin iniciar sesión lea los datos de "
                f"todos los usuarios. Necesito que: 1) actives RLS en {t}; 2) crees políticas de select, insert, "
                f"update y delete que solo dejen al usuario autenticado acceder a sus propias filas (comparando {col} "
                "con auth.uid()); 3) borres cualquier política que use true o auth.role() = 'authenticated' como "
                "condición; 4) me muestres el SQL de la migración antes de aplicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    @staticmethod
    def _cross_user_finding(table: str, cols: list[str], location: str, evidence: str) -> Finding:
        col = _sql_ident(cols[0]) if cols else GENERIC_OWNER_COL
        t = _sql_ident(table)  # para el prompt
        return Finding(
            check_id="supabase-rls",
            rule_id="rls-cross-user-read",
            title=f"Tabla {table}: un usuario puede leer las filas de otro",
            severity=Severity.ALTA,
            explanation=(
                f"Iniciamos sesión con dos usuarios de prueba y uno pudo leer filas de la tabla {table} que son solo "
                "del otro. Sin sesión no se vieron datos de usuarios, así que la tabla tiene alguna protección, pero "
                "la política de lectura deja pasar a cualquier usuario logueado (por ejemplo, using (auth.role() = "
                "'authenticated') o using (true) para authenticated). Cualquiera que se cree una cuenta en tu app "
                "puede leer los datos de los demás. Si los usuarios de prueba comparten algo a propósito (un grupo, "
                "un chat), dales también al menos una fila privada a cada uno: así vibescan distingue lo compartido "
                "de una política abierta."
            ),
            fix=(
                "Cambiá la política de lectura para que compare el dueño de la fila con el usuario que pide: "
                f"using ((select auth.uid()) = {col}). Revisá con el mismo criterio las políticas de insert, update "
                "y delete de la tabla."
            ),
            prompt=(
                f"En mi proyecto de Supabase, la tabla {t} tiene RLS pero cualquier usuario logueado puede leer "
                f"las filas de los demás. Necesito que: 1) me muestres las políticas actuales de {t}; 2) "
                f"reemplaces la de select por una que solo deje leer las filas propias ({col} = auth.uid()); 3) "
                "revises con el mismo criterio las de insert, update y delete; 4) me muestres el SQL antes de aplicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    @staticmethod
    def _partial_finding(table: str, location: str, evidence: str) -> Finding:
        return Finding(
            check_id="supabase-rls",
            rule_id="rls-cross-user-partial",
            title=f"Tabla {table}: un usuario puede leer algunas filas de otro",
            severity=Severity.MEDIA,
            explanation=(
                f"Iniciamos sesión con dos usuarios de prueba y uno pudo leer algunas filas de la tabla {table} que son "
                "del otro, pero no todas. Suele ser contenido compartido a "
                "propósito: una política por membresía (los dos están en el mismo grupo, chat o proyecto) deja ver "
                "solo lo compartido. Si los usuarios de prueba no comparten nada, es una fuga parcial: la política "
                "deja pasar filas que no corresponden."
            ),
            fix=(
                "Revisá que las filas que ve el otro usuario sean justo las compartidas (por ejemplo, las de un grupo "
                "del que es miembro) y que la política de lectura lo exprese así: using (dueño = (select auth.uid()) "
                "or es_miembro(grupo_id)), con la función de membresía filtrando por auth.uid(). Si no comparten "
                "nada, restringila al dueño."
            ),
            prompt=(
                f"En mi proyecto de Supabase, en la tabla {table} un usuario logueado puede leer algunas filas de otro "
                "usuario. Necesito que: 1) me muestres las políticas de select de la tabla y las funciones que usan; "
                "2) me expliques qué filas de otros usuarios deja leer cada una; 3) si alguna deja leer algo que no "
                "está compartido a propósito, la corrijas para que solo devuelva lo propio o lo compartido; 4) me "
                "muestres el SQL antes de aplicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    @staticmethod
    def _public_finding(s: PruebasSession, tables: list[tuple[str, bool]]) -> Finding:
        names = ", ".join(t for t, _ in tables)
        marked = [t for t, declared in tables if declared]
        extra = (f" Las marcadas como públicas en la config ({', '.join(marked)}) muestran datos de usuarios a "
                 "propósito: confirmá que no incluyan nada privado, como emails o teléfonos." if marked else "")
        return Finding(
            check_id="supabase-rls",
            rule_id="rls-public-table",
            title="Tablas que se pueden leer sin cuenta",
            severity=Severity.INFO,
            explanation=(
                f"Estas tablas se pueden leer con la clave pública, sin iniciar sesión: {names}. Si son públicas a "
                "propósito (planes, productos, perfiles visibles), está bien. Pero si alguna tiene RLS desactivada, "
                "cualquiera también puede modificarla o borrarla, y eso no se puede probar en solo lectura." + extra
            ),
            fix=(
                "Confirmá en Supabase (Table Editor o Advisors > Security) que cada una tenga RLS activada y que la "
                "única política abierta sea la de lectura (select). Insert, update y delete deberían quedar cerrados "
                "o limitados a quien corresponda."
            ),
            prompt=(
                f"En mi proyecto de Supabase, estas tablas se pueden leer sin iniciar sesión: {names}. Revisá que "
                "cada una tenga RLS activada, que la única política pública sea de lectura (select) y que insert, "
                "update y delete no estén abiertos a anon ni a cualquier usuario logueado. Mostrame el SQL de lo "
                "que cambies."
            ),
            locations=[f"GET {s.api.base_url}/rest/v1/{t}" for t, _ in tables],
            evidence="",
        )
