"""IDOR con dos usuarios de prueba (Fase 3, activo, solo lectura).

Solo prueba las rutas declaradas en la config de pruebas (``idor:``), y la config solo acepta
rutas de PostgREST (``/rest/v1/...``), que corre cada GET en una transacción READ ONLY. Edge
Functions y endpoints propios pueden tener efectos con un GET: no se llaman.

Por cada ruta:

1. Toma hasta 2 filas que son solo del usuario A (no compartidas con B) de ``ids_de: tabla.columna``.
   Si B ya ve algunas de esas filas al leer la tabla (no todas), usa las que B no ve.
2. Referencia: la pide como A con el primer id. La respuesta tiene que traer, en un mismo objeto
   JSON, ese id y algún dato propio de la fila (el id de A o un texto de la fila). Si no, la prueba
   no es concluyente: ruta mal escrita, una función que solo devuelve el id que recibe, o una SPA
   que devuelve su HTML con 200 en cualquier path.
3. La pide como B con los ids de A, y sin sesión con el primero. Hay IDOR si la respuesta trae lo
   mismo que exige la referencia. Comparar el id solo no alcanza: con ids enteros, "1" aparece en
   cualquier lado. Si no hay IDOR, la ruta va a "lo que está bien" solo si todas esas respuestas son una
   negación clara (401, 403, 404, 2xx con JSON sin la fila, o 400 con ``P0001`` de un ``raise exception``).
   Un error de red, un 5xx, un 429 o una redirección dejan la ruta como "no concluyente".
4. Si la referencia responde 200 pero sin la fila (una función que devuelve datos derivados, como
   "el último login de este email"), compara por contenido: los textos que A recibe con su valor (en
   dos pedidos, para quedarse con los estables) y B no recibe con el suyo. Hay IDOR si B o alguien sin
   sesión, con el valor de A, recibe esos textos. Números y booleanos no cuentan (coinciden por azar).
   Si alguno de esos textos es un dato conocido de A (de sus filas), la severidad es la de siempre; si
   no, es un "posible IDOR" de severidad media: puede ser algo público a propósito o derivado del valor
   (un avatar por email). Este camino da hallazgo o "no concluyente", nunca "bien".
"""
from __future__ import annotations

import json

from ..http_client import FetchResult
from ..models import Finding, Severity
from ..pruebas import Identity, IdorRoute, PruebasSession, scalars
from .base import ACTIVO, Check, ScanContext

MAX_IDS = 2
MIN_DISTINCTIVE = 6  # largo mínimo de un texto de la fila para usarlo como marca


def _objects(value: object, depth: int = 0):
    if depth > 4:
        return
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _objects(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            yield from _objects(item, depth + 1)


def _returns_row(res: FetchResult | None, id_value: str, marks: set[str]) -> bool:
    """La respuesta trae un objeto JSON con ``id_value`` y alguna de las ``marks`` de la fila de A."""
    if res is None or res.error or res.status is None or not 200 <= res.status < 300:
        return False
    try:
        data = json.loads(res.text)
    except ValueError:
        return False
    for obj in _objects(data):
        values = set(scalars(obj))
        if id_value in {str(v) for v in obj.values() if isinstance(v, (str, int)) and not isinstance(v, bool)} \
                and values & marks:
            return True
    return False


def _json_ok(res: FetchResult | None) -> bool:
    """La respuesta es 2xx con JSON."""
    if res is None or res.error or res.status is None or not 200 <= res.status < 300:
        return False
    try:
        json.loads(res.text)
    except ValueError:
        return False
    return True


DENIED_STATUS = (401, 403, 404)
RAISE_CODE = "P0001"  # SQLSTATE de un ``raise exception`` en la función: PostgREST lo devuelve con 400


def _denied(res: FetchResult | None) -> bool:
    """La respuesta es una negación clara: 401, 403 o 404; 2xx con JSON (sin la fila: eso se mira antes); o 400
    con código ``P0001`` (la función cortó con ``raise exception``).

    Todo lo demás (error de red, 5xx, 429, 3xx, un 2xx que no es JSON) no prueba que la ruta proteja los datos:
    la prueba no se pudo hacer, y la ruta no va a "lo que está bien".
    """
    if res is None or res.error or res.status is None:
        return False
    if res.status in DENIED_STATUS or _json_ok(res):
        return True
    if res.status == 400:
        try:
            data = json.loads(res.text)
        except ValueError:
            return False
        return isinstance(data, dict) and data.get("code") == RAISE_CODE
    return False


def _strings(res: FetchResult | None) -> set[str]:
    """Textos (solo strings JSON, no números ni booleanos) de una respuesta 2xx."""
    if not _json_ok(res):
        return set()
    data = json.loads(res.text)
    out: set[str] = set()

    def walk(value: object, depth: int = 0) -> None:
        if isinstance(value, str):
            out.add(value)
        elif depth < 5 and isinstance(value, list):
            for item in value:
                walk(item, depth + 1)
        elif depth < 5 and isinstance(value, dict):
            for item in value.values():
                walk(item, depth + 1)

    walk(data)
    return out


def _status(res: FetchResult | None) -> str:
    if res is None:
        return "tope de pedidos"
    if res.error:
        return "sin conexión"
    return f"HTTP {res.status}"


class IdorCheck(Check):
    id = "idor"
    name = "IDOR con usuarios de prueba"
    phase = 3
    mode = ACTIVO

    def run(self, ctx: ScanContext) -> list[Finding]:
        s: PruebasSession | None = ctx.pruebas
        if s is None or not s.config.idor:
            return []
        for note in s.ensure_login():
            ctx.add_note(note)
        if not s.ready:
            return []
        findings: list[Finding] = []
        for i, route in enumerate(s.config.idor):
            if s.budget_exhausted:
                names = ", ".join(r.nombre for r in s.config.idor[i:])
                ctx.add_note(f"Fase 3: el tope de pedidos dejó rutas de IDOR sin probar: {names}.")
                break
            finding = self._probe(ctx, s, route)
            if finding:
                findings.append(finding)
        return findings

    @staticmethod
    def _references(s: PruebasSession, route: IdorRoute, a: Identity,
                    b: Identity) -> tuple[list[tuple[str, set[str]]], int]:
        """(id, marcas) de hasta 2 filas que son solo de A, y cuántas filas de A se saltearon.

        Las marcas son datos de la fila que no son el id. Si B ya ve algunas filas de A al leer la tabla (y no
        todas), esas se saltean: suelen ser compartidas a propósito, y pedirlas por id repite lo que ya dice
        el chequeo de RLS. Se usa la lectura de B que ya se hizo, sin pedidos nuevos.
        """
        rows, _ = s.own_rows(route.tabla, a, b)
        skipped = 0
        seen = s.cached_read(route.tabla, b)
        if seen is not None and seen.rows:
            seen_ids = {str(r.get(route.columna)) for r in seen.rows if r.get(route.columna) is not None}
            unseen = [r for r in rows if str(r.get(route.columna)) not in seen_ids]
            if unseen and len(unseen) < len(rows):
                skipped = len(rows) - len(unseen)
                rows = unseen
        refs: list[tuple[str, set[str]]] = []
        for row in rows:
            value = row.get(route.columna)
            if not isinstance(value, (str, int)) or isinstance(value, bool) or not str(value):
                continue
            marks = {t for t in scalars(row) if len(t) >= MIN_DISTINCTIVE and t != str(value)}
            # El uid o el email de A no son marca si son justo el valor pedido (ids_de apunta a perfiles.id o a
            # cuentas.correo): una función que solo repite el parámetro no es IDOR.
            marks |= {m for m in (a.uid, a.email) if m and m != str(value)}
            if str(value) not in {r for r, _ in refs}:
                refs.append((str(value), marks))
            if len(refs) >= MAX_IDS:
                break
        return refs, skipped

    def _probe(self, ctx: ScanContext, s: PruebasSession, route: IdorRoute) -> Finding | None:
        a, b = s.users["A"], s.users["B"]
        refs, skipped = self._references(s, route, a, b)
        skipped_text = (f" Se saltearon {skipped} fila(s) de A que B ya ve al leer la tabla {route.tabla} (suelen ser "
                        "compartidas; ver el chequeo de RLS de esa tabla)." if skipped else "")
        if not refs:
            why = ("se alcanzó el tope de pedidos" if s.budget_exhausted
                   else f"el usuario A no tiene filas solo suyas en {route.tabla} (columna {route.columna}) para tomar ids")
            ctx.add_note(f"{route.nombre}: no concluyente, {why}.")
            return None

        first_id, first_marks = refs[0]
        baseline = s.get(route.path_for(first_id), a)
        if baseline is not None and baseline.status == 405:
            ctx.add_note(
                f"{route.nombre} ({route.shown_path}): la ruta respondió 405 a un GET. PostgREST corre los GET en "
                "solo lectura, así que suele ser una función que escribe (o una que solo acepta POST). vibescan no "
                "la prueba porque un POST puede escribir: revisala a mano (que filtre por auth.uid())."
            )
            return None
        if not _returns_row(baseline, first_id, first_marks):
            if baseline is not None and baseline.status == 200:
                return self._probe_by_contrast(ctx, s, route, baseline, first_id, skipped_text)
            ctx.add_note(f"{route.nombre} ({route.shown_path}): no concluyente, como usuario A la ruta no devolvió "
                         f"los datos de la fila pedida ({_status(baseline)}). Revisá la ruta en la config de pruebas.")
            return None

        leaked_to_b = 0
        b_results: list[FetchResult] = []
        for value, marks in refs:
            res = s.get(route.path_for(value), b)
            if res is None:
                break
            b_results.append(res)
            if _returns_row(res, value, marks):
                leaked_to_b += 1
        tried_b = len(b_results)
        anon_res = s.get(route.path_for(first_id), s.anon)
        leaked_to_anon = _returns_row(anon_res, first_id, first_marks)

        location = f"GET {s.api.base_url}{route.shown_path}"
        if leaked_to_anon or leaked_to_b:
            evidence = (f"Referencia: como usuario A, la ruta devolvió su propia fila.\n"
                        f"Como usuario B: devolvió la fila de A en {leaked_to_b} de {tried_b} pedido(s) con ids de A.\n"
                        f"Sin sesión: {'devolvió la fila de A' if leaked_to_anon else _status(anon_res)}.\n"
                        f"Los ids y los datos devueltos no se guardan.{skipped_text}")
            return self._finding(route, location, evidence, anon=leaked_to_anon)
        if tried_b < len(refs) or anon_res is None:
            ctx.add_note(f"{route.nombre}: no concluyente, el tope de pedidos cortó la prueba.")
            return None
        unclear = list(dict.fromkeys(f"usuario B: {_status(r)}" for r in b_results if not _denied(r)))
        if not _denied(anon_res):
            unclear.append(f"sin sesión: {_status(anon_res)}")
        if unclear:
            # No devolver la fila no alcanza: un 500, un 429 o una caída tampoco la devuelven.
            ctx.add_note(f"{route.nombre} ({route.shown_path}): no concluyente, la ruta no le devolvió los datos de A a "
                         f"nadie más, pero no todas las respuestas fueron una negación ({', '.join(unclear)}). Un error "
                         "del servidor, un límite de pedidos o una caída no prueban que la ruta esté "
                         f"protegida.{skipped_text}")
            return None
        ctx.add_pass(f"{route.nombre} ({route.shown_path}): no le devolvió al usuario B los datos del usuario A, "
                     f"ni a alguien sin sesión.{skipped_text}")
        return None

    def _probe_by_contrast(self, ctx: ScanContext, s: PruebasSession, route: IdorRoute, baseline: FetchResult,
                           a_value: str, skipped_text: str) -> Finding | None:
        """Respaldo para funciones cuya respuesta no repite el id ni la fila (por ejemplo, "datos del último login
        de este email"): marcas = textos de la respuesta de A con su valor que no aparecen cuando B pide con el suyo.
        Hay IDOR si B, o alguien sin sesión, pidiendo con el valor de A recibe esas marcas. Nunca da "bien".
        """
        a, b = s.users["A"], s.users["B"]
        inconclusive = (f"{route.nombre} ({route.shown_path}): no concluyente, la respuesta no trae la fila pedida y "
                        "no se puede atribuir a un usuario")
        b_rows, _ = s.own_rows(route.tabla, b, a)
        b_value = next((str(r.get(route.columna)) for r in b_rows
                        if isinstance(r.get(route.columna), (str, int)) and not isinstance(r.get(route.columna), bool)
                        and str(r.get(route.columna))), None)
        if b_value is None:
            ctx.add_note(f"{inconclusive} (el usuario B no tiene filas propias en {route.tabla} para comparar).")
            return None
        control = s.get(route.path_for(b_value), b)
        if not _json_ok(control):
            # Sin una respuesta de control válida, cualquier texto fijo de la respuesta de A parecería propio.
            ctx.add_note(f"{inconclusive} (el pedido de control, B con su propio valor, no respondió 2xx con JSON: "
                         f"{_status(control)}).")
            return None
        again = s.get(route.path_for(a_value), a)
        if again is None:
            ctx.add_note(f"{route.nombre}: no concluyente, el tope de pedidos cortó la prueba.")
            return None
        la, lb = a_value.lower(), b_value.lower()
        own_marks = {t for t in (_strings(baseline) & _strings(again)) - _strings(control)
                     if len(t) >= MIN_DISTINCTIVE and la not in t.lower() and lb not in t.lower()}
        if not own_marks:
            ctx.add_note(f"{inconclusive} (no trae datos de texto estables que A reciba y B no).")
            return None
        b_res = s.get(route.path_for(a_value), b)
        anon_res = s.get(route.path_for(a_value), s.anon)
        leaked_to_b = bool(_strings(b_res) & own_marks)
        leaked_to_anon = bool(_strings(anon_res) & own_marks)
        if not (leaked_to_b or leaked_to_anon):
            if b_res is None or anon_res is None:
                ctx.add_note(f"{route.nombre}: no concluyente, el tope de pedidos cortó la prueba.")
            else:
                ctx.add_note(f"{inconclusive} (con el valor de A, ni B ni alguien sin sesión recibieron los datos que "
                             f"la respuesta le da a A).{skipped_text}")
            return None
        # Confirmado si alguno de los textos que se filtran es un dato conocido de A: su id, su email o un
        # valor de sus filas en la tabla de la ruta (ya leídas, sin pedidos nuevos).
        a_rows, _ = s.own_rows(route.tabla, a, b)
        known = {t.lower() for row in a_rows for t in scalars(row) if len(t) >= MIN_DISTINCTIVE}
        known |= {m.lower() for m in (a.uid, a.email) if m}
        leaked = (_strings(b_res) | _strings(anon_res)) & own_marks
        confirmed = any(t.lower() in known for t in leaked)
        evidence = ("Referencia: la respuesta no repite el id pedido, así que se comparó por contenido. Como usuario A "
                    f"con su valor (dos pedidos), la respuesta trae {len(own_marks)} dato(s) de texto estables que no "
                    "aparecen cuando B pide con el suyo.\n"
                    f"Como usuario B con el valor de A: {'recibió esos datos' if leaked_to_b else _status(b_res)}.\n"
                    f"Sin sesión con el valor de A: {'recibió esos datos' if leaked_to_anon else _status(anon_res)}.\n"
                    + ("Alguno de esos datos está en las filas propias de A.\n" if confirmed else
                       "Ninguno de esos datos está en las filas de A que se leyeron: no se puede confirmar que sean "
                       "privados.\n")
                    + f"Los valores pedidos y los datos devueltos no se guardan.{skipped_text}")
        location = f"GET {s.api.base_url}{route.shown_path}"
        if confirmed:
            return self._finding(route, location, evidence, anon=leaked_to_anon)
        return self._possible_finding(route, location, evidence, anon=leaked_to_anon)

    @staticmethod
    def _possible_finding(route: IdorRoute, location: str, evidence: str, anon: bool) -> Finding:
        is_rpc = route.shown_path.startswith("/rest/v1/rpc/")
        what = (f"la función {route.shown_path.rsplit('/', 1)[-1]} ({route.shown_path})" if is_rpc
                else f"la ruta {route.shown_path}")
        who = "sin cuenta" if anon else "con otra cuenta"
        return Finding(
            check_id="idor",
            rule_id="idor-posible",
            title=f"{route.nombre}: posible IDOR, {who} se reciben datos que dependen de otro usuario",
            severity=Severity.MEDIA,
            explanation=(
                f"{what[0].upper() + what[1:]} responde distinto según el valor que recibe, y pidiendo con el valor "
                f"del usuario de prueba A {'sin iniciar sesión' if anon else 'con la sesión del usuario B'} llegaron "
                "los mismos datos que recibe A. No pudimos confirmar que sean privados: puede ser información pública "
                "a propósito (un perfil visible) o algo derivado del valor (un avatar calculado del email). Si son "
                "datos de la cuenta de A (actividad, ubicación, uso), es un IDOR: quien conozca el valor de otra "
                "persona ve lo suyo."
            ),
            fix=(
                "Revisá qué devuelve la función. Si son datos privados, que filtre por el usuario que pide (auth.uid()) "
                "en vez de por el valor que recibe, o que no se pueda llamar sin sesión (revoke execute ... from anon)."
            ),
            prompt=(
                f"En mi app con Supabase, {what} devuelve datos según un valor que recibe (por ejemplo, un email) y "
                "cualquiera puede llamarla con el valor de otra persona. Necesito que: 1) me digas si lo que devuelve "
                "es privado; 2) si lo es, la cambies para que use auth.uid() y no el parámetro, o que solo la puedan "
                "llamar usuarios autenticados sobre sus propios datos; 3) me muestres el cambio antes de aplicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    @staticmethod
    def _finding(route: IdorRoute, location: str, evidence: str, anon: bool) -> Finding:
        is_rpc = route.shown_path.startswith("/rest/v1/rpc/")
        what = (f"la función {route.shown_path.rsplit('/', 1)[-1]} ({route.shown_path})" if is_rpc
                else f"la ruta {route.shown_path}")
        who = "cualquiera, sin cuenta," if anon else "un usuario logueado"
        return Finding(
            check_id="idor",
            rule_id="idor-anon" if anon else "idor-cross-user",
            title=f"{route.nombre}: {who} puede ver datos de otro usuario cambiando el id",
            severity=Severity.CRITICA if anon else Severity.ALTA,
            explanation=(
                f"{what[0].upper() + what[1:]} devuelve datos según el id que recibe. Pedimos ids que son del usuario "
                f"de prueba A {'sin iniciar sesión' if anon else 'con la sesión del usuario B'} y la respuesta trajo "
                "esos datos. Es un IDOR (referencia directa insegura): quien consiga o adivine un id ve lo de otra "
                "persona. En Supabase suele pasar con funciones security definer, que se saltean RLS."
            ),
            fix=(
                "Dentro de la función, filtrá también por el usuario que pide, por ejemplo: where id = factura_id and "
                "user_id = (select auth.uid()). Mejor todavía, que sea security invoker (la opción por defecto) para "
                "que RLS se aplique sola."
            ),
            prompt=(
                f"En mi app con Supabase, {what} devuelve datos de otros usuarios si se le pasa su id. Necesito que: "
                "1) la cambies para que solo devuelva filas del usuario autenticado (auth.uid()); 2) si es una "
                "función security definer, la pases a security invoker salvo que haya un motivo, y si lo hay, "
                "agregues adentro el chequeo del dueño; 3) busques otras funciones con el mismo problema; 4) me "
                "muestres el cambio antes de aplicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )
