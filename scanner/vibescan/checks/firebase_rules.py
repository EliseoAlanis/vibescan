"""Reglas de Firestore con dos usuarios de prueba (Fase 3, activo, solo lectura).

Por cada colección de la config (o encontrada en el código):

- Colección de primer nivel (``notas``): la lista sin sesión, como A y como B (``GET .../documents/notas``).
- Plantilla con ``{uid}`` (``usuarios/{uid}/notas``): A lista la suya, B la de A, A la de B, B la suya y
  alguien sin sesión la de A. Si A tiene documentos ahí y B no los pudo listar, también se pide el primero
  por id como B y sin sesión: una regla puede negar el listado (``list``) y dejar leer por id (``get``).
- ``documentos`` (ids de documentos de A): se leen por id como A (referencia), B y sin sesión.

Un documento "es de" un usuario si tiene su uid o su email en algún campo (también dentro de arrays o
maps) o el uid en la ruta. Veredictos:

- sin sesión se leen documentos de A o B                -> crítica (``allow read: if true``);
- B lee documentos solo de A (o A solo de B)            -> alta (``allow read: if request.auth != null``);
- cada uno ve lo suyo y sin sesión nada                 -> "lo que está bien";
- los tres reciben 403 al listar una colección          -> no concluyente: las reglas no son filtros, y una
  regla por dueño niega el listado sin filtro también al dueño. Para confirmarla hacen falta ``{uid}`` o
  ``documentos``;
- lista vacía para todos                                -> no concluyente (Firestore no avisa si la colección
  no existe: el nombre puede estar mal);
- sin sesión se leen documentos que no son de nadie     -> informativa (colección pública), salvo que tengan
  campos con forma de contraseña o secreto (crítica) o de datos personales (alta). Solo se miran los nombres
  de los campos, nunca los valores.
"""
from __future__ import annotations

import json
import re

from ..firebase import (
    MAX_COLLECTIONS,
    PATH_FIELD,
    SEGMENT_RE,
    UID,
    DocsRead,
    FirebaseSession,
    collections_in_code,
    display_path,
    field_names,
    other_services_in_code,
)
from ..models import Finding, Severity
from ..pruebas import _OWNER_NAME_RE, IDENT_RE, Identity
from .base import ACTIVO, Check, ScanContext

GENERIC_OWNER = "userId (o el campo que guarda el dueño del documento)"
SECRET_FIELD_RE = re.compile(r"pass(word)?|contrase|clave|hash|salt|secret|token|api_?key|private|privad", re.I)
PERSONAL_FIELD_RE = re.compile(r"e_?mail|correo|phone|telefono|tel[eé]fono|celular|dni|cuit|document|direcci|"
                               r"address|birth|nacimiento", re.I)
FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,40}$")  # para mostrar: van al reporte y al LLM
COST_PER_COLLECTION = 3


def _only(rows: list[dict], owner: Identity, other: Identity) -> list[dict]:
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


def _owner_fields(rows: list[dict], idents: list[Identity]) -> list[str]:
    cols: list[str] = []
    for row in rows:
        for ident in idents:
            for col in ident.owner_columns(row):
                name = "la ruta del documento" if col == PATH_FIELD else col
                if name not in cols and (col == PATH_FIELD or IDENT_RE.match(col)):
                    cols.append(name)
    return cols


def _status(read: DocsRead) -> str:
    return f"HTTP {read.status}" if read.status is not None else (read.error or "sin respuesta")


def _sensitive_fields(rows: list[dict]) -> tuple[list[str], list[str]]:
    secret, personal = [], []
    for row in rows:
        for name in field_names(row):
            if not FIELD_NAME_RE.match(name):
                continue
            leaf = name.rsplit(".", 1)[-1]
            if SECRET_FIELD_RE.search(leaf) and name not in secret:
                secret.append(name)
            elif PERSONAL_FIELD_RE.search(leaf) and name not in personal:
                personal.append(name)
    return secret[:8], personal[:8]


def _owner_hint(rows: list[dict], idents: list[Identity], template: str) -> str:
    """Condición de la regla que compara el dueño con quien pide, según cómo se guarda el dueño."""
    for row in rows:
        for ident in idents:
            for col in ident.owner_columns(row):
                value = row.get(col)
                if col == PATH_FIELD or not IDENT_RE.match(col):
                    continue
                if isinstance(value, list):
                    return f"request.auth.uid in resource.data.{col}"
                if isinstance(value, str):
                    if ident.email and value.lower() == ident.email.lower():
                        return f"resource.data.{col} == request.auth.token.email"
                    return f"resource.data.{col} == request.auth.uid"
    if UID in template or any(PATH_FIELD in ident.owner_columns(r) for r in rows for ident in idents):
        return "request.auth.uid == uid (con match /.../{uid}/...)"
    return f"resource.data.{GENERIC_OWNER.split(' ')[0]} == request.auth.uid"


_NOT_OWNER_NAME_RE = re.compile(r"(at|date|fecha|time|name|nombre|count|cantidad)$", re.I)
_ID_VALUE_RE = re.compile(r"^(?:[A-Za-z0-9_-]{16,128}|[^@\s]+@[^@\s]+\.[A-Za-z]{2,})$")


def _owner_like_fields(rows: list[dict]) -> list[str]:
    """Campos con nombre de dueño (userId, ownerId, createdBy...) cuyo valor parece un uid o un email."""
    names: list[str] = []
    for row in rows:
        for col, value in row.items():
            if (col != PATH_FIELD and isinstance(value, str) and _ID_VALUE_RE.match(value)
                    and FIELD_NAME_RE.match(col) and _OWNER_NAME_RE.search(col)
                    and not _NOT_OWNER_NAME_RE.search(col) and col not in names):
                names.append(col)
    return names[:5]


class FirestoreRulesCheck(Check):
    id = "firebase-rules"
    name = "Reglas de Firestore con usuarios de prueba"
    phase = 3
    mode = ACTIVO

    def run(self, ctx: ScanContext) -> list[Finding]:
        s = ctx.pruebas
        if not isinstance(s, FirebaseSession):
            return []
        for note in s.ensure_login():
            ctx.add_note(note)
        if not s.ready:
            return []

        collections = self._discover(ctx, s)
        findings: list[Finding] = []
        public: list[tuple[str, bool]] = []
        skipped: list[str] = []
        skipped_docs: list[str] = []
        reserve = 3 * len(s.config.documents)
        covered = {d.rsplit("/", 1)[0] for d in s.config.documents}
        for template in collections:
            declared = template in s.config.collections or template in s.config.public_tables
            if s.budget_exhausted or (not declared and s.remaining < reserve + COST_PER_COLLECTION):
                skipped.append(display_path(template))
                continue
            if UID in template:
                result = self._probe_user_path(ctx, s, template, reserve)
            else:
                result = self._probe_collection(ctx, s, template, reserve, template in covered)
            if result is None:
                skipped.append(display_path(template))
                continue
            s.tables_read.append(display_path(template))
            findings += self._verdict(ctx, s, template, result, public)
        for doc in s.config.documents:
            if s.budget_exhausted:
                skipped_docs.append(display_path(doc))
                continue
            finding = self._probe_document(ctx, s, doc)
            if finding:
                # Si la colección ya tiene un hallazgo igual o más grave, se suma la evidencia en vez de duplicarlo.
                prefix = finding.title.split(":", 1)[0] + ":"
                same = next((f for f in findings if f.title.startswith(prefix) and f.rule_id in (
                    "firestore-anon-read", "firestore-cross-user-read") and f.severity >= finding.severity), None)
                if same:
                    same.evidence += "\n" + finding.evidence
                else:
                    findings.append(finding)
        if public:
            findings.append(self._public_finding(s, public))
        if skipped:
            ctx.add_note(f"Fase 3: el tope de pedidos dejó colecciones sin revisar: {', '.join(dict.fromkeys(skipped))}. "
                         "Subí --max-requests-pruebas o listá en la config solo las que importan.")
        if skipped_docs:
            ctx.add_note(f"Fase 3: el tope de pedidos dejó {len(skipped_docs)} documento(s) de 'documentos' sin probar.")
        return findings

    # --- colecciones a probar -----------------------------------------------------------------------
    def _discover(self, ctx: ScanContext, s: FirebaseSession) -> list[str]:
        code = [r.text for r in ctx.snapshot.resources if r.kind in ("js", "html")]
        names: list[str] = []
        for name in list(s.config.collections) + list(s.config.public_tables) + collections_in_code(code):
            if name not in names:
                names.append(name)
        if len(names) > MAX_COLLECTIONS:
            ctx.add_note(f"Fase 3: se revisaron las primeras {MAX_COLLECTIONS} colecciones de {len(names)} "
                         "(primero las de la config).")
            names = names[:MAX_COLLECTIONS]
        if not names:
            ctx.add_note("Fase 3: no se encontró ninguna colección para probar. En un build minificado los nombres "
                         "no se pueden sacar del código: listalas en 'colecciones' de la config de pruebas.")
        for service in other_services_in_code(code):
            ctx.add_note(f"La app parece usar Firebase {service}: sus reglas no se prueban (solo Firestore).")
        return names

    # --- lecturas ------------------------------------------------------------------------------------
    def _probe_collection(self, ctx, s: FirebaseSession, template: str, reserve: int, covered: bool) -> dict | None:
        a, b = s.users["A"], s.users["B"]
        ra = s.read_all(template, a, reserve=reserve)
        rb = s.read_all(template, b, reserve=reserve)
        rn = s.read_all(template, s.anon, reserve=reserve)
        if s.budget_exhausted and None in (ra.status, rb.status, rn.status):
            return None
        return {"kind": "collection", "a": ra, "b": rb, "anon": rn, "covered": covered,
                "a_rows": ra.rows or [], "b_rows": rb.rows or [], "anon_rows": rn.rows or []}

    def _probe_user_path(self, ctx, s: FirebaseSession, template: str, reserve: int) -> dict | None:
        a, b = s.users["A"], s.users["B"]
        own_a = s.read_all(template, a, path_owner=a, reserve=reserve)
        b_on_a = s.read_all(template, b, path_owner=a, reserve=reserve)
        anon_on_a = s.read_all(template, s.anon, path_owner=a, reserve=reserve)
        a_on_b = s.read_all(template, a, path_owner=b, reserve=reserve)
        own_b = s.read_all(template, b, path_owner=b, reserve=reserve)
        reads = (own_a, b_on_a, anon_on_a, a_on_b, own_b)
        if s.budget_exhausted and any(r.status is None for r in reads):
            return None
        b_rows = (b_on_a.rows or []) + (own_b.rows or [])
        a_rows = (own_a.rows or []) + (a_on_b.rows or [])
        anon_rows = anon_on_a.rows or []
        by_id = ""
        get_check = "no aplica"  # para una plantilla que apunta a un documento, la lectura ya es por id
        # Listar negado no alcanza: una regla puede dejar leer por id (get) a cualquiera. Se prueba con el
        # primer documento de A, como B y sin sesión. Si no se puede probar, la ruta no sale "bien".
        mine = _only(own_a.rows or [], a, b)
        is_collection = template.count("/") % 2 == 0
        if is_collection and mine and not _only(b_on_a.rows or [], a, b):
            get_check = "sin probar"
            doc_id = (mine[0].get(PATH_FIELD) or [""])[-1]
            base = s.concrete(template, a)
            if doc_id and base and SEGMENT_RE.match(doc_id) and s.remaining > reserve + 1:
                shown = f"{display_path(template)}/{{id}}"
                gb = s.read(f"{base}/{doc_id}", b, shown=shown)
                gn = s.read(f"{base}/{doc_id}", s.anon, shown=shown)
                b_rows += gb.rows or []
                anon_rows += gn.rows or []
                if (gb.rows and _only(gb.rows, a, b)) or (gn.rows and a.owns(gn.rows[0])):
                    by_id = " (leyéndolo por id: la regla niega listar pero deja leer el documento)"
                    get_check = "fuga"
                elif gb.denied and gn.denied:
                    get_check = "bien"
                else:
                    get_check = f"sin resultado (B: {_status(gb)}, sin sesión: {_status(gn)})"
            elif doc_id and not SEGMENT_RE.match(doc_id):
                get_check = "sin probar (el id del documento tiene caracteres que vibescan no pide)"
            elif s.remaining <= reserve + 1:
                get_check = "sin probar (no quedaban pedidos)"
        return {"kind": "user", "a": own_a, "b": b_on_a, "anon": anon_on_a, "a_on_b": a_on_b, "own_b": own_b,
                "covered": False, "a_rows": a_rows, "b_rows": b_rows, "anon_rows": anon_rows, "by_id": by_id,
                "get_check": get_check}

    # --- veredicto -----------------------------------------------------------------------------------
    def _verdict(self, ctx, s: FirebaseSession, template: str, r: dict, public: list) -> list[Finding]:
        a, b = s.users["A"], s.users["B"]
        name = display_path(template)
        a_own, b_own = _only(r["a_rows"], a, b), _only(r["b_rows"], b, a)
        b_sees_a, a_sees_b = _only(r["b_rows"], a, b), _only(r["a_rows"], b, a)
        anon_user = [x for x in r["anon_rows"] if a.owns(x) or b.owns(x)]
        anon_other = [x for x in r["anon_rows"] if not (a.owns(x) or b.owns(x))]
        ra, rb, rn = r["a"], r["b"], r["anon"]
        by_id = r.get("by_id", "")
        location = f"GET {s.api.base_url}{s.config.docs_prefix}{name}"
        is_public = template in s.config.public_tables
        truncated = any(x.truncated for x in (ra, rb, rn, r.get("a_on_b", ra), r.get("own_b", ra)))
        rows_note = "Hasta 50 documentos por pedido (y 3 páginas); los valores no se guardan."

        if is_public:
            # Pública a propósito: solo la informativa, y solo si sin sesión se leyó algo. Nunca un "bien" de
            # aislamiento al lado.
            if r["anon_rows"]:
                public.append((name, True))
            elif b_sees_a or a_sees_b:
                ctx.add_note(f"Colección {name} (marcada como pública): sin sesión no se lee ({_status(rn)}), pero "
                             "cualquier usuario logueado lee los documentos de los demás. Confirmá que sea a propósito.")
            else:
                ctx.add_note(f"Colección {name} (marcada como pública): sin sesión no se leyó nada ({_status(rn)}).")
            return []

        if anon_user:
            cols = _owner_fields(anon_user, [a, b])
            evidence = [f"Sin sesión: {len(anon_user)} documento(s) de los usuarios de prueba{by_id}. "
                        f"Dueño identificado por: {', '.join(cols) or 'sin identificar'}."]
            if b_sees_a or a_sees_b:
                evidence.append(f"Con sesión, cada usuario también lee documentos del otro (B lee {len(b_sees_a)} "
                                f"de A; A lee {len(a_sees_b)} de B).")
            evidence.append(rows_note)
            return [self._anon_finding(name, _owner_hint(anon_user, [a, b], template), location, "\n".join(evidence),
                                       _sensitive_fields(r["anon_rows"]))]
        if b_sees_a or a_sees_b:
            cols = _owner_fields(b_sees_a + a_sees_b, [a, b])
            anon_text = ("no se vieron documentos de los usuarios" if (rn.ok or rn.denied)
                         else f"no se pudo comprobar ({_status(rn)})")
            evidence = (f"Como usuario B: {len(b_sees_a)} documento(s) solo del usuario A{by_id}. Como usuario A: "
                        f"{len(a_sees_b)} documento(s) solo del usuario B. Sin sesión: {anon_text}. Dueño identificado "
                        f"por: {', '.join(cols) or 'sin identificar'}.\n{rows_note}")
            return [self._cross_user_finding(name, _owner_hint(b_sees_a + a_sees_b, [a, b], template), location,
                                             evidence)]

        findings: list[Finding] = []
        if anon_other:  # sin sesión se leen documentos, pero ninguno de A ni de B
            secret, personal = _sensitive_fields(r["anon_rows"])
            if secret or personal:
                findings.append(self._sensitive_finding(name, location, secret, personal, len(r["anon_rows"])))
            else:
                public.append((name, False))
            owner_like = _owner_like_fields(anon_other)
            if truncated:
                ctx.add_note(f"Colección {name}: no concluyente, sin sesión se lee y tiene más documentos de los que se "
                             "leyeron; no aparecieron los de los usuarios de prueba. Si guarda datos de usuarios, es "
                             "crítica: revisala a mano.")
            elif owner_like and not (a_own or b_own) and not findings:
                ctx.add_note(f"Colección {name}: sin sesión se leen documentos con campos que parecen guardar un dueño "
                             f"({', '.join(owner_like)}), pero no son de los usuarios de prueba. Si son datos de "
                             "usuarios, es crítica: cargales datos a A y B, o revisala a mano.")
            if truncated or not (a_own or b_own):
                return findings

        if r["kind"] == "collection":
            if ra.denied and rb.denied and rn.denied:
                if not r["covered"]:
                    ctx.add_note(f"Colección {name}: no concluyente, nadie la pudo listar (A, B y sin sesión: 403). "
                                 "Las reglas de Firestore no son filtros: una regla por dueño también le niega el "
                                 "listado completo al dueño. Para confirmarla, declarala como plantilla con {uid} "
                                 "si los documentos cuelgan del usuario, o pasá ids de documentos de A en 'documentos'.")
                return findings
            if all(x.ok and not x.rows for x in (ra, rb, rn)):
                ctx.add_note(f"Colección {name}: no concluyente, está vacía para todos. Firestore no avisa si una "
                             "colección no existe: revisá el nombre y cargales datos de prueba a A y B.")
                return findings
        if truncated and not (a_own and b_own):
            ctx.add_note(f"Colección {name}: no concluyente, tiene más documentos de los que se leyeron y no "
                         "aparecieron los de los usuarios de prueba.")
            return findings
        anon_ok = rn.ok or rn.denied
        if r["kind"] == "user":
            if not a_own:
                why = (f"el usuario A no pudo leer su propia ruta ({_status(ra)})" if not ra.ok
                       else "el usuario A no tiene documentos en su ruta")
                ctx.add_note(f"Ruta {name}: no concluyente, {why}. Cargale datos de prueba.")
                return findings
            # B en la ruta de A (y A en la de B) tiene que estar negado de verdad: un 500 o una caída no es "bien".
            a_on_b = r["a_on_b"]
            problems = []
            if not (rb.denied or rb.ok):
                problems.append(f"B en la ruta de A respondió {_status(rb)}")
            if not (a_on_b.denied or a_on_b.ok):
                problems.append(f"A en la ruta de B respondió {_status(a_on_b)}")
            if r["get_check"] not in ("bien", "no aplica"):
                problems.append(f"la lectura por id quedó {r['get_check']}")
            if not anon_ok:
                problems.append(f"sin sesión respondió {_status(rn)}")
            if problems:
                ctx.add_note(f"Ruta {name}: no concluyente, {'; '.join(problems)}.")
                return findings
            ctx.add_pass(f"Ruta {name}: cada usuario de prueba lee solo la suya y sin sesión no se lee.")
            return findings
        if a_own and b_own and not truncated:
            ctx.add_pass(f"Colección {name}: cada usuario de prueba ve solo sus documentos"
                         + (" y sin sesión no se ven los de ellos." if anon_ok else "."))
        elif not findings and not anon_other:
            missing = "A" if not a_own else "B"
            ctx.add_note(f"Colección {name}: no concluyente, el usuario {missing} no tiene documentos solo suyos "
                         f"(A: {_status(ra)}, B: {_status(rb)}, sin sesión: {_status(rn)}). Cargale datos de prueba.")
        return findings

    # --- documentos declarados (lectura por id) -------------------------------------------------------
    def _probe_document(self, ctx, s: FirebaseSession, doc: str) -> Finding | None:
        a, b = s.users["A"], s.users["B"]
        collection = display_path(doc.rsplit("/", 1)[0])
        shown = f"{collection}/{{id}}"
        ref = s.read(doc, a, shown=shown)
        if not (ref.ok and ref.rows and a.owns(ref.rows[0]) and not b.owns(ref.rows[0])):
            why = (f"como usuario A respondió {_status(ref)}" if not ref.ok
                   else "el documento no tiene el uid ni el email del usuario A")
            ctx.add_note(f"Documento de {shown} (de 'documentos'): no concluyente, {why}.")
            return None
        rb = s.read(doc, b, shown=shown)
        rn = s.read(doc, s.anon, shown=shown)
        location = f"GET {s.api.base_url}{s.config.docs_prefix}{shown}"
        b_leak = bool(rb.ok and rb.rows and a.owns(rb.rows[0]))
        n_leak = bool(rn.ok and rn.rows and a.owns(rn.rows[0]))
        cols = _owner_fields(ref.rows, [a])
        cond = _owner_hint(ref.rows, [a], doc)
        if n_leak:
            evidence = (f"Por id: sin sesión se leyó un documento del usuario A. Como B: "
                        f"{'también' if b_leak else _status(rb)}. Dueño identificado por: {', '.join(cols)}.")
            return self._anon_finding(collection, cond, location, evidence, ([], []))
        if b_leak:
            evidence = (f"Por id: el usuario B leyó un documento del usuario A. Sin sesión: {_status(rn)}. Dueño "
                        f"identificado por: {', '.join(cols)}.")
            return self._cross_user_finding(collection, cond, location, evidence)
        if rb.denied and rn.denied:
            ctx.add_pass(f"Documento de {shown}: el usuario B y alguien sin sesión no lo pueden leer por id.")
        else:
            ctx.add_note(f"Documento de {shown}: no concluyente (B: {_status(rb)}, sin sesión: {_status(rn)}); "
                         "solo un 403 cuenta como negado.")
        return None

    # --- hallazgos -----------------------------------------------------------------------------------
    def _anon_finding(self, template: str, cond: str, location: str, evidence: str,
                      sensitive: tuple[list[str], list[str]]) -> Finding:
        secret, personal = sensitive
        extra = ""
        if secret or personal:
            extra = f" Entre los campos que se leen hay algunos con nombre de datos sensibles: {', '.join(secret + personal)}."
        return Finding(
            check_id=self.id,
            rule_id="firestore-anon-read",
            title=f"Colección {template}: cualquiera, sin cuenta, puede leer los datos de los usuarios",
            severity=Severity.CRITICA,
            explanation=(
                f"Sin iniciar sesión se leyeron documentos de {template} que son de usuarios. La configuración de "
                "Firebase (proyecto y API key) viaja en el código de tu sitio, así que cualquiera puede hacer lo "
                "mismo. Suele pasar con reglas como allow read, write: if true (o un match /{document=**} abierto). "
                "Si la regla también deja escribir, cualquiera puede modificar o borrar esos datos: eso no se probó, "
                "porque la prueba es de solo lectura." + extra
            ),
            fix=(
                f"En firestore.rules, reemplazá la regla abierta por una que solo deje leer al dueño: "
                f"allow read: if request.auth != null && {cond}; y hacé lo mismo con create, update y delete. "
                "Borrá cualquier match /{document=**} con if true y probá las reglas en el emulador antes de "
                "publicarlas (firebase deploy --only firestore:rules)."
            ),
            prompt=(
                f"En mi app con Firebase, las reglas de Firestore dejan que cualquiera sin iniciar sesión lea la "
                f"colección {template}. Necesito que: 1) me muestres firestore.rules; 2) reemplaces las reglas "
                f"abiertas por reglas que solo dejen leer y escribir al dueño ({cond}); 3) borres cualquier "
                "match /{document=**} con if true o request.auth != null; 4) agregues tests de reglas con el "
                "emulador; 5) me muestres el cambio antes de publicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    def _cross_user_finding(self, template: str, cond: str, location: str, evidence: str) -> Finding:
        return Finding(
            check_id=self.id,
            rule_id="firestore-cross-user-read",
            title=f"Colección {template}: un usuario puede leer los documentos de otro",
            severity=Severity.ALTA,
            explanation=(
                f"Iniciamos sesión con dos usuarios de prueba y uno pudo leer documentos de {template} que son solo "
                "del otro. Sin sesión no se vieron datos de usuarios, así que las reglas piden una cuenta, pero dejan "
                "pasar a cualquier usuario logueado: suele ser allow read: if request.auth != null, muchas veces en "
                "un match /{document=**} que pisa reglas más estrictas (en Firestore alcanza con que una regla "
                "permita). Cualquiera que se cree una cuenta en tu app puede leer los datos de los demás."
            ),
            fix=(
                f"Cambiá la regla de lectura para que compare el dueño con quien pide: allow read: if "
                f"request.auth != null && {cond}; Revisá con el mismo criterio create, update y delete, y sacá el "
                "match /{document=**} genérico: cada colección tiene que tener su propia regla."
            ),
            prompt=(
                f"En mi app con Firebase, cualquier usuario logueado puede leer los documentos de otros en {template}. "
                f"Necesito que: 1) me muestres firestore.rules; 2) cambies la regla de lectura para que solo deje "
                f"leer al dueño ({cond}); 3) busques un match /{{document=**}} con request.auth != null que pise "
                "otras reglas y lo saques; 4) agregues tests de reglas con el emulador; 5) me muestres el cambio "
                "antes de publicarlo."
            ),
            locations=[location],
            evidence=evidence,
        )

    def _sensitive_finding(self, template: str, location: str, secret: list[str], personal: list[str],
                           count: int) -> Finding:
        is_secret = bool(secret)
        names = ", ".join(secret or personal)
        what = "contraseñas o secretos" if is_secret else "datos personales"
        return Finding(
            check_id=self.id,
            rule_id="firestore-anon-secret-fields" if is_secret else "firestore-anon-personal-data",
            title=f"Colección {template}: sin cuenta se leen campos con {what}",
            severity=Severity.CRITICA if is_secret else Severity.ALTA,
            explanation=(
                f"Sin iniciar sesión se leyeron {count} documento(s) de {template} con campos cuyo nombre sugiere "
                f"{what}: {names}. Los documentos no son de los usuarios de prueba, así que no se pudo ver de quién "
                "son; los valores no se miraron ni se guardaron. Si la app maneja su propio login guardando las "
                "contraseñas (o sus hashes) en Firestore, cualquiera puede bajarlas."
                + (" Un hash sin sal (por ejemplo SHA-256 directo) se rompe rápido con diccionarios." if is_secret else "")
            ),
            fix=(
                "Cerrá la lectura de esa colección en firestore.rules (solo el dueño, o nadie desde el cliente). "
                + ("No guardes contraseñas en Firestore: usá Firebase Authentication, que las guarda con un hash "
                   "fuerte y fuera de tu base. " if is_secret else "")
                + "Revisá también las reglas de escritura: si la lectura está abierta, la escritura suele estarlo."
            ),
            prompt=(
                f"En mi app con Firebase, la colección {template} se puede leer sin iniciar sesión y tiene campos con "
                f"{what} ({names}). Necesito que: 1) cierres esa colección en firestore.rules para que solo la lea "
                "su dueño; "
                + ("2) migres el login a Firebase Authentication y dejes de guardar contraseñas o hashes en "
                   "Firestore; 3) " if is_secret else "2) ")
                + "me muestres los cambios antes de aplicarlos."
            ),
            locations=[location],
            evidence=f"Campos (solo los nombres): {names}. Documentos leídos sin sesión: {count}.",
        )

    def _public_finding(self, s: FirebaseSession, tables: list[tuple[str, bool]]) -> Finding:
        names = ", ".join(t for t, _ in tables)
        marked = [t for t, declared in tables if declared]
        extra = (f" Las marcadas como públicas en la config ({', '.join(marked)}) muestran datos a propósito: "
                 "confirmá que no incluyan nada privado." if marked else "")
        return Finding(
            check_id=self.id,
            rule_id="firestore-public-collection",
            title="Colecciones que se pueden leer sin cuenta",
            severity=Severity.INFO,
            explanation=(
                f"Estas colecciones se pueden leer sin iniciar sesión: {names}. Si son públicas a propósito "
                "(planes, productos, contenido), está bien. Pero si la regla es allow read, write: if true, "
                "cualquiera también puede modificarlas o borrarlas, y eso no se puede probar en solo lectura." + extra
            ),
            fix=(
                "Confirmá en firestore.rules que cada una abra solo la lectura (allow read) y que create, update y "
                "delete queden cerrados o limitados a quien corresponda."
            ),
            prompt=(
                f"En mi app con Firebase, estas colecciones de Firestore se pueden leer sin iniciar sesión: {names}. "
                "Revisá en firestore.rules que la única regla abierta sea la de lectura y que create, update y "
                "delete no estén abiertos a cualquiera. Mostrame el cambio."
            ),
            locations=[f"GET {s.api.base_url}{s.config.docs_prefix}{t}" for t, _ in tables],
            evidence="",
        )
