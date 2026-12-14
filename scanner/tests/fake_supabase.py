"""Supabase falso para los tests de la Fase 3 (Auth + PostgREST mínimos, en 127.0.0.1).

Imita las fallas que planta vibenotas, sin Docker:

- ``notas``: sin RLS, cualquiera (incluso sin sesión) lee todo;
- ``diario``: RLS con ``auth.role() = 'authenticated'``, cualquier logueado lee todo;
- ``facturas`` y ``tareas``: RLS bien hecha, cada uno lee lo suyo;
- ``planes``: pública a propósito, sin dueño;
- ``rpc/ver_factura``: security definer sin chequeo de dueño (IDOR) para cualquier logueado;
- ``rpc/buscar_factura``: responde 405 a un GET (el caso de una ruta que PostgREST solo acepta por POST);
- ``rpc/spa``: devuelve HTML 200 para cualquier id, como una SPA (no es IDOR);
- ``pedidos`` (ids enteros, RLS bien), ``rpc/mis_pedidos`` (devuelve los del que pide, ignora el id:
  no es IDOR) y ``rpc/eco`` (devuelve solo el id que recibe: no es IDOR);
- ``mensajes``: filas compartidas entre A y B, legibles por cualquier logueado (no prueba aislamiento);
- ``grupos``: sin RLS, con el dueño dentro de un array (``participantes``);
- ``perfiles``: pública a propósito, con el id de cada usuario.

Los cuatro últimos solo existen con ``extras=True``. Con ``third_party_rows=N`` agrega N filas de otros usuarios al principio de ``notas`` y ``diario``,
para probar tablas de más de 50 filas (con ``extras``, también en ``grupos``). Entiende el filtro
``or=(col.eq.valor,col.cs.{valor},...)`` de PostgREST y, como PostgREST 16.6, responde 400 (22P02) a todo el
pedido si hay un ``eq`` sobre una columna array o jsonb. Con ``fail_filters=True`` responde 400 a todo ``or=``.

Todas las claves y tokens se generan al correr: no hay ningún valor fijo en el código. Registra
cada pedido (método y path) en ``server.requests`` para comprobar que solo hay GET y logins.
"""
from __future__ import annotations

import base64
import json
import secrets
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def make_jwt(payload: dict) -> str:
    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64(payload)}.{secrets.token_urlsafe(24)}"


class FakeSupabase:
    def __init__(self, *, serve_openapi: bool = True, rows_for_b: bool = True, third_party_rows: int = 0,
                 fail_filters: bool = False,
                 extras: bool = False):
        self.anon_key = make_jwt({"iss": "supabase-demo", "role": "anon"})
        self.service_key = make_jwt({"iss": "supabase-demo", "role": "service_role"})
        self.users = {}  # email -> {password, id}
        self.tokens: dict[str, str] = {}  # access token -> user id
        self.refresh_tokens: list[str] = []
        self.requests: list[tuple[str, str]] = []
        self.full_paths: list[str] = []  # con el query, para ver qué filtro se mandó
        self.cookies_seen: list[str] = []
        self.serve_openapi = serve_openapi
        self.tables: dict[str, list[dict]] = {"notas": [], "diario": [], "facturas": [], "tareas": [], "planes": [],
                                              "pedidos": [], "mensajes": [], "grupos": [], "perfiles": []}
        for label in ("a", "b"):
            email = f"usuario-{label}-{secrets.token_hex(3)}@prueba.test"
            self.users[email] = {"password": secrets.token_urlsafe(18), "id": str(uuid.uuid4()), "label": label}
        for email, u in self.users.items():
            if u["label"] == "b" and not rows_for_b:
                continue
            for t in ("notas", "diario", "facturas", "tareas"):
                for n in range(2):
                    self.tables[t].append({"id": str(uuid.uuid4()), "user_id": u["id"], "texto": f"{t}-{n}"})
        self.tables["planes"] = [{"id": 1, "nombre": "Gratis", "precio": 0}, {"id": 2, "nombre": "Pro", "precio": 10}]
        (_, ua), (_, ub) = self.user("a"), self.user("b")
        self.tables["pedidos"] = [
            {"id": n, "user_id": u["id"], "detalle": f"pedido-numero-{n}"}
            for n, u in ((1, ua), (2, ua), (3, ub), (4, ub))
        ]
        self.tables["mensajes"] = [
            {"id": str(uuid.uuid4()), "de": ua["id"], "para": ub["id"], "texto": "hola"},
            {"id": str(uuid.uuid4()), "de": ub["id"], "para": ua["id"], "texto": "chau"},
        ]
        self.tables["grupos"] = [
            {"id": str(uuid.uuid4()), "nombre": "grupo-de-a", "participantes": [ua["id"], str(uuid.uuid4())],
             "meta": {"creador": ua["id"]}},
            {"id": str(uuid.uuid4()), "nombre": "grupo-de-b", "participantes": [ub["id"]],
             "meta": {"creador": ub["id"]}},
        ]
        self.tables["grupos"] = [{"id": str(uuid.uuid4()), "nombre": "ajeno", "participantes": [str(uuid.uuid4())],
                                  "meta": {"creador": str(uuid.uuid4())}}
                                 for _ in range(third_party_rows)] + self.tables["grupos"]
        self.tables["perfiles"] = [{"id": u["id"], "apodo": f"apodo-{u['label']}"} for u in (ua, ub)]
        # Equipos: A tiene uno privado y uno al que B se sumó (la membresía no está en la fila, como en una
        # tabla aparte de miembros). B ve el suyo y el compartido.
        self.tables["equipos"] = [
            {"id": str(uuid.uuid4()), "nombre": "equipo-privado-de-a", "dueno_id": ua["id"]},
            {"id": str(uuid.uuid4()), "nombre": "equipo-compartido", "dueno_id": ua["id"]},
            {"id": str(uuid.uuid4()), "nombre": "equipo-privado-de-b", "dueno_id": ub["id"]},
        ]
        self.miembros_de_b = {self.tables["equipos"][1]["id"]}
        # Cuentas: el dueño es la clave primaria y la fila trae el email. Las funciones de acceso reciben un email.
        self.tables["cuentas"] = [{"id": u["id"], "correo": e, "plan": f"plan-{u['label']}"}
                                  for e, u in self.users.items()]
        for t in ("notas", "diario"):
            others = [{"id": str(uuid.uuid4()), "user_id": str(uuid.uuid4()), "texto": "ajena"}
                      for _ in range(third_party_rows)]
            self.tables[t] = others + self.tables[t]
        if not extras:  # pedidos, mensajes, grupos y perfiles solo para los tests que los usan
            for t in ("pedidos", "mensajes", "grupos", "perfiles", "equipos", "cuentas"):
                del self.tables[t]
        self.fail_filters = fail_filters
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    # --- datos útiles para los tests ---------------------------------------------------------
    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def user(self, label: str) -> tuple[str, dict]:
        return next((e, u) for e, u in self.users.items() if u["label"] == label)

    def env_file_text(self) -> str:
        (ea, ua), (eb, ub) = self.user("a"), self.user("b")
        return (f"VITE_SUPABASE_URL={self.base_url}\nVITE_SUPABASE_ANON_KEY={self.anon_key}\n"
                f"PRUEBA_A_EMAIL={ea}\nPRUEBA_A_PASSWORD={ua['password']}\n"
                f"PRUEBA_B_EMAIL={eb}\nPRUEBA_B_PASSWORD={ub['password']}\n")

    def secret_values(self) -> list[str]:
        values = [self.anon_key, self.service_key, *self.tokens, *self.refresh_tokens]
        for email, u in self.users.items():
            values += [email, u["password"], u["id"]]
        return values

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    # --- servidor ---------------------------------------------------------------------------------
    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002 - silencio en tests
                pass

            def _send(self, status: int, body: object, ctype: str = "application/json") -> None:
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _uid(self) -> str | None:
                auth = self.headers.get("Authorization", "")
                return fake.tokens.get(auth.removeprefix("Bearer ").strip())

            def _record(self) -> None:
                fake.requests.append((self.command, urlsplit(self.path).path))
                fake.full_paths.append(self.path)
                if self.headers.get("Cookie"):
                    fake.cookies_seen.append(self.headers["Cookie"])

            def do_POST(self):  # noqa: N802
                self._record()
                parts = urlsplit(self.path)
                if parts.path != "/auth/v1/token" or parse_qs(parts.query).get("grant_type") != ["password"]:
                    return self._send(405, {"message": "no"})
                if self.headers.get("apikey") != fake.anon_key:
                    return self._send(401, {"message": "Invalid API key"})
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                user = fake.users.get(body.get("email"))
                if not user or user["password"] != body.get("password"):
                    return self._send(400, {"error": "invalid_grant", "error_description": "Invalid login credentials"})
                token = make_jwt({"sub": user["id"], "role": "authenticated"})
                refresh = secrets.token_urlsafe(16)
                fake.tokens[token] = user["id"]
                fake.refresh_tokens.append(refresh)
                return self._send(200, {"access_token": token, "refresh_token": refresh, "user": {"id": user["id"]}})

            def do_GET(self):  # noqa: N802
                self._record()
                if self.headers.get("apikey") != fake.anon_key:
                    return self._send(401, {"message": "Invalid API key"})
                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                uid = self._uid()
                path = parts.path
                if path == "/auth/v1/user":
                    return self._send(200, {"id": uid}) if uid else self._send(401, {"message": "invalid JWT"})
                if path == "/rest/v1/":
                    if not fake.serve_openapi:
                        return self._send(401, {"message": "openapi solo para service_role"})
                    paths = {"/": {}, **{f"/{t}": {} for t in fake.tables}, "/rpc/ver_factura": {}, "/rpc/otra_funcion": {}}
                    return self._send(200, {"swagger": "2.0", "paths": paths})
                if path == "/rest/v1/rpc/ver_factura":
                    if uid is None:
                        return self._send(401, {"code": "42501", "message": "permission denied for function"})
                    fid = (query.get("factura_id") or [""])[0]
                    data = json.dumps([r for r in fake.tables["facturas"] if r["id"] == fid]).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Set-Cookie", "sesion_rpc=valor-de-prueba; Path=/")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return None
                if path in ("/rest/v1/rpc/mis_pedidos", "/rest/v1/rpc/eco") and "pedidos" not in fake.tables:
                    return self._send(404, {"code": "PGRST202"})
                if path == "/rest/v1/rpc/mis_pedidos":
                    return self._send(200, [r for r in fake.tables["pedidos"] if uid and r["user_id"] == uid])
                if path == "/rest/v1/rpc/eco":
                    return self._send(200, {"id": int((query.get("pedido_id") or ["0"])[0]), "total": None})
                if path.startswith("/rest/v1/rpc/acceso_") and "cuentas" in fake.tables:
                    correo = (query.get("correo") or [""])[0]
                    del_correo = fake.users.get(correo)
                    if path == "/rest/v1/rpc/acceso_por_correo":  # IDOR: datos del dueño del email, para cualquiera
                        lugar = f"lugar-de-{del_correo['label']}" if del_correo else None
                        return self._send(200, {"estado": "registrado", "detalle": {"lugar": lugar,
                                                                                    "velocidad": secrets.randbelow(10**6)}})
                    if path == "/rest/v1/rpc/acceso_propio":  # ignora el parámetro: usa a quien pide
                        mio = next((u for u in fake.users.values() if u["id"] == uid), None)
                        return self._send(200, {"lugar": f"lugar-de-{mio['label']}" if mio else None})
                    if path == "/rest/v1/rpc/acceso_fijo":
                        return self._send(200, {"estado": "respuesta fija para todos"})
                    if path == "/rest/v1/rpc/acceso_cupo":  # un número por usuario
                        return self._send(200, 3 if del_correo and del_correo["label"] == "a" else 7)
                    plan = next((r["plan"] for r in fake.tables["cuentas"] if r["correo"] == correo), None)
                    if path == "/rest/v1/rpc/acceso_plan":  # IDOR con un dato de la fila del dueño (su plan)
                        return self._send(200, {"estado": "consulta hecha", "datos": {"plan": plan,
                                                                                      "pedido": secrets.token_hex(4)}})
                    if path == "/rest/v1/rpc/acceso_con_sesion":  # IDOR solo para usuarios logueados
                        if not uid:
                            return self._send(401, {"message": "sin sesión"})
                        return self._send(200, {"estado": "consulta hecha", "plan": plan})
                    if path == "/rest/v1/rpc/acceso_solo_a":  # 404 para todo email que no sea el de A
                        if not del_correo or del_correo["label"] != "a":
                            return self._send(404, {"message": "no encontrado"})
                        return self._send(200, {"mensaje": "Consulta realizada", "datos": None})
                    if path == "/rest/v1/rpc/acceso_azar":  # un texto al azar en cada pedido
                        return self._send(200, {"ficha": f"ficha-{secrets.token_hex(6)}"})
                if path == "/rest/v1/rpc/buscar_factura":
                    return self._send(405, {"code": "PGRST101", "message": "Cannot use the GET method on RPC"})
                if path == "/rest/v1/rpc/spa":
                    return self._send(200, "<!doctype html><div id=root></div>", "text/html")
                table = path.removeprefix("/rest/v1/")
                if table not in fake.tables:
                    return self._send(404, {"code": "PGRST205", "message": "Could not find the table"})
                rows = fake.tables[table]
                if table in ("facturas", "tareas", "pedidos"):
                    rows = [r for r in rows if uid and r["user_id"] == uid]
                elif table in ("diario", "mensajes"):
                    rows = rows if uid else []
                elif table == "equipos":  # política por membresía
                    ub_id = fake.user("b")[1]["id"]
                    rows = [r for r in rows if uid and (r["dueno_id"] == uid
                                                        or (uid == ub_id and r["id"] in fake.miembros_de_b))]
                if table == "equipos" and "id" in query:  # id=eq.<valor>
                    rows = [r for r in rows if "eq." + r["id"] == query["id"][0]]
                if "or" in query:  # or=(col.eq.valor,col.cs.{valor},...)
                    if fake.fail_filters:
                        return self._send(400, {"code": "PGRST100", "message": "failed to parse"})
                    conds = []
                    for cond in query["or"][0].strip("()").split(","):
                        col, op, val = cond.split(".", 2)
                        values = [r.get(col) for r in fake.tables[table] if r.get(col) is not None]
                        bad = (any(isinstance(v, (list, dict)) for v in values) if op == "eq"
                               else not all(isinstance(v, list) for v in values))
                        if bad:  # eq sobre array/jsonb, o cs sobre algo que no es array
                            return self._send(400, {"code": "22P02", "message": "invalid input syntax"})
                        conds.append((col, op, val))
                    rows = [r for r in rows if any(
                        str(r.get(c)) == v if op == "eq" else v.strip("{}") in (r.get(c) or []) for c, op, v in conds)]

                limit = int((query.get("limit") or ["1000"])[0])
                return self._send(200, rows[:limit])

            def _not_allowed(self):
                self._record()
                return self._send(405, {"message": "no"})

            do_PATCH = do_PUT = do_DELETE = _not_allowed  # noqa: N815

        return Handler
